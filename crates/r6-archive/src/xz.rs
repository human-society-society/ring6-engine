//! xz 容器解码器（xz file format 1.0.4）。
//!
//! ## 分工
//! 解码内核用 `lzma-rs` 的 `xz_decompress`（MIT、纯 Rust、forbid(unsafe)、零传递依赖）。
//! 本模块保留我们的口径（I1）：只解码不判恶意，`limit` 累计上限（解压炸弹防线），
//! 超限/截断都用 `Err` —— "解不开"与"里面没东西"必须两回事。
//!
//! ## 为什么做这个
//! `Kind::ArkXz` 早就在 `is_container()` 里，但展开是 16 行占位 —— 识别成容器却打不开。
//! 现在与 7z-LZMA2 共用同一套 LZMA 解码内核（都是 LZMA2 家族）。
//!
//! ## 正确性
//! `tests/xz_oracle.rs`：外部 oracle 是 CPython `lzma`（liblzma 绑定）解出的明文 sha256。

use std::io::{BufReader, Write};

use crate::{ArchiveError, Member, Unpacked};

/// xz 流魔数：FD 37 7A 58 5A 00
const MAGIC: [u8; 6] = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];

/// 写时查预算的 sink（解压炸弹防线）。
struct LimitedSink<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}
impl Write for LimitedSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len() + buf.len() > self.limit {
            return Err(std::io::Error::other("output limit exceeded"));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// 解 xz。**对外入口**。
pub fn unxz(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    if data.len() < 6 || data[..6] != MAGIC {
        return Err(ArchiveError::BadMagic);
    }
    let mut input = BufReader::new(data);
    let mut out = Vec::new();
    {
        let mut sink = LimitedSink { out: &mut out, limit };
        lzma_rs::xz_decompress(&mut input, &mut sink)
            .map_err(|e| ArchiveError::UnsupportedMethod(format!("xz 解码失败: {e:?}")))?;
    }
    if out.is_empty() {
        return Err(ArchiveError::Corrupt("xz 流解出 0 字节"));
    }
    let mut unpacked = Unpacked::default();
    unpacked.members.push(Member {
        name: "member.bin".to_string(),
        data: out,
        encrypted: false,
    });
    Ok(unpacked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_magic_rejected() {
        assert!(matches!(unxz(b"not xz", 1024), Err(ArchiveError::BadMagic)));
    }

    #[test]
    fn truncated_header_rejected() {
        assert!(matches!(unxz(&MAGIC[..3], 1024), Err(ArchiveError::BadMagic)));
    }
}
