//! zstd 容器解码器（Zstandard frame，RFC 8878）。
//!
//! ## 分工
//! 解码内核用 `ruzstd`（MIT、纯 Rust；上游内部有 unsafe 环缓冲，但我们 crate 的
//! `forbid(unsafe_code)` 只约束自身）。本模块保留我们的口径（I1）：
//! 只解码不判恶意，`limit` 累计上限边读边查（解压炸弹防线），超限 Err。
//!
//! ## 为什么做这个
//! `Kind::ArkZstd` 早就在 `is_container()` 里，但引擎 `expand()` 没有分派 ——
//! 识别成容器却打不开，等于给 zstd 开免检通道。这是架构正确性问题，必须堵。
//!
//! ## 正确性
//! `tests/zstd_oracle.rs`：外部 oracle 是 msys2 的 `zstd.exe -dc`（真实 zstd 实现）
//! 解的明文 sha256，Rust 解码后对账；不接受自解自造。

use std::io::Read;

use ruzstd::decoding::StreamingDecoder;
use crate::{ArchiveError, Member, Unpacked};

/// zstd frame magic: 28 B5 2F FD（小端读 u32 = 0xFD2FB528）
const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// 解 zstd。**对外入口**。
pub fn unzstd(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    if data.len() < 4 || data[..4] != MAGIC {
        return Err(ArchiveError::BadMagic);
    }
    // StreamingDecoder 实现 Read；边读边查累计上限，超限立刻 Err。
    let mut decoder = StreamingDecoder::new(data)
        .map_err(|e| ArchiveError::Corrupt(Box::leak(format!("zstd 初始化失败: {e:?}").into_boxed_str())))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder.read(&mut buf)
            .map_err(|e| ArchiveError::UnsupportedMethod(format!("zstd 解码失败: {e}")))?;
        if n == 0 { break; }
        if out.len() + n > limit {
            return Err(ArchiveError::OutputLimitExceeded { limit });
        }
        out.extend_from_slice(&buf[..n]);
    }
    if out.is_empty() {
        return Err(ArchiveError::Corrupt("zstd 流解出 0 字节"));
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
        assert!(matches!(unzstd(b"not zstd", 1024), Err(ArchiveError::BadMagic)));
    }

    #[test]
    fn truncated_header_rejected() {
        assert!(matches!(unzstd(&MAGIC[..2], 1024), Err(ArchiveError::BadMagic)));
    }
}
