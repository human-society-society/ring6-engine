//! bzip2 容器解码器。
//!
//! ## 分工
//! - **解码内核**：`bzip2-rs`（纯 Rust、Apache-2.0/MIT 双许可、forbid(unsafe)、社区验证）。
//!   2026-11-20 自研两轮未通过 oracle（8 fixture 7 失败），按用户拍板改用验证过的实现，
//!   失败记录见 `docs/P0-1-bzip2-尝试记录-2026-11-20.md`。
//! - **我们的口径（I1）**：只解码、不判断恶意；输出上限由调用方给的 `limit` 强制（解压炸弹防线）；
//!   截断/超预算用 `Err` —— "解不开"与"里面没东西"必须两回事。
//!
//! ## 正确性
//! `tests/bzip2_oracle.rs` 对账 CPython `bz2` + 系统 `bzip2` 双 oracle 生成的 fixture。

use std::io::Read;

use bzip2_rs::DecoderReader;
use crate::{ArchiveError, Member, Unpacked};

/// 解 bzip2，支持多流串联。**对外入口**。
///
/// `limit` 是累计输出上限（解压炸弹防线）：超过即 `OutputLimitExceeded`，不 OOM。
pub fn bunzip2(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    if data.len() < 4 || &data[..3] != b"BZh" {
        return Err(ArchiveError::BadMagic);
    }
    let level = data[3];
    if !(b'1'..=b'9').contains(&level) {
        return Err(ArchiveError::Corrupt("bzip2 块大小等级非法"));
    }

    // 验证过的内核解码；边读边查累计上限 —— 超限立刻 Err，不先攒一个可能极大的 Vec。
    let mut reader = DecoderReader::new(data);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            ArchiveError::UnsupportedMethod(format!("bzip2 解码失败: {e}"))
        })?;
        if n == 0 { break; }
        if out.len() + n > limit {
            return Err(ArchiveError::OutputLimitExceeded { limit });
        }
        out.extend_from_slice(&buf[..n]);
    }
    // out 可以是 0 字节：bzip2 空流（14 字节固定序列）解出空成员是合法的，
    // 由上层决定"空成员算不算威胁"，本层不替它判（I1）。
    let mut unpacked = Unpacked::default();
    unpacked.members.push(Member {
        name: "stream".to_string(),
        data: out,
        encrypted: false,
    });
    Ok(unpacked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_magic_is_rejected() {
        assert!(matches!(bunzip2(b"not bzip2", 1024), Err(ArchiveError::BadMagic)));
    }

    #[test]
    fn bad_level_is_rejected() {
        assert!(matches!(bunzip2(b"BZh0garbage", 1024), Err(ArchiveError::Corrupt(_))));
    }
}
