//! WinZip AES-256（zip method 99 / flag bit 6）成员解密。
//!
//! ## 分工
//! 传统 ZipCrypto 由 `r6-zipcrypto` 自研处理；**AES-256 用 `zip` crate 的 aes-crypto
//! feature**（MIT）—— AES-KDF/HMAC 的正确性交给验证过的实现，我们不自己写密码学。
//! 本模块只做：打开 archive → 按成员名定位 → 用候选口令解密 → 返回明文。
//! 判决仍不在这层（I1）：解不开就是解不开，不假装"里面没东西"。
//!
//! ## 为什么需要它
//! `expand_zip` 遇到 method 99 原先明确拒绝（记账但未展开）。43 件真实恶意样本
//! 压成 AES-zip 检出 0/43 —— 缺口在"没解密"，不是"没特征"。
//!
//! ## 正确性
//! `tests/aeszip_oracle.rs` 对账 7z.exe（`7z x -pinfected`）解的明文 sha256，
//! 43 个 fixture。不接受自解自造。

use std::io::Read;

/// 用候选口令解一个 AES 加密成员。
///
/// 返回 `(明文, 命中的口令索引)`。所有口令都失败返回 `None`。
/// `name` 是成员在 zip 里的路径（expand_zip 已拿到）。
pub fn decrypt_aes_member(
    archive: &[u8],
    name: &str,
    passwords: &[Vec<u8>],
) -> Result<Option<(Vec<u8>, usize)>, String> {
    if passwords.is_empty() {
        return Ok(None);
    }
    let cursor = std::io::Cursor::new(archive);
    let mut zip = zip::ZipArchive::new(cursor)
        .map_err(|e| format!("打开 zip 失败: {e}"))?;
    for (idx, pw) in passwords.iter().enumerate() {
        // by_name_decrypt 会在读时验 AES HMAC / CRC，口令错即报错。
        let mut entry = match zip.by_name_decrypt(name, pw) {
            Ok(e) => e,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(_) => continue, // 口令不对，试下一个
        };
        let mut out = Vec::new();
        match entry.read_to_end(&mut out) {
            Ok(_) => return Ok(Some((out, idx))),
            Err(_) => continue, // HMAC/CRC 不符，试下一个
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_password_returns_none() {
        let r = decrypt_aes_member(b"not a zip", "x", &[]).unwrap();
        assert!(r.is_none());
    }
}
