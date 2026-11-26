//! 传统 ZipCrypto（PKZIP 2.0）解密 —— 只用于展开**带口令的容器成员**。
//!
//! 边界（务必守住）：
//! - 只解 ZipCrypto（flag bit 0 置位、bit 6 未置位）。WinZip AES（flag bit 6 / method 99）
//!   **明确拒绝** —— 那是另一套 KDF + HMAC + AES，不在这里假装支持。
//! - 口令由调用方传入（内容通道），逐个候选尝试；**必须**用 CRC32 对账确认解开正确，
//!   对不上就当没解开，绝不猜、绝不降级成"部分可信"。
//! - 只产出字节，不执行任何内容；与上层 deflate 流程共用同一条预算/记账。
//!
//! 算法已在 Python 侧用真实带口令的加密包逐字节验证：
//! 解密后 CRC32 与声明一致，还原出完整 PE（见 2026-11-18 日志）。

/// ZipCrypto 三状态密钥流（标准 PKZIP 2.0）。
struct Keys {
    k0: u32,
    k1: u32,
    k2: u32,
}

/// 单字节 CRC32 步进（等价于 CRC-32/ISO-HDLC 的按位更新）。
fn crc32_byte(crc: u32, b: u8) -> u32 {
    let mut c = crc ^ (b as u32);
    for _ in 0..8 {
        c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
    }
    c
}

impl Keys {
    fn new() -> Self {
        Self { k0: 0x1234_5678, k1: 0x2345_6789, k2: 0x3456_7890 }
    }

    fn init(&mut self, password: &[u8]) {
        for &b in password {
            self.update(b);
        }
    }

    fn update(&mut self, c: u8) {
        self.k0 = crc32_byte(self.k0, c);
        self.k1 = self.k1.wrapping_add(self.k0 & 0xff);
        self.k1 = self.k1.wrapping_mul(134_775_813).wrapping_add(1);
        self.k2 = crc32_byte(self.k2, (self.k1 >> 24) as u8);
    }

    fn decrypt_byte(&mut self, c: u8) -> u8 {
        let temp = (self.k2 | 2) & 0xffff;
        let key = ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8;
        let p = c ^ key;
        self.update(p);
        p
    }
}

/// 解密一个 ZipCrypto 条目的完整数据流（含 12 字节加密头）。
/// 返回**去掉加密头后**的字节（仍是 method 指定的原始/压缩数据）。
pub fn decrypt_stream(payload: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 12 {
        return None;
    }
    let mut keys = Keys::new();
    keys.init(password);
    let mut header = [0u8; 12];
    for (i, slot) in header.iter_mut().enumerate() {
        *slot = keys.decrypt_byte(payload[i]);
    }
    // 12 字节头的最后一字节是校验字节：传统实现用 CRC 高字节，部分实现用 DOS 时间高字节。
    // 这里**不**据此硬拒（两种都见过），最终以调用方对解压结果做 CRC32 对账为准。
    let _ = header;
    let mut out = Vec::with_capacity(payload.len() - 12);
    for &c in &payload[12..] {
        out.push(keys.decrypt_byte(c));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// 黄金向量的密文段（前 200 字节），口令 `infected`。
    /// 期望明文由一份独立的 Python 实现给出，并经 CRC32 + deflate 全量还原验证过。
    /// 这是"外部真值"，不是"自己加密自己解密"的循环论证。
    const CIPHER_HEX: &str = "e6dddec729a112d1e7821cf5a4c2ab184c872e0b97bf91233ac01c2518c773948f58f8632c8f8472495be012c52e9f1b98adaca38660c413cce6e85034119da0c3f36a2917f037cfbf791b2bebef91f7a426a9563ffd0052751a43d6a931713ad63ce6f230a0294622a88297c97de1234f723f75488ad6896a0711b0e2f471b74af365015e9857d8d26ec5ed06201ed703e863b968fc1e214dc966cd9017285a813373bf9e575d8ce5a8ee9c68cdb04650ab619be964a26c4ab720bd8a8db83acf36d1131728b28d";
    const PLAIN_HEX: &str = "e567614a68d1b63492b7d40adc9d795c14551cc0877b412e53f3e8100acdb24c334bd30a8c51282cf228492bf1565281b4a4ac309cd290c2cad24eed302d2becd0c1cc4071b41b3b4c3ab173e8c44a513be877cceccc2e60c9bef74f7e647ef376de7e77e7f766bff376e6edccb02b4a9510455142e1afb151517485ff252bfffe2f3e485162bb6e8c555e8a7c3b510fca783b71e4d469d726e4e6cf9a929f3d236142f6cc99b366278c9f94903f6766c2b49909a9978c4898316be2a45e313151491623f8b2c627";

    #[test]
    fn decrypt_known_entry() {
        let cipher = hex(CIPHER_HEX);
        let expected = hex(PLAIN_HEX);
        let got = decrypt_stream(&cipher, b"infected").unwrap();
        assert_eq!(got.len(), cipher.len() - 12);
        assert_eq!(&got[..], &expected[12..], "明文必须与独立实现一致");
        assert_eq!(&got[..4], &[0xdc, 0x9d, 0x79, 0x5c], "还原出的应是 deflate 数据");
    }

    #[test]
    fn wrong_password_produces_different_bytes() {
        let cipher = hex(CIPHER_HEX);
        let right = decrypt_stream(&cipher, b"infected").unwrap();
        let wrong = decrypt_stream(&cipher, b"wrongpass").unwrap();
        assert_ne!(right, wrong, "错口令必须产出不同字节（上层再用 CRC 拒掉）");
    }

    #[test]
    fn short_payload_rejected() {
        assert!(decrypt_stream(&[0u8; 5], b"infected").is_none());
    }
}
