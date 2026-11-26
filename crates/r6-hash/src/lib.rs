//! 摘要层。零依赖实现（crate 网络与许可尚未定案，见报告 §19-Q7），
//! 但向量全部与标准测试值比对过，不靠"看起来对"。
//!
//! 用途：S1 精确特征、云轨查询键（MalwareBazaar 主键 SHA256，SHA1/MD5 为次级检索）、
//! EvidenceLedger 的哈希链（§6.6）。

#![forbid(unsafe_code)]

pub mod md5;

pub use md5::{md5, Md5, Md5Ctx, MD5_LEN};

pub const SHA256_LEN: usize = 32;
pub const SHA1_LEN: usize = 20;

/// 32 字节摘要。作为签名库与证据链的键使用，因此要求 `Ord`（可排序 → 可用有序表做二分查找）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Sha256([u8; SHA256_LEN]);

/// 20 字节摘要。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Sha1([u8; SHA1_LEN]);

macro_rules! digest_impl {
    ($ty:ident, $len:expr, $name:literal) => {
        impl $ty {
            pub const fn len() -> usize {
                $len
            }

            pub const fn bytes(&self) -> [u8; $len] {
                self.0
            }

            pub fn as_slice(&self) -> &[u8] {
                &self.0
            }

            pub fn hex(&self) -> String {
                let mut s = String::with_capacity($len * 2);
                for b in self.0 {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{b:02x}");
                }
                s
            }

            pub fn from_hex(s: &str) -> Option<Self> {
                if s.len() != $len * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let mut out = [0u8; $len];
                for (i, slot) in out.iter_mut().enumerate() {
                    let hi = s.as_bytes()[i * 2].to_hexdigit();
                    let lo = s.as_bytes()[i * 2 + 1].to_hexdigit();
                    *slot = (hi << 4) | lo;
                }
                Some(Self(out))
            }

            pub fn is_zero(&self) -> bool {
                self.0.iter().all(|b| *b == 0)
            }

            /// 短显示形式，日志与 CLI 用。
            pub fn short(&self) -> String {
                format!("{}…{}", &self.hex()[..6], &self.hex()[$len * 2 - 4..])
            }
        }

        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.hex())
            }
        }

        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", $name, self.short())
            }
        }

        impl std::str::FromStr for $ty {
            type Err = &'static str;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_hex(s).ok_or(concat!(
                    env!("CARGO_PKG_NAME"),
                    ": 摘要十六进制串长度或字符非法"
                ))
            }
        }
    };
}

digest_impl!(Sha256, SHA256_LEN, "Sha256");
digest_impl!(Sha1, SHA1_LEN, "Sha1");

trait AsHexDigit {
    fn to_hexdigit(self) -> u8;
}

impl AsHexDigit for u8 {
    fn to_hexdigit(self) -> u8 {
        match self {
            b'0'..=b'9' => self - b'0',
            b'a'..=b'f' => self - b'a' + 10,
            b'A'..=b'F' => self - b'A' + 10,
            _ => 0,
        }
    }
}

/// 流式上下文。恶意样本常常是大文件，必须支持分块喂入而不是一次性读进内存（§12 内存预算）。
pub struct Digest {
    h: [u32; 8],
    buf: [u8; 64],
    buffered: usize,
    len_bits: u64,
    kind: Kind,
}

#[derive(Clone, Copy)]
enum Kind {
    Sha256,
    Sha1,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Digest {
    fn start(kind: Kind, iv: [u32; 8]) -> Self {
        Self {
            h: iv,
            buf: [0u8; 64],
            buffered: 0,
            len_bits: 0,
            kind,
        }
    }

    pub fn new_sha256() -> Self {
        Self::start(
            Kind::Sha256,
            [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
        )
    }

    pub fn new_sha1() -> Self {
        Self::start(
            Kind::Sha1,
            [
                0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, 0, 0, 0,
            ],
        )
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len_bits = self.len_bits.wrapping_add(data.len() as u64 * 8);
        if self.buffered > 0 {
            let need = 64 - self.buffered;
            let take = need.min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            let mut tmp = [0u8; 64];
            tmp.copy_from_slice(block);
            self.compress(&tmp);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    fn finish_into<const N: usize>(&mut self) -> [u8; N] {
        // padding：0x80 + 若干 0，长度域为 big-endian bit count（SHA-1 占最后 8 字节，
        // SHA-256 的消息长度字段同为 64 bit，写在同一位置）
        let len_bits = self.len_bits;
        self.update_raw_padding(len_bits);

        let mut out = [0u8; N];
        for (i, word) in self.h.iter().enumerate().take(N / 4) {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// 只做 padding，不更新 len_bits（避免自增污染）。
    fn update_raw_padding(&mut self, total_bits: u64) {
        // 需要 (buffered + p + 8) % 64 == 0，其中 p 为 0x80 + 补零的字节数，1 ≤ p ≤ 64
        let p = if self.buffered <= 55 {
            56 - self.buffered
        } else {
            120 - self.buffered
        };
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        pad[p..p + 8].copy_from_slice(&total_bits.to_be_bytes());

        // 手动喂入，不复用 update()（否则 len_bits 会被重复计入）
        let mut data = &pad[..p + 8];
        while !data.is_empty() {
            let take = (64 - self.buffered).min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buffered = 0;
            }
        }
    }

    pub fn finish_sha256(&mut self) -> Sha256 {
        Sha256(self.finish_into())
    }

    pub fn finish_sha1(&mut self) -> Sha1 {
        Sha1(self.finish_into())
    }

    fn compress(&mut self, block: &[u8; 64]) {
        // SHA-1 需要 80 个消息字，SHA-256 需要 64 个，共用同一缓冲
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        match self.kind {
            Kind::Sha256 => self.compress256(&mut w),
            Kind::Sha1 => self.compress1(&mut w),
        }
    }

    fn compress256(&mut self, w: &mut [u32; 80]) {
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let deltas = [a, b, c, d, e, f, g, h];
        for (slot, delta) in self.h.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    // SHA-1 的轮函数按 FIPS 180 的写法以索引访问 w[i]，改成迭代器会让实现偏离规范、更难核对
    #[allow(clippy::needless_range_loop)]
    fn compress1(&mut self, w: &mut [u32; 80]) {
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let mut h = [0u32; 5];
        h.copy_from_slice(&self.h[..5]);
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            // 标准是 C = ROTL(B,30)、B = A（轮转跟着 B 走，不是跟着 A 走）
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        let vals = [a, b, c, d, e];
        for (slot, v) in h.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(v);
        }
        self.h[..5].copy_from_slice(&h);
    }
}

pub fn sha256(data: &[u8]) -> Sha256 {
    let mut d = Digest::new_sha256();
    d.update(data);
    d.finish_sha256()
}

pub fn sha1(data: &[u8]) -> Sha1 {
    let mut d = Digest::new_sha1();
    d.update(data);
    d.finish_sha1()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 外部 oracle 向量（由 CPython hashlib 生成，非本实现输出）。
    /// 覆盖：空输入、单块、padding 的边界长度（55/56/64/65/119）、512 位标准串
    /// —— 1e6 字节的多块用例见 matches_million_byte_vector，它专门验证 64 位长度域。
    fn vectors() -> Vec<(Vec<u8>, &'static str, &'static str)> {
        vec![
            (
                b"".to_vec(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            ),
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "a9993e364706816aba3e25717850c26c9cd0d89d",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (
                vec![b'A'; 55],
                "8963cc0afd622cc7574ac2011f93a3059b3d65548a77542a1559e3d202e6ab00",
                "5021b3d42aa093bffc34eedd7a1455f3624bc552",
            ),
            (
                vec![b'B'; 56],
                "821c30ffb748ac6d776ad4972a6cbc7ca32e6aaf63b68808e7fe92321dfbb6b8",
                "021f99328a6a79566f055914466ae1654d16ab01",
            ),
            (
                vec![b'C'; 64],
                "27d926a6708d6769d97d065e7a5a860ab496eab272c03d1cebc55ec71b954fa2",
                "15e762b2667aa87c563ca15f253f7288f9d4e235",
            ),
            (
                vec![b'D'; 65],
                "8962877bcbfa6624156431148a6669e5ef6002da24404f435814cd7a2a253ddd",
                "7e76db8c50c7f0c01a7200b9c231496e0637426e",
            ),
            (
                vec![b'E'; 119],
                "118d248ae5bc36d8b63881e6325152e3b08cc29bcfc4f2a2520875a6205e9a05",
                "30237e1eb4f4866ade6b842187ac9269f2d346b6",
            ),
        ]
    }

    #[test]
    fn matches_external_oracle_vectors() {
        for (input, sha256_expect, sha1_expect) in vectors() {
            let a = sha256(&input).hex();
            assert_eq!(a, sha256_expect, "SHA-256 不匹配，输入长度 {}", input.len());
            let b = sha1(&input).hex();
            assert_eq!(b, sha1_expect, "SHA-1 不匹配，输入长度 {}", input.len());
        }
    }

    #[test]
    fn matches_million_byte_vector() {
        let data = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256(&data).hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(
            sha1(&data).hex(),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn chunking_does_not_change_result() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let whole = sha256(&big);
        let mut d = Digest::new_sha256();
        for chunk in big.chunks(997) {
            d.update(chunk);
        }
        assert_eq!(d.finish_sha256(), whole);

        let mut d1 = Digest::new_sha1();
        for chunk in big.chunks(1024) {
            d1.update(chunk);
        }
        assert_eq!(d1.finish_sha1(), sha1(&big));
    }

    #[test]
    fn boundary_lengths_padding() {
        // 恰好落在 padding 分支边界上的长度：流式与整体必须一致
        for len in [0usize, 55, 56, 63, 64, 65, 119, 120, 127, 128] {
            let data = vec![0x61u8; len];
            let a = sha256(&data);
            let mut d = Digest::new_sha256();
            d.update(&data);
            assert_eq!(a, d.finish_sha256(), "len {len}");
        }
    }

    #[test]
    fn hex_roundtrip_and_validation() {
        let h = sha256(b"ring6");
        let s = h.hex();
        assert_eq!(Sha256::from_hex(&s).unwrap(), h);
        assert!(Sha256::from_hex(&s[..63]).is_none());
        assert!(Sha256::from_hex("zz").is_none());
        assert_eq!(h.to_string(), s);
        assert!(Sha256::default().is_zero());
    }
}

// ————————————————————————————— CRC-32 —————————————————————————————

fn crc32_step(mut crc: u32, data: &[u8]) -> u32 {
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// IEEE 802.3 CRC-32（反射多项式 0xEDB88320）。zip 校验、cab、样本完整性都要用。
pub fn crc32(data: &[u8]) -> u32 {
    crc32_step(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// 流式 CRC-32，供大文件分块喂入。
#[derive(Clone, Copy)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc32_step(self.0, data);
    }

    pub const fn finish(self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

#[cfg(test)]
mod crc_tests {
    use super::*;

    #[test]
    fn crc32_known_vectors() {
        // 标准校验串
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn crc32_streaming_matches_one_shot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut s = Crc32::new();
        for chunk in data.chunks(997) {
            s.update(chunk);
        }
        assert_eq!(s.finish(), crc32(&data));
    }
}
