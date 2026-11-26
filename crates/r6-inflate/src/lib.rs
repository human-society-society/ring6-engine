//! Ring6 自研 DEFLATE 解码器（RFC 1951 raw stream）。
//!
//! 为什么自研：报告 §13.1 的许可矩阵把 libclamav / Unicorn 判成了"不能内嵌"（GPL/LGPL），
//! 而容器展开是本地轨的必备能力，不该被一个第三方解码器卡住。这里只做**解码** —— 解压是
//! 只读、无副作用、可完全界定的操作，没有格式写兼容风险。
//!
//! 三条纪律：
//! - **输出上限必须由调用方给出**：deflate 能把 4 GB 零压成几十 KB（解压炸弹）。超限是错误，不是 OOM。
//! - **只读借用输入**，所有长度字段走 checked 算术，越界一律 `Err` 而不是 panic。
//! - **正确性由外部 oracle 认定**：`tests/oracle.rs` 对账 CPython `zlib` 生成的 fixture，
//!   不接受"我的解码器解我自己造的流"作为通过证据。

#![forbid(unsafe_code)]

use std::fmt;

/// Huffman 码长上限（RFC 1951 §3.2.7：lit/len 与 dist 都不超过 15 位）。
pub const MAX_BITS: usize = 15;
/// 回引窗口。
pub const WINDOW: usize = 32768;
pub const MIN_MATCH: usize = 3;
pub const MAX_MATCH: usize = 258;
/// 允许解压到的默认上限。调用方几乎都该传自己的更小值。
pub const DEFAULT_MAX_OUTPUT: usize = 256 * 1024 * 1024;

/// 长度码 257..=285 的基数（下标 = sym - 257）。
///
/// 与 `LEN_EXTRA` 的分组必须严格自洽：8 个 0 extra 码（3..=10）、4 个 1 extra（11,13,15,17）、
/// 4 个 2 extra（19,23,27,31）、4 个 3 extra（35,43,51,59）、4 个 4 extra（67,83,99,115）、
/// 4 个 5 extra（131,163,195,227）、最后 258。这张表被 CPython zlib 的码流对账钉住 ——
/// 手写测试里只用到前 9 个值，抄错后面 20 个值时单元测试全绿、oracle 才红。
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// 距离码 0..=29 的基数。
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// 码长表的符号顺序（RFC 1951 §3.2.7）。
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    /// 流被截断：位读取越过输入末尾。
    UnexpectedEof,
    BadBlockType(u8),
    StoredLengthInconsistent {
        len: u16,
        nlen: u16,
    },
    TooManySymbols {
        hlit: usize,
        hdist: usize,
    },
    InvalidCodeLengths(&'static str),
    InvalidBitLengthRepeat(u16),
    InvalidLiteralLength(u16),
    InvalidDistance(u16),
    DistanceTooFar {
        dist: usize,
        have: usize,
    },
    OutputLimitExceeded {
        limit: usize,
    },
    BadWrapper(&'static str),
    /// MSZIP 分块流的块首不是签名 0x4B43 —— 说明这根本不是 MSZIP 文件夹
    /// （LZX/Quantum 会被走到这里），必须报错而不是"解出点算什么算什么"。
    BadMszipSignature {
        pos: usize,
        got: u16,
    },
}

impl fmt::Display for InflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use InflateError::*;
        match self {
            UnexpectedEof => f.write_str("压缩流被截断"),
            BadBlockType(t) => write!(f, "保留的块类型 BTYPE={t}"),
            StoredLengthInconsistent { len, nlen } => {
                write!(f, "stored 块 LEN={len} 与 NLEN={nlen} 不互补")
            }
            TooManySymbols { hlit, hdist } => write!(f, "符号数越界：HLIT={hlit} HDIST={hdist}"),
            InvalidCodeLengths(why) => write!(f, "码长表非法：{why}"),
            InvalidBitLengthRepeat(sym) => write!(f, "码长重复符 {sym} 用法非法"),
            InvalidLiteralLength(sym) => write!(f, "长度码 {sym} 越界"),
            InvalidDistance(sym) => write!(f, "距离码 {sym} 越界"),
            DistanceTooFar { dist, have } => {
                write!(f, "回引距离 {dist} 超出已产出的 {have} 字节")
            }
            OutputLimitExceeded { limit } => write!(f, "解压结果超过上限 {limit} 字节"),
            BadWrapper(why) => write!(f, "封装层非法：{why}"),
            BadMszipSignature { pos, got } => {
                write!(
                    f,
                    "偏移 {pos} 处不是 MSZIP 块首（读到 {got:#06x}，应为 0x4B43）"
                )
            }
        }
    }
}

impl std::error::Error for InflateError {}

/// 位读取器：DEFLATE 是低位优先（LSB-first）。
struct Bits<'a> {
    data: &'a [u8],
    /// 已消费的位数
    at: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn bit(&mut self) -> Result<u32, InflateError> {
        let byte = self.at >> 3;
        let idx = self.at & 7;
        let b = *self.data.get(byte).ok_or(InflateError::UnexpectedEof)?;
        self.at += 1;
        Ok(((b >> idx) & 1) as u32)
    }

    /// 一次取 `n` 位（低位在前）。`n <= 24`，够覆盖本格式所有字段。
    fn take(&mut self, n: u8) -> Result<u32, InflateError> {
        let mut v = 0u32;
        for i in 0..n {
            v |= self.bit()? << i;
        }
        Ok(v)
    }

    fn align(&mut self) {
        let rem = self.at & 7;
        if rem != 0 {
            self.at += 8 - rem;
        }
    }

    fn byte(&mut self) -> Result<u8, InflateError> {
        let idx = self.at >> 3;
        let b = *self.data.get(idx).ok_or(InflateError::UnexpectedEof)?;
        self.at += 8;
        Ok(b)
    }
}

/// 规范式 Huffman 表：只存"每个长度的码数"与按规范序排好的符号。
/// 解码走逐位推进 + 区间判断，不需要显式建码，因此没有补码/短码的实现分歧。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Huff {
    counts: [u16; MAX_BITS + 2],
    symbols: Vec<u16>,
}

impl Huff {
    /// 由码长数组建表。全零（该表没有码）合法：距离表常有"本块无回引"的情形。
    fn from_lengths(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_BITS + 2];
        for &l in lengths {
            if l as usize > MAX_BITS {
                return Err(InflateError::InvalidCodeLengths("码长超过 15 位"));
            }
            counts[l as usize] += 1;
        }
        let mut h = Self {
            counts,
            symbols: vec![0u16; lengths.len()],
        };
        if counts[0] as usize == lengths.len() {
            return Ok(h); // 空表
        }
        let mut offs = [0u16; MAX_BITS + 2];
        for l in 1..=MAX_BITS {
            offs[l + 1] = offs[l] + h.counts[l];
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let i = offs[l as usize] as usize;
                if i >= h.symbols.len() {
                    return Err(InflateError::InvalidCodeLengths("符号槽位越界"));
                }
                h.symbols[i] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(h)
    }

    /// Kraft 残量：0 = 完整码；>0 = 有富余（仅距离表的单码特例允许）；<0 = 超发。
    fn residual(&self) -> i32 {
        let mut left = 1i32;
        for l in 1..=MAX_BITS {
            left = (left << 1) - self.counts[l] as i32;
            if left < 0 {
                return left; // 超发，越往后越负，提前退出即可
            }
        }
        left
    }

    fn nonzero_codes(&self) -> usize {
        self.counts[1..=MAX_BITS].iter().map(|c| *c as usize).sum()
    }

    /// 校验码集合法。`allow_single` 对应 deflate 的合法角落：距离表只给一个码时允许不完整。
    fn validate(&self, allow_single: bool) -> Result<(), InflateError> {
        if self.counts[0] as usize == self.symbols.len() {
            return Ok(()); // 空表（本块没有该类码）
        }
        let left = self.residual();
        if left < 0 {
            return Err(InflateError::InvalidCodeLengths("码集超发（Kraft 和 > 1）"));
        }
        if left > 0 && !(allow_single && self.nonzero_codes() == 1) {
            return Err(InflateError::InvalidCodeLengths("码集不完整"));
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.counts[0] as usize == self.symbols.len()
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, InflateError> {
        if self.is_empty() {
            return Err(InflateError::InvalidCodeLengths("对空表解码"));
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            code |= bits.bit()? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                let slot = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(slot)
                    .copied()
                    .ok_or(InflateError::InvalidCodeLengths("符号槽位越界"));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(InflateError::InvalidCodeLengths("15 位内未命中任何码"))
    }
}

/// 一块的解码状态：两张表。
struct Block {
    litlen: Huff,
    dist: Huff,
}

impl Block {
    /// 固定 Huffman 块（BTYPE=01）的表，按 RFC 1951 §3.2.6 直接生成。
    fn fixed() -> Self {
        let mut lengths = vec![0u8; 288];
        for (i, v) in lengths.iter_mut().enumerate() {
            *v = match i {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        let litlen = Huff::from_lengths(&lengths).expect("固定 lit/len 表必须合法");
        let dl = vec![5u8; 30];
        let dist = Huff::from_lengths(&dl).expect("固定 dist 表必须合法");
        Self { litlen, dist }
    }

    /// 动态 Huffman 块头（BTYPE=10）。
    fn dynamic(bits: &mut Bits<'_>) -> Result<Self, InflateError> {
        let hlit = bits.take(5)? as usize + 257;
        let hdist = bits.take(5)? as usize + 1;
        let hclen = bits.take(4)? as usize + 4;
        if hlit > 286 || hdist > 30 {
            return Err(InflateError::TooManySymbols { hlit, hdist });
        }
        let mut cl = vec![0u8; 19];
        for i in 0..hclen {
            cl[CLEN_ORDER[i]] = bits.take(3)? as u8;
        }
        let clen = Huff::from_lengths(&cl)?;
        clen.validate(false)?;
        let total = hlit + hdist;
        let mut lengths = vec![0u8; total];
        let mut i = 0usize;
        let mut prev = 0u8;
        while i < total {
            let sym = clen.decode(bits)?;
            match sym {
                0..=15 => {
                    lengths[i] = sym as u8;
                    prev = sym as u8;
                    i += 1;
                }
                16 => {
                    // 前一个码长再重复 3..=6 次
                    if prev == 0 {
                        return Err(InflateError::InvalidBitLengthRepeat(16));
                    }
                    let rep = 3 + bits.take(2)? as usize;
                    if i + rep > total {
                        return Err(InflateError::InvalidBitLengthRepeat(16));
                    }
                    for _ in 0..rep {
                        lengths[i] = prev;
                        i += 1;
                    }
                }
                17 => {
                    let rep = 3 + bits.take(3)? as usize;
                    if i + rep > total {
                        return Err(InflateError::InvalidBitLengthRepeat(17));
                    }
                    i += rep; // 保持 0
                    prev = 0;
                }
                18 => {
                    let rep = 11 + bits.take(7)? as usize;
                    if i + rep > total {
                        return Err(InflateError::InvalidBitLengthRepeat(18));
                    }
                    i += rep;
                    prev = 0;
                }
                other => return Err(InflateError::InvalidBitLengthRepeat(other)),
            }
        }
        let (ll, dd) = lengths.split_at(hlit);
        let litlen = Huff::from_lengths(ll)?;
        litlen.validate(false)?;
        let dist = Huff::from_lengths(dd)?;
        dist.validate(true)?;
        Ok(Self { litlen, dist })
    }

    fn body(
        &self,
        bits: &mut Bits<'_>,
        out: &mut Vec<u8>,
        limit: usize,
    ) -> Result<(), InflateError> {
        loop {
            let sym = self.litlen.decode(bits)?;
            if sym < 256 {
                push(out, sym as u8, limit)?;
                continue;
            }
            if sym == 256 {
                return Ok(());
            }
            let li = (sym - 257) as usize;
            let base = *LEN_BASE
                .get(li)
                .ok_or(InflateError::InvalidLiteralLength(sym))?;
            let len = base as usize + bits.take(LEN_EXTRA[li])? as usize;
            let di = self.dist.decode(bits)? as usize;
            let dbase = *DIST_BASE
                .get(di)
                .ok_or(InflateError::InvalidDistance(di as u16))?;
            let dist = dbase as usize + bits.take(DIST_EXTRA[di])? as usize;
            if dist == 0 || dist > out.len() {
                return Err(InflateError::DistanceTooFar {
                    dist,
                    have: out.len(),
                });
            }
            // 逐字节复制：dist < len 时必须允许自重叠（游程扩展就是这么来的）
            let start = out.len() - dist;
            for k in 0..len {
                let b = out[start + k];
                push(out, b, limit)?;
            }
        }
    }
}

fn push(out: &mut Vec<u8>, b: u8, limit: usize) -> Result<(), InflateError> {
    if out.len() >= limit {
        return Err(InflateError::OutputLimitExceeded { limit });
    }
    out.push(b);
    Ok(())
}

/// 解 raw DEFLATE 流。`max_output` 是硬上限，超限即错误（解压炸弹防线）。
pub fn inflate(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let mut out = Vec::new();
    inflate_into(data, &mut out, max_output)?;
    Ok(out)
}

/// 解**一个** deflate 块并追加到 `out`，返回该块的 BFINAL 位。
/// 位流位置留在 `bits` 里，由调用方决定块与块之间怎么衔接。
fn one_block(bits: &mut Bits<'_>, out: &mut Vec<u8>, limit: usize) -> Result<bool, InflateError> {
    let final_block = bits.bit()? == 1;
    let btype = bits.take(2)? as u8;
    match btype {
        0 => {
            // stored：LEN/NLEN 之前必须先回到字节边界（此刻还差 5 位）
            bits.align();
            let len = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
            let nlen = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
            if len != !nlen {
                return Err(InflateError::StoredLengthInconsistent { len, nlen });
            }
            let start = bits.at / 8;
            let end = start
                .checked_add(len as usize)
                .ok_or(InflateError::UnexpectedEof)?;
            if end > bits.data.len() {
                return Err(InflateError::UnexpectedEof);
            }
            let raw = &bits.data[start..end];
            if out.len() + raw.len() > limit {
                return Err(InflateError::OutputLimitExceeded { limit });
            }
            out.extend_from_slice(raw);
            bits.at = end * 8;
        }
        1 => Block::fixed().body(bits, out, limit)?,
        2 => Block::dynamic(bits)?.body(bits, out, limit)?,
        t => return Err(InflateError::BadBlockType(t)),
    }
    Ok(final_block)
}

/// 解到调用方缓冲的尾部（追加）。返回本次产出的字节数。
pub fn inflate_into(
    data: &[u8],
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<usize, InflateError> {
    let produced_at = out.len();
    let mut bits = Bits::new(data);
    loop {
        let final_block = one_block(&mut bits, out, max_output)?;
        if final_block {
            break;
        }
    }
    Ok(out.len() - produced_at)
}

/// 解**一条** raw DEFLATE 流，返回 `(消耗的输入字节数, 产出的字节数)`。
///
/// 与 [`inflate_into`] 的唯一区别是多报一个"读到哪了"。gzip 的尾部要跳过 CRC32+ISIZE
/// 才能接着解下一个成员（RFC 1952 允许多成员拼接），而 `inflate_into` 把位流位置吃掉了，
/// 调用方无从得知边界。deflate 结束后流内 padding 到字节边界，
/// 所以 `bits.at` 向上取整到字节就是下一个字段的起点。
pub fn inflate_stream(
    data: &[u8],
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(usize, usize), InflateError> {
    let produced_at = out.len();
    let mut bits = Bits::new(data);
    loop {
        let final_block = one_block(&mut bits, out, max_output)?;
        if final_block {
            break;
        }
    }
    let consumed = bits.at.div_ceil(8).min(data.len());
    Ok((consumed, out.len() - produced_at))
}

/// MSZIP 分块的签名：u16 小端 0x4B43（写到盘上是 `43 4B`，读起来像 "CK"）。
pub const MSZIP_SIGNATURE: u16 = 0x4B43;

/// 一条完整的 deflate 流（若干块，直到 BFINAL）。
fn stream(bits: &mut Bits<'_>, out: &mut Vec<u8>, limit: usize) -> Result<(), InflateError> {
    loop {
        if one_block(bits, out, limit)? {
            return Ok(());
        }
    }
}

/// 解 MSZIP 流（CAB 文件夹里的压缩数据）。
///
/// **实测口径**（对 Microsoft `makecab` 产出的真实 CAB 量的，不是照抄文档印象）：
/// 每个 CFDATA 块以 `KC` 开头，其后是**一整条可以多块的 deflate 流**，块与块之间
/// **位流连续**、不重新对齐、也不重复签名。第一版实现按"一个签名配一个块、块后回到
/// 字节边界"来解，结果真实包里 32768 字节的块只解出 19256 字节就撞上"下一个签名"的
/// 位置不对 —— 看起来像 fixture 坏了，实际是我把封装猜错了。
///
/// 窗口跨块共享：CAB 的成员在同一个文件夹里是**固实**的，所以 `out` 由调用方跨
/// CFDATA 累积，后一块可以回引前一块的字节。
pub fn inflate_mszip_into(
    raw: &[u8],
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<usize, InflateError> {
    let produced_at = out.len();
    if raw.is_empty() {
        return Ok(0);
    }
    let mut bits = Bits::new(raw);
    loop {
        // 签名前有上一块的 padding 位，先回到字节边界
        bits.align();
        let lo = bits.byte()?;
        let hi = bits.byte()?;
        let sig = u16::from_le_bytes([lo, hi]);
        if sig != MSZIP_SIGNATURE {
            return Err(InflateError::BadMszipSignature {
                pos: (bits.at / 8).saturating_sub(2),
                got: sig,
            });
        }
        stream(&mut bits, out, max_output)?;
        // 一个 CFDATA 块里可以有**多条**以 KC 开头的流（编码器每铺满 32KB 窗口就重启一条），
        // 但尾部的对齐填充不算新流 —— 只有"还剩得下一个签名"才继续，否则 EOF 不是错误。
        let next = bits.at.div_ceil(8);
        if next + 2 > raw.len() || u16_at(raw, next) != MSZIP_SIGNATURE {
            break;
        }
    }
    Ok(out.len() - produced_at)
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() {
        return 0;
    }
    u16::from_le_bytes([d[o], d[o + 1]])
}

pub fn inflate_mszip(raw: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let mut out = Vec::new();
    inflate_mszip_into(raw, &mut out, max_output)?;
    Ok(out)
}

/// 解 zlib 封装（RFC 1950）：剥两字节头，解 raw deflate。Adler-32 不校验（只用作结构剥离）。
pub fn inflate_zlib(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let cmf = *data.first().ok_or(InflateError::UnexpectedEof)?;
    let flg = *data.get(1).ok_or(InflateError::UnexpectedEof)?;
    if (cmf & 0x0f) != 8 {
        return Err(InflateError::BadWrapper("CM 不是 deflate(8)"));
    }
    if !((cmf as u16) << 8 | flg as u16).is_multiple_of(31) {
        return Err(InflateError::BadWrapper("FCHECK 不通过"));
    }
    if flg & 0x20 != 0 {
        return Err(InflateError::BadWrapper("带字典的 zlib 流未支持"));
    }
    let rest = data.get(2..).ok_or(InflateError::UnexpectedEof)?;
    inflate(rest, max_output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手写位流工具：把符号序列编成 fixed 块。编码表按 §3.2.6 独立写死，与库里的表构造
    /// 互为对照（两处都错才会让测试假绿）。
    ///
    /// 关键点位序规矩（§3.1.1）：**Huffman 码从最高位开始 packed**，而长度/距离的 extra 位
    /// 与普通数据位是低位在前。混过来就是 `DistanceTooFar` 那种莫名其妙的失败。
    fn push_code(bits: &mut Vec<u8>, code: u32, len: u32) {
        for i in (0..len).rev() {
            bits.push(((code >> i) & 1) as u8);
        }
    }

    fn push_data(bits: &mut Vec<u8>, value: u32, len: u8) {
        for i in 0..len {
            bits.push(((value >> i) & 1) as u8);
        }
    }

    fn fixed_stream(symbols: &[u16]) -> Vec<u8> {
        let mut bits: Vec<u8> = vec![1, 1, 0]; // BFINAL=1, BTYPE=01（数据位，低位在前）
        for &s in symbols {
            let (code, len) = match s {
                0..=143 => (0x30u32 + s as u32, 8u32),
                144..=255 => (0x190 + s as u32 - 144, 9),
                256..=279 => (s as u32 - 256, 7),
                280..=287 => (0xC0 + s as u32 - 280, 8),
                _ => panic!("测试只编码字面量与结束符"),
            };
            push_code(&mut bits, code, len);
        }
        pack(&bits)
    }

    fn pack(bits: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; bits.len() / 8 + 1];
        for (i, &b) in bits.iter().enumerate() {
            if b == 1 {
                out[i / 8] |= 1 << (i % 8);
            }
        }
        out
    }

    #[test]
    fn fixed_block_decodes_literals() {
        let data = fixed_stream(&[b'h' as u16, b'i' as u16, 256]);
        assert_eq!(inflate(&data, 1024).unwrap(), b"hi".to_vec());
    }

    #[test]
    fn self_overlapping_match_expands_run() {
        // 字面量 'a' + 长度码 258（len=4，0 个 extra 位）+ 距离码 0（dist=1）+ 结束符
        let mut bits: Vec<u8> = vec![1, 1, 0];
        push_code(&mut bits, 0x30 + 97, 8);
        push_code(&mut bits, 2, 7); // 长度符号 258
        push_code(&mut bits, 0, 5); // 距离符号 0
        push_code(&mut bits, 0, 7); // 结束符 256
        assert_eq!(inflate(&pack(&bits), 64).unwrap(), b"aaaaa".to_vec());

        // 带 extra 位的一条：长度码 265（base 11, 1 extra）+ 距离码 2（base 3, 0 extra）
        // 先写 "abc" 三个字面量，再回引 3 距离、长度 12 → 应得到 "abc" + "abcabcabcabc"
        let mut bits2: Vec<u8> = vec![1, 1, 0];
        for c in b"abc" {
            push_code(&mut bits2, 0x30 + *c as u32, 8);
        }
        push_code(&mut bits2, 265 - 256, 7); // 9
        push_data(&mut bits2, 1, 1); // extra=1 → len = 11+1 = 12
        push_code(&mut bits2, 2, 5); // dist 码 2 → base 3
        push_code(&mut bits2, 0, 7);
        let got = inflate(&pack(&bits2), 64).unwrap();
        assert_eq!(got.len(), 15, "3 字面量 + 长度 12 的回引");
        assert_eq!(got, b"abcabcabcabcabc".to_vec());
    }

    #[test]
    fn stored_block_round_trips_and_checks_nlen() {
        let mut v = vec![0x01u8]; // BFINAL=1, BTYPE=00
        v.extend_from_slice(&3u16.to_le_bytes());
        v.extend_from_slice(&(!3u16).to_le_bytes());
        v.extend_from_slice(b"abc");
        assert_eq!(inflate(&v, 1024).unwrap(), b"abc".to_vec());

        let mut bad = v.clone();
        bad[4] = 9; // NLEN 高字节被改 → 0x09FC
        assert_eq!(
            inflate(&bad, 1024),
            Err(InflateError::StoredLengthInconsistent { len: 3, nlen: 2556 })
        );
    }

    #[test]
    fn output_limit_is_hard_not_best_effort() {
        let mut syms = vec![b'a' as u16; 40];
        syms.push(256);
        let data = fixed_stream(&syms);
        assert_eq!(
            inflate(&data, 8),
            Err(InflateError::OutputLimitExceeded { limit: 8 })
        );
        // 恰好等于上限时应当成功（上限语义是"可达"，不是"严格小于"）
        assert_eq!(inflate(&data, 40).unwrap().len(), 40);
    }

    #[test]
    fn every_truncation_point_errors_instead_of_panicking() {
        let data = fixed_stream(&[b'a' as u16, b'b' as u16, 256]);
        for cut in 0..data.len() {
            let r = inflate(&data[..cut], 1024);
            assert!(r.is_err(), "截断到 {cut} 却成功了");
        }
    }

    #[test]
    fn bad_block_type_is_reported() {
        let v = vec![0b0000_0111u8, 0, 0, 0]; // BFINAL=1, BTYPE=11（保留）
        assert_eq!(inflate(&v, 16), Err(InflateError::BadBlockType(3)));
    }

    #[test]
    fn canonical_build_orders_symbols_by_length_then_value() {
        // 完整码 [1,2,2]：长度 1 的符号必须占第一个槽位
        let h = Huff::from_lengths(&[1, 2, 2]).unwrap();
        assert_eq!(h.residual(), 0, "该码集是完整的");
        assert_eq!(h.symbols[0], 0);
        assert_eq!(h.symbols[1], 1);
        assert_eq!(h.symbols[2], 2);
        h.validate(false).expect("完整码应通过校验");

        // 四个等长码同样完整
        let h4 = Huff::from_lengths(&[2, 2, 2, 2]).unwrap();
        assert_eq!(h4.residual(), 0);
        // 超发：三个 1 位码塞不进 2 个位置
        let over = Huff::from_lengths(&[1, 1, 1]).unwrap();
        assert!(over.residual() < 0);
        assert!(over.validate(false).is_err());
    }

    #[test]
    fn incomplete_litlen_is_rejected_but_single_dist_code_is_legal() {
        // 不完整（残余 > 0，且非单码）：lit/len 表必须拒绝
        let partial = Huff::from_lengths(&[1, 0, 0, 0]).unwrap();
        assert!(partial.residual() > 0);
        assert!(partial.validate(false).is_err(), "lit/len 表不允许不完整");
        // 单码距离表是 deflate 的合法角落
        assert!(partial.validate(true).is_ok(), "距离表单码应被接受");
        // 两个码且残余 > 0 → 仍然非法
        let two = Huff::from_lengths(&[2, 0, 0, 2]).unwrap();
        assert!(two.validate(true).is_err(), "双码不完整不能蒙混成单码特例");
    }

    #[test]
    fn zlib_wrapper_is_stripped_and_validated() {
        let mut z = vec![0x78u8, 0x9C];
        z.extend_from_slice(&fixed_stream(&[b'x' as u16, 256]));
        assert_eq!(inflate_zlib(&z, 64).unwrap(), b"x".to_vec());
        z[1] = 0x00; // FCHECK 失败
        assert!(matches!(
            inflate_zlib(&z, 64),
            Err(InflateError::BadWrapper(_))
        ));
    }

    #[test]
    fn length_and_distance_tables_are_contiguous_and_bounded() {
        // 码值区间必须首尾相接：base[i] + (2^extra[i] - 1) + 1 == base[i+1]。
        // 这正是 oracle 抓到过的那类错误的正面防御 —— 表抄错时单元测试照样绿。
        for i in 0..LEN_BASE.len() - 2 {
            let span = 1u32 << LEN_EXTRA[i];
            assert_eq!(
                LEN_BASE[i] as u32 + span - 1 + 1,
                LEN_BASE[i + 1] as u32,
                "长度码 {i} 与 {} 的区间不连续",
                i + 1
            );
        }
        // 最后一个区间是格式里唯一的"重叠角落"：码 284（base 227，5 extra）覆盖 227..=258，
        // 而码 285 恰好等于 258。所以这里不能用首尾相接的循环去检查它。
        assert_eq!((227u32 + (1 << LEN_EXTRA[27]) - 1) as usize, MAX_MATCH);
        assert_eq!(LEN_BASE[LEN_BASE.len() - 1], MAX_MATCH as u16);
        assert_eq!(LEN_BASE[0], MIN_MATCH as u16);

        for i in 0..DIST_BASE.len() - 1 {
            let span = 1u32 << DIST_EXTRA[i];
            assert_eq!(
                DIST_BASE[i] as u32 + span - 1 + 1,
                DIST_BASE[i + 1] as u32,
                "距离码 {i} 与 {} 的区间不连续",
                i + 1
            );
        }
        // 距离表顶到窗口边界：最后一个码（29）覆盖 24577..=32768，恰为 32 KB 窗口。
        assert_eq!(
            DIST_BASE[DIST_BASE.len() - 1] as usize + (1usize << DIST_EXTRA[29]) - 1,
            WINDOW
        );
    }

    #[test]
    fn garbage_inputs_never_panic() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for round in 0..3000 {
            let mut v = Vec::new();
            let n = 1 + (round % 37);
            for i in 0..n {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let _ = i;
                v.push((state >> 33) as u8);
            }
            let _ = inflate(&v, 4096); // 只要求不 panic
            let _ = inflate_zlib(&v, 4096);
        }
    }

    /// 把一个（或几个）已编好的 deflate 块包成 MSZIP 的样子：`KC` + 块字节。
    fn framed(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.extend_from_slice(&MSZIP_SIGNATURE.to_le_bytes());
            out.extend_from_slice(c);
        }
        out
    }

    fn literals(s: &[u8]) -> Vec<u8> {
        let mut symbols: Vec<u16> = s.iter().map(|b| *b as u16).collect();
        symbols.push(256);
        fixed_stream(&symbols)
    }

    #[test]
    fn mszip_frame_with_a_single_block_decodes() {
        let raw = framed(&[literals(b"ring6")]);
        assert_eq!(inflate_mszip(&raw, 1024).unwrap(), b"ring6".to_vec());
    }

    /// **跨块共享窗口**才是 MSZIP 的重点：第二块回引第一块的字节。
    /// 如果实现把每个 CFDATA 当成独立流，这里必然 `DistanceTooFar`。
    #[test]
    fn later_chunk_reaches_back_into_the_previous_one() {
        let first = literals(b"ABCD");
        // 第二块：字面量 'Z'，然后回引距离 5、长度 3 → 只能从上一块的输出里取
        let mut bits = vec![1, 1, 0];
        push_code(&mut bits, 0x30 + b'Z' as u32, 8);
        push_code(&mut bits, 257 + 1, 7); // 长度 4（base 3 + 1 extra=0 → 4）
        push_code(&mut bits, 4, 5); // 距离码 4 → dist = 5
        push_code(&mut bits, 0, 7); // 结束符
        let second = pack(&bits);
        let raw = framed(&[first, second]);
        let got = inflate_mszip(&raw, 1024).unwrap();
        assert_eq!(got, b"ABCDZABCD".to_vec(), "跨块回引没生效：{got:?}");
    }

    #[test]
    fn missing_signature_is_an_error_not_a_guess() {
        let mut raw = framed(&[literals(b"x")]);
        raw[0] = b'Q'; // 坏签名
        assert!(matches!(
            inflate_mszip(&raw, 1024),
            Err(InflateError::BadMszipSignature { .. })
        ));
        // 空输入什么都不是，但也不许 panic
        assert_eq!(inflate_mszip(&[], 16).unwrap().len(), 0);
    }

    /// 输出上限是错误不是 OOM（解压炸弹防线的同一套规矩）。
    #[test]
    fn mszip_respects_the_output_limit() {
        // 200 个字面量：不需要新编解码技巧，先用已验证的 literal 编码器把输出推过上限
        let raw = framed(&[literals(&[b'a'; 200])]);
        assert_eq!(inflate_mszip(&raw, 4096).unwrap().len(), 200);
        assert!(matches!(
            inflate_mszip(&raw, 100),
            Err(InflateError::OutputLimitExceeded { limit: 100 })
        ));
    }
}
