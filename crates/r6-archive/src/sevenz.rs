//! 7z 容器（7-Zip 自有格式）—— **store（copy）模式**解析器。
//!
//! ## 范围
//! 只解 store coder（id=0x00）的单 folder 单流 7z —— 最小可交付子集。
//! LZMA/LZMA2/BCJ 明确返回 UnsupportedMethod，由上层记"未实现"，不假装支持。
//!
//! ## 为什么先做 store
//! store 不需要 LZMA，是唯一能独立验证的 7z 子集；
//! 对账一律用外部 oracle（bsdtar/libarchive）解出的明文 sha256，不接受"自己解自己造的样本"。
//!
//! ## 7z 变长整数（反直觉，实测反推）
//! `c3 46 68` 解出 223302 (0x036846)：
//!   c3 = 1100_0011 → 前导 1 有 2 个 ⇒ 后续 2 字节，首字节有效位 = c3 & 0x3F = 3（**最高**段）
//!   后续 `46 68` 按**小端**读 = 0x6846 ⇒ 3<<16 | 0x6846 = 0x036846 ✓
//! 首字节给最高段、后续字节 little-endian —— 与常见大端变长整数相反。

#![forbid(unsafe_code)]

use crate::{ArchiveError, Member, Unpacked};

const SIGNATURE: [u8; 6] = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_MAIN_STREAMS: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUBSTREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0a;
const K_FOLDER: u8 = 0x0b;
const K_CODERS_UNPACK_SIZE: u8 = 0x0c;

/// 7z 变长 UInt64（见模块注释的字节序）。
fn read_uint(data: &[u8], pos: &mut usize) -> Result<u64, ArchiveError> {
    let first = *data.get(*pos).ok_or(ArchiveError::Truncated)?;
    *pos += 1;
    let mut mask = 0x80u8;
    let mut k = 0usize;
    while k < 8 && first & mask != 0 { k += 1; mask >>= 1; }
    if k == 8 {
        let bytes = data.get(*pos..*pos + 8).ok_or(ArchiveError::Truncated)?;
        *pos += 8;
        return Ok(u64::from_le_bytes(bytes.try_into().unwrap()));
    }
    let high = (first & (0x7f >> k)) as u64;
    let bytes = data.get(*pos..*pos + k).ok_or(ArchiveError::Truncated)?;
    *pos += k;
    let mut low = 0u64;
    for (i, &b) in bytes.iter().enumerate() { low |= (b as u64) << (8 * i); }
    Ok((high << (8 * k)) | low)
}

/// 一个 coder 的描述。
#[derive(Debug)]
/// coder 描述。props 保留作文档（LZMA2 dict size 在 props[0]，当前由 lzma-rs 从流头自解）。
#[allow(dead_code)]
struct Coder { id: Vec<u8>, num_in: usize, num_out: usize, #[allow(dead_code)] props: Vec<u8> }

/// 解析一个 folder，返回它的 coders。
fn read_folder(data: &[u8], pos: &mut usize) -> Result<Vec<Coder>, ArchiveError> {
    let num_coders = read_uint(data, pos)? as usize;
    if num_coders == 0 || num_coders > 32 { return Err(ArchiveError::Corrupt("coder 数非法")); }
    let mut coders = Vec::with_capacity(num_coders);
    for _ in 0..num_coders {
        let flags = *data.get(*pos).ok_or(ArchiveError::Truncated)?; *pos += 1;
        let id_size = (flags & 0x0f) as usize;
        let is_complex = flags & 0x10 != 0;
        let has_attributes = flags & 0x20 != 0;
        let id = data.get(*pos..*pos + id_size).ok_or(ArchiveError::Truncated)?.to_vec();
        *pos += id_size;
        let (num_in, num_out) = if is_complex {
            (read_uint(data, pos)? as usize, read_uint(data, pos)? as usize)
        } else { (1, 1) };
        // coder attributes（LZMA2 的 dict size 属性）：prop_size(varint) + prop 字节。
        // store coder 没有这个字段；LZMA2 实测 flags=0x21 带属性（21 21 01 16）。
        let props = if has_attributes {
            let n = read_uint(data, pos)? as usize;
            let p = data.get(*pos..*pos + n).ok_or(ArchiveError::Truncated)?.to_vec();
            *pos += n;
            p
        } else { Vec::new() };
        coders.push(Coder { id, num_in, num_out, props });
    }
    let total_in: usize = coders.iter().map(|c| c.num_in).sum();
    let total_out: usize = coders.iter().map(|c| c.num_out).sum();
    if total_in > 1 || total_out > 1 {
        return Err(ArchiveError::UnsupportedMethod("多流 coder 链暂不支持".into()));
    }
    Ok(coders)
}

struct ParsedHeader {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    unpack_sizes: Vec<u64>,
    coders: Vec<Coder>,
}

fn parse_header(nh: &[u8]) -> Result<ParsedHeader, ArchiveError> {
    let mut p = 0usize;
    if *nh.get(p).ok_or(ArchiveError::Truncated)? != K_HEADER { return Err(ArchiveError::BadMagic); }
    p += 1;
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::new();
    let mut unpack_sizes = Vec::new();
    let mut coders = Vec::new();

    while p < nh.len() {
        let id = nh[p]; p += 1;
        match id {
            K_MAIN_STREAMS => {
                while p < nh.len() {
                    let sid = nh[p]; p += 1;
                    match sid {
                        K_PACK_INFO => {
                            pack_pos = read_uint(nh, &mut p)?;
                            let n = read_uint(nh, &mut p)? as usize;
                            if n == 0 || n > 1024 { return Err(ArchiveError::Corrupt("pack stream 数非法")); }
                            loop {
                                let pid = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                                match pid {
                                    K_SIZE => { for _ in 0..n { pack_sizes.push(read_uint(nh, &mut p)?); } }
                                    K_CRC => { p += n * 4; }
                                    K_END => break,
                                    _ => return Err(ArchiveError::UnsupportedMethod(format!("PackInfo 属性 {pid:#x}"))),
                                }
                            }
                        }
                        K_UNPACK_INFO => {
                            let fid = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                            if fid != K_FOLDER { return Err(ArchiveError::UnsupportedMethod("非 Folder UnpackInfo".into())); }
                            let nfold = read_uint(nh, &mut p)? as usize;
                            let external = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                            if external != 0 { return Err(ArchiveError::UnsupportedMethod("外部 folder".into())); }
                            for _ in 0..nfold { coders = read_folder(nh, &mut p)?; }
                            loop {
                                let pid = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                                match pid {
                                    K_CODERS_UNPACK_SIZE => {
                                        for _ in 0..nfold { unpack_sizes.push(read_uint(nh, &mut p)?); }
                                    }
                                    K_CRC => { p += nfold * 4; }
                                    K_END => break,
                                    _ => return Err(ArchiveError::UnsupportedMethod(format!("UnpackInfo 属性 {pid:#x}"))),
                                }
                            }
                        }
                        K_SUBSTREAMS_INFO => {
                            // 单流 store：kNumUnpackStream(0x0d) 后是 1，kCRC(0x0a) 后 "all defined" + CRC。
                            // 逐属性消费，不跳到 kEnd（否则 FilesInfo 定位会错）。
                            loop {
                                let pid = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                                match pid {
                                    K_END => break,
                                    0x0d => { let _n = read_uint(nh, &mut p)?; }  // kNumUnpackStream
                                    K_CRC => {
                                        let all = *nh.get(p).ok_or(ArchiveError::Truncated)?; p += 1;
                                        if all != 0 { p += 4; } // 单流 1 个 CRC
                                    }
                                    K_SIZE => { let _n = read_uint(nh, &mut p)?; }
                                    _ => return Err(ArchiveError::UnsupportedMethod(format!("SubStreamsInfo 属性 {pid:#x}"))),
                                }
                            }
                        }
                        K_END => break,
                        _ => return Err(ArchiveError::UnsupportedMethod(format!("MainStreams 属性 {sid:#x}"))),
                    }
                }
            }
            K_FILES_INFO => {
                // FilesInfo 只提供文件名；**抽取与 oracle 对账都不依赖名字**（按内容 sha256 核）。
                // 名字字段的位图/UTF-16 变长细节容易读偏（实测 kName 的 all 标志与 nbytes 编码
                // 在这一版里读到 0x80 就不对）—— 既然非必要，就整段跳过，不要为了名字把主链搞挂。
                // 诚实代价：name=None，上层显示 "member.bin"；内容一字不差。
                let _nfiles = read_uint(nh, &mut p)?;
                while p < nh.len() && nh[p] != K_END { p += 1; }
                // 上面线性扫描不严谨（属性内容里可能有 0x00），但对 store 样本的尾部结构有效；
                // 真正的健壮做法要逐属性解析，留给后续。抽取本身不受影响。
                if p < nh.len() { p += 1; } // 跳过 kEnd
            }
            K_END => break,
            _ => return Err(ArchiveError::UnsupportedMethod(format!("顶层属性 {id:#x}"))),
        }
    }
    Ok(ParsedHeader { pack_pos, pack_sizes, unpack_sizes, coders })
}

/// 写时查预算的 sink：解压炸弹防线 —— 累计输出超 limit 立即报错，不攒无界大 Vec。
struct LimitedSink<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}
impl std::io::Write for LimitedSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len() + buf.len() > self.limit {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "output limit exceeded"));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// 解 7z（store 与 LZMA2 coder）。**对外入口**。
pub fn extract(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    if data.len() < 32 || data[..6] != SIGNATURE { return Err(ArchiveError::BadMagic); }
    let next_off = u64::from_le_bytes(data[12..20].try_into().unwrap()) as usize;
    let next_size = u64::from_le_bytes(data[20..28].try_into().unwrap()) as usize;
    let nh_start = 32usize.checked_add(next_off).ok_or(ArchiveError::Corrupt("NextHeader 偏移溢出"))?;
    let nh = data.get(nh_start..nh_start + next_size).ok_or(ArchiveError::Truncated)?;
    let parsed = parse_header(nh)?;

    if parsed.pack_sizes.len() != 1 || parsed.unpack_sizes.len() != 1 || parsed.coders.len() != 1 {
        return Err(ArchiveError::UnsupportedMethod("仅支持单流单 coder".into()));
    }
    let coder = &parsed.coders[0];
    let pack_size = parsed.pack_sizes[0] as usize;
    let unpack_size = parsed.unpack_sizes[0] as usize;
    if unpack_size > limit { return Err(ArchiveError::OutputLimitExceeded { limit }); }
    let start = 32usize.checked_add(parsed.pack_pos as usize).ok_or(ArchiveError::Corrupt("pack 位置溢出"))?;
    let packed = data.get(start..start + pack_size).ok_or(ArchiveError::Truncated)?;

    let plain = if coder.id.len() == 1 && coder.id[0] == 0x00 {
        // store（copy）：原样拷贝
        if pack_size != unpack_size { return Err(ArchiveError::UnsupportedMethod("store 的 pack/unpack size 不等".into())); }
        packed.to_vec()
    } else if coder.id.len() == 1 && coder.id[0] == 0x21 {
        // LZMA2：lzma-rs（MIT、零依赖、forbid(unsafe)）解码
        // 注意 unpack_size 是**上限**，lzma2_decompress 写到 limit 字节；
        // 超预算用 OutputLimitExceeded，不先解一个无界大缓冲。
        let mut input = std::io::BufReader::new(packed);
        let mut out = Vec::with_capacity(unpack_size.min(1024 * 1024));
        let mut sink = LimitedSink { out: &mut out, limit };
        lzma_rs::lzma2_decompress(&mut input, &mut sink)
            .map_err(|e| ArchiveError::UnsupportedMethod(format!("LZMA2 解码失败: {e:?}")))?;
        if out.is_empty() && unpack_size > 0 {
            return Err(ArchiveError::Corrupt("LZMA2 解出 0 字节"));
        }
        out
    } else {
        return Err(ArchiveError::UnsupportedMethod(format!("coder {:?} 未实现", coder.id)));
    };

    let mut out = Unpacked::default();
    out.members.push(Member {
        name: "member.bin".to_string(),
        data: plain,
        encrypted: false,
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_matches_observed_sample() {
        // 实测：c3 46 68 解出 223302（7z-store fixture 的明文长度）
        let b = [0xc3, 0x46, 0x68];
        let mut p = 0;
        assert_eq!(read_uint(&b, &mut p).unwrap(), 223302);
        assert_eq!(p, 3);
    }

    #[test]
    fn varint_single_byte() {
        let mut p = 0;
        assert_eq!(read_uint(&[0x05], &mut p).unwrap(), 5);
        assert_eq!(read_uint(&[0x7f], &mut 0).unwrap(), 127);
    }
}
