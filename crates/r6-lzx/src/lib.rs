//! LZX 解码器（MS-CAB 的 LZX 变体）：位流 → 块 → Huffman 符号 → 窗口回引。
//!
//! 为什么要有它：`.msi` 的载荷在 CAB 里，而本机 48 条 CAB 流中有 LZX 9 / Quantum 13 个
//! **文件夹**（§8.1p 实测）。只支持 MSZIP 的引擎对它们只能记一句"没有实现的压缩类型" ——
//! 那是真实内容的盲区，不是可以忽略的边角。
//!
//! 三层结构，与格式一一对应：
//! 1. **位流**：LZX 按 **16 位小端字**取数，字内**高位在前**；读跨字时把新字拼到低位。
//! 2. **Huffman**：每个块自带一棵主树（256 + 8×位置槽数）、一棵长度树（249 个符号）、
//!    aligned 块另有一棵 8 符号的树；树本身用"**预树**"编码，且**路径长度是跨块增量**的
//!    （同一个块序列里，后一块只编码与上一块不同的部分）。
//! 3. **块**：`verbatim`（1）/`aligned`（2）/`uncompressed`（3）；未压缩块先对齐到字边界，
//!    再读 R0/R1/R2（三个"最近位置"寄存器），然后原样拷贝。
//!
//! 判决纪律不在这层：它只负责把字节还原出来，**失败就报错**（绝不返回半截，
//! 半截内容会让上层以为"这个包里没有那些字节"）。
//!
//! 外部对账：夹具由 **makecab** 产生（真的 LZX 压缩器），期望值由 **tar.exe / expand.exe**
//! 解出并逐字节比对；解码器只对着"cab 字节 + 原文"验收。E8（Intel call 变换）按
//! libmspack 的触发条件实现（流头声明 intel 大小，且主树里出现过 0xE8 字面量
//! **或** 出现过未压缩块——后者不能假设没有），逐 32KB 帧做逆变换；
//! 夹具里专门有一份 MZ+0xE8 的样本，外部工具解出的字节与本地解码一致。

#![forbid(unsafe_code)]

/// 单次解压输出上限（与其它解码器同一纪律：敌意输入不能撑爆内存）。
pub const MAX_OUTPUT: usize = 512 * 1024 * 1024;
/// LZX 的位置槽上限（窗口 2^21 ⇒ 50 个槽；留余量到 51）。
const MAX_POSITION_SLOTS: usize = 51;
/// 每个块最多能声明多少字节（24 位）。
const MAX_BLOCK: usize = 1 << 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LzxError {
    Truncated { what: &'static str, at: usize },
    BadBlockType(u8),
    BadBlockSize(u32),
    TreeOverSubscribed { tree: &'static str, len: u8 },
    EmptyTree { tree: &'static str },
    BadSymbol(u16),
    OffsetOutOfRange { offset: usize, produced: usize },
    TooLarge { limit: usize },
    OutputShort { want: usize, got: usize },
}

impl std::fmt::Display for LzxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use LzxError::*;
        match self {
            Truncated { what, at } => write!(f, "{what} 在字节 {at} 处越界"),
            BadBlockType(t) => write!(f, "块类型 {t} 不在 {{1,2,3}} 里"),
            BadBlockSize(s) => write!(f, "块大小 {s} 非法"),
            TreeOverSubscribed { tree, len } => {
                write!(f, "{tree} 的路径长度 {len} 超额（Kraft 不等式被破坏）")
            }
            EmptyTree { tree } => write!(f, "{tree} 是空树（该块却要用它）"),
            BadSymbol(s) => write!(f, "符号 {s} 越界"),
            OffsetOutOfRange { offset, produced } => {
                write!(f, "回引偏移 {offset} 超过已产出的 {produced} 字节")
            }
            TooLarge { limit } => write!(f, "输出超过上限 {limit} 字节"),
            OutputShort { want, got } => write!(f, "期望 {want} 字节，流只给出 {got}"),
        }
    }
}

impl std::error::Error for LzxError {}

/// LZX 位流：16 位小端字，字内高位在前。
pub struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            acc: 0,
            nbits: 0,
        }
    }

    fn refill(&mut self) -> Result<(), LzxError> {
        if self.pos + 2 > self.data.len() {
            return Err(LzxError::Truncated {
                what: "位流（取 16 位字）",
                at: self.pos,
            });
        }
        let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u64;
        self.pos += 2;
        self.acc = (self.acc << 16) | w;
        self.nbits += 16;
        Ok(())
    }

    /// 读 `n` 位（n ≤ 24；调用点最多 24）。返回值按"先读到的位在最高位"组装。
    pub fn read_bits(&mut self, n: u32) -> Result<u32, LzxError> {
        debug_assert!(n <= 24);
        while self.nbits < n {
            self.refill()?;
        }
        let shift = self.nbits - n;
        let v = ((self.acc >> shift) & ((1u64 << n) - 1)) as u32;
        self.nbits -= n;
        self.acc &= (1u64 << self.nbits) - 1;
        Ok(v)
    }

    /// 对齐到下一个 16 位字边界（未压缩块前用）。
    pub fn align_word(&mut self) {
        self.nbits = 0;
        self.acc = 0;
    }

    /// 24 位大端序读取：先 16 位，再 8 位（与 LZX 的块大小字段一致）。
    pub fn read_u24_be(&mut self) -> Result<u32, LzxError> {
        let hi = self.read_bits(16)?;
        let lo = self.read_bits(8)?;
        Ok((hi << 8) | lo)
    }

    /// 32 位小端序读取（未压缩块的 R0/R1/R2）：低 16 位在前。
    pub fn read_u32_le(&mut self) -> Result<u32, LzxError> {
        let lo = self.read_bits(16)?;
        let hi = self.read_bits(16)?;
        Ok(lo | (hi << 16))
    }
}

/// 规范 Huffman 树（只存路径长度，按长度分组解码）。
#[derive(Debug)]
struct Huffman {
    counts: [u16; 17],
    symbols: Vec<u16>,
    empty: bool,
    name: &'static str,
}

impl Huffman {
    fn from_lengths(lengths: &[u8], name: &'static str) -> Result<Self, LzxError> {
        let mut counts = [0u16; 17];
        for &l in lengths {
            if l as usize > 16 {
                return Err(LzxError::TreeOverSubscribed { tree: name, len: l });
            }
            counts[l as usize] += 1;
        }
        // 0 长度的符号不参与；Kraft：Σ 2^(16-len) ≤ 2^16（按 16 位放大，整数检查）
        let mut kraft: u32 = 0;
        for (len, &c) in counts.iter().enumerate().skip(1) {
            kraft += (c as u32) << (16 - len as u32);
        }
        if kraft > 1 << 16 {
            return Err(LzxError::TreeOverSubscribed {
                tree: name,
                len: 16,
            });
        }
        counts[0] = 0;
        let mut offsets = [0u16; 17];
        let mut sum = 0u16;
        for len in 1..=16 {
            offsets[len] = sum;
            sum += counts[len];
        }
        let mut symbols = vec![0u16; sum as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            empty: sum == 0,
            name,
        })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, LzxError> {
        if self.empty {
            return Err(LzxError::EmptyTree { tree: self.name });
        }
        let mut code: u32 = 0;
        let mut first: u32 = 0;
        let mut index: u32 = 0;
        for len in 1..=16u32 {
            code = (code << 1) | br.read_bits(1)?;
            let count = self.counts[len as usize] as u32;
            // `code >= first` 是必须的：不满足时说明前缀还没落在这棵树的码空间里
            // （码空间有空洞、或输入根本不是这棵树编出来的），不能拿它去减 first。
            if count > 0 && code >= first && code < first + count {
                let i = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(i)
                    .copied()
                    .ok_or(LzxError::BadSymbol(i as u16));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(LzxError::BadSymbol(0))
    }
}

/// 用预树更新一段路径长度（**跨块增量**：新值 = (17 + 旧值 - 码) % 17）。
fn update_with_pretree(
    br: &mut BitReader<'_>,
    lengths: &mut [u8],
    start: usize,
    end: usize,
    name: &'static str,
) -> Result<(), LzxError> {
    let mut pre_lengths = [0u8; 20];
    for p in pre_lengths.iter_mut() {
        *p = br.read_bits(4)? as u8;
    }
    let pre = Huffman::from_lengths(&pre_lengths, name)?;
    let mut i = start;
    while i < end {
        let code = pre.decode(br)?;
        match code {
            0..=16 => {
                let old = *lengths.get(i).ok_or(LzxError::BadBlockSize(i as u32))?;
                lengths[i] = (17 + old - code as u8) % 17;
                i += 1;
            }
            17 => {
                // 游程可以**越过区间端点**：真实的 makecab 编码器就这么写，
                // libmspack 也是直接写、不做边界检查（多出来的落在这段树之外，随后被忽略）。
                // 这里截断到 end：越界部分不属于这棵树，既不报错也不写坏别的区间。
                let run = br.read_bits(4)? as usize + 4;
                let run_end = (i + run).min(end);
                lengths[i..run_end].fill(0);
                i = run_end;
            }
            18 => {
                let run = br.read_bits(5)? as usize + 20;
                let run_end = (i + run).min(end);
                lengths[i..run_end].fill(0);
                i = run_end;
            }
            19 => {
                let run = br.read_bits(1)? as usize + 4;
                let code = pre.decode(br)?;
                if code > 16 {
                    return Err(LzxError::BadSymbol(code));
                }
                let old = *lengths.get(i).ok_or(LzxError::BadBlockSize(i as u32))?;
                let value = (17 + old - code as u8) % 17;
                let run_end = (i + run).min(end);
                lengths[i..run_end].fill(value);
                i = run_end;
            }
            other => return Err(LzxError::BadSymbol(other)),
        }
    }
    Ok(())
}

/// 每跨过 32KB 输出帧边界，把输入位流对齐到 16 位字边界（编码器在这里补齐）。
fn align_frame(br: &mut BitReader<'_>, next_frame: &mut usize, produced: usize) {
    if produced >= *next_frame {
        br.align_word();
        while *next_frame <= produced {
            *next_frame += 32_768;
        }
    }
}

/// 位置槽的额外位数（MS-CAB §LZX 的固定表）。
fn footer_bits(slot: usize) -> u32 {
    if slot < 4 {
        0
    } else if slot >= 36 {
        17
    } else {
        ((slot - 2) / 2) as u32
    }
}

/// 位置槽的基准偏移。
fn base_position(slot: usize) -> u32 {
    if slot == 0 {
        0
    } else {
        let b = footer_bits(slot - 1);
        base_position(slot - 1) + (1 << b)
    }
}

/// 解压一段 LZX 流（CAB 里是**所有 CFDATA 载荷拼接**后的字节）。
///
/// `window_bits` 来自 CFFOLDER 的 typeCompress：`(window_bits << 8) | 3`
/// （高字节是窗口位数，低字节 3 = LZX）。
/// `out_len` 是期望输出长度：既可以是文件夹的完整解压长度，也可以是**前缀**
/// （上层按成员上限截短时）——解满 `out_len` 就返回，最后一块允许比前缀长；
/// 不靠猜流的结尾。
pub fn decompress(input: &[u8], window_bits: u8, out_len: usize) -> Result<Vec<u8>, LzxError> {
    if !(15..=25).contains(&window_bits) {
        return Err(LzxError::BadBlockSize(window_bits as u32));
    }
    if out_len > MAX_OUTPUT {
        return Err(LzxError::TooLarge { limit: MAX_OUTPUT });
    }
    let window = 1usize << window_bits;
    // 位置槽数按窗口查表（MS-CAB 固定表）：15→30、16→32、17→34、18→36、19→38、
    // 20→42、21→50。第一版特判了 20 却漏了 21（算成 42），主树区间短 64 个符号，
    // 后续位流整体错位 —— 由真实 makecab 字节抓出来的。
    let position_slots = match window_bits {
        15 => 30,
        16 => 32,
        17 => 34,
        18 => 36,
        19 => 38,
        20 => 42,
        21 => 50,
        other => return Err(LzxError::BadBlockSize(other as u32)),
    };
    if position_slots > MAX_POSITION_SLOTS {
        return Err(LzxError::BadBlockSize(position_slots as u32));
    }

    let mut br = BitReader::new(input);
    // —— 流头（MS-CAB LZX）：1 位标志；为 1 时再读 32 位"intel 文件大小"（E8 变换用）——
    // 这是**整个流**只有一次的头，不是每个块的头。第一版漏了它，于是把头部当块类型读
    // （实测读到 type=4）。libmspack 的 lzxd.c 里就是 `READ_BITS(i,1); if(i){16+16}`
    let has_intel_size = br.read_bits(1)?;
    let intel_filesize = if has_intel_size == 1 {
        let hi = br.read_bits(16)?;
        let lo = br.read_bits(16)?;
        (hi << 16) | lo
    } else {
        0
    };
    let mut main_lengths = vec![0u8; 256 + 8 * position_slots];
    let mut length_lengths = vec![0u8; 249];
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut r = [1u32, 1, 1];
    // 与 libmspack 同口径：主树里出现 0xE8 字面量、或出现未压缩块，都要做 E8 逆变换。
    let mut intel_started = false;
    let mut next_frame = 32_768usize;

    while out.len() < out_len {
        // **块边界正好压在全帧边界上时也要先对齐**：编码器在帧边界补齐位流，
        // 那几比特属于上一帧的尾巴，不在下一个块头里。第一版只在符号循环里对齐，
        // 于是块恰好在 32KB 处结束时把填充位当成了块头（实测 kind=0，in=2439776）。
        align_frame(&mut br, &mut next_frame, out.len());
        let kind = br.read_bits(3)? as u8;
        let size = br.read_u24_be()? as usize;
        if size == 0 || size > MAX_BLOCK {
            return Err(LzxError::BadBlockSize(size as u32));
        }
        match kind {
            1 | 2 => {
                let aligned = if kind == 2 {
                    let mut l = [0u8; 8];
                    for x in l.iter_mut() {
                        *x = br.read_bits(3)? as u8;
                    }
                    Some(Huffman::from_lengths(&l, "aligned 树")?)
                } else {
                    None
                };
                update_with_pretree(&mut br, &mut main_lengths, 0, 256, "主树前段")?;
                update_with_pretree(
                    &mut br,
                    &mut main_lengths,
                    256,
                    256 + 8 * position_slots,
                    "主树后段",
                )?;
                update_with_pretree(&mut br, &mut length_lengths, 0, 249, "长度树")?;
                if main_lengths.get(0xE8).copied().unwrap_or(0) != 0 {
                    intel_started = true;
                }
                let main = Huffman::from_lengths(&main_lengths, "主树")?;
                let length = Huffman::from_lengths(&length_lengths, "长度树")?;
                // `out_len` 可能只是**请求的前缀**（引擎按成员上限把它截短了），
                // 最后一块完全可能比剩余请求长 —— 此时解到 out_len 就够了，
                // 不能把"块比前缀长"当成畸形流（实测 4e443b67 的 57MB 文件夹
                // 被 16MB 上限截短后，最后一块声明 1.19MB，旧代码报"块大小非法"）。
                let block_end = out.len().saturating_add(size).min(out_len);
                while out.len() < block_end {
                    // LZX 的帧是 32KB 输出；编码器在每帧末尾把位流补齐到 16 位边界
                    // （libmspack：`if (bits_left & 15) REMOVE_BITS(...)`）。少了这一步，
                    // 第一帧之后的每个符号都从错误的位开始读 —— 表现是"块头越读越离谱"，
                    // 而前 32KB 看起来完全正常。
                    align_frame(&mut br, &mut next_frame, out.len());
                    let sym = main.decode(&mut br)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                        continue;
                    }
                    // **没有"块结束符号"**：`sym == 256` 是一个合法的匹配（长度 2、位置槽 0），
                    // 块只在产出达到声明大小时结束。第一版把它当 EOB 提前退出，
                    // 真实 MSI 的 LZX 流在 6 字节处就"结束"了（块头随即错位）。
                    let x = sym - 256;
                    let length = if (x & 7) == 7 {
                        length.decode(&mut br)? as usize + 9
                    } else {
                        (x & 7) + 2
                    };
                    let slot = x >> 3;
                    if slot >= position_slots {
                        return Err(LzxError::BadSymbol(sym as u16));
                    }
                    let offset = if slot == 0 {
                        r[0]
                    } else if slot == 1 {
                        r.swap(0, 1);
                        r[0]
                    } else if slot == 2 {
                        r.swap(0, 2);
                        r[0]
                    } else {
                        let extra = footer_bits(slot);
                        let formatted = match aligned.as_ref() {
                            Some(tree) if extra >= 3 => {
                                let verbatim = br.read_bits(extra - 3)? << 3;
                                let aligned_bits = tree.decode(&mut br)? as u32;
                                base_position(slot) + verbatim + aligned_bits
                            }
                            _ => base_position(slot) + br.read_bits(extra)?,
                        };
                        let off = formatted.wrapping_sub(2);
                        r[2] = r[1];
                        r[1] = r[0];
                        r[0] = off;
                        off
                    };
                    let off = offset as usize;
                    if off == 0 || off > out.len() || off > window {
                        return Err(LzxError::OffsetOutOfRange {
                            offset: off,
                            produced: out.len(),
                        });
                    }
                    // 只解到请求的前缀为止；块/匹配可以越过前缀末尾，但不再产出。
                    let length = length.min(out_len - out.len());
                    let src = out.len() - off;
                    for k in 0..length {
                        let b = out[src + k];
                        out.push(b);
                    }
                }
            }
            3 => {
                // 未压缩块：对齐到字边界，读 R0/R1/R2，然后原样拷贝 size 字节。
                // 未压缩块按 libmspack 的口径也把 intel_started 置真（"不能假设没有"）。
                intel_started = true;
                br.align_word();
                // 原始字节直接从位流的位置读取（此时位流已对齐到字边界）
                let mut buf = [0u8; 12];
                for chunk in buf.chunks_mut(4) {
                    let v = br.read_u32_le()?;
                    chunk.copy_from_slice(&v.to_le_bytes());
                }
                r[0] = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                r[1] = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                r[2] = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let n = size.min(out_len - out.len());
                // 对齐后剩下的就是原始字节：从 BitReader 的字节游标处取
                if br.pos + n > br.data.len() {
                    return Err(LzxError::Truncated {
                        what: "未压缩块数据",
                        at: br.pos,
                    });
                }
                out.extend_from_slice(&br.data[br.pos..br.pos + n]);
                br.pos += n;
                // 奇数字节长度的未压缩块后面有一个补齐字节（位流按 16 位字组织；
                // libmspack：`if (block_length & 1) i_ptr++`）。不跳过就会从奇数偏移
                // 读下一个块头 —— 实测三个真实 4–7MB 的 CAB 都死在这里。
                // **最后一个块没有下一个块头，流的末尾也不保证有补齐字节**：只有还要
                // 继续解时才要求并跳过它（实测 makecab 的 96KB 随机 cab 就省了这个字节）。
                if size % 2 == 1 && out.len() < out_len {
                    if br.pos >= br.data.len() {
                        return Err(LzxError::Truncated {
                            what: "未压缩块后的补齐字节",
                            at: br.pos,
                        });
                    }
                    br.pos += 1;
                }
            }
            other => return Err(LzxError::BadBlockType(other)),
        }
    }
    if out.len() != out_len {
        return Err(LzxError::OutputShort {
            want: out_len,
            got: out.len(),
        });
    }
    // E8（Intel call 变换）逆变换：压缩侧把 `call rel32` 的相对偏移换成了"文件内绝对偏移"，
    // 解码后要换回相对值。触发条件与 libmspack 一致：流头声明了 intel 大小，且主树里
    // 出现过 0xE8 字面量或出现过未压缩块。按 32KB 帧处理（"帧末尾 10 字节不动"依赖帧长）。
    if intel_filesize != 0 && intel_started {
        undo_e8_frames(&mut out, intel_filesize);
    }
    Ok(out)
}

/// E8 逆变换（逐 32KB 帧）。规则来自 MS-CAB/libmspack：
/// 遇到 `0xE8` 且其后 4 字节（小端 i32）落在 `[-(当前位置), 声明的 intel 大小)` 里，
/// 就把它换成"绝对 → 相对"的表示；帧末尾不足 5 字节的地方不动。
fn undo_e8_frames(out: &mut [u8], translation_size: u32) {
    const FRAME: usize = 32768;
    let ts = translation_size as i32;
    let mut start = 0usize;
    while start < out.len() {
        let end = (start + FRAME).min(out.len());
        let frame = &mut out[start..end];
        let mut pos = 0usize;
        while let Some(p) = frame[pos..].iter().position(|b| *b == 0xE8) {
            let i = pos + p;
            if frame.len() - i <= 10 {
                break;
            }
            let current = (start + i) as i32;
            let abs = i32::from_le_bytes([frame[i + 1], frame[i + 2], frame[i + 3], frame[i + 4]]);
            if abs >= -current && abs < ts {
                let rel = if abs >= 0 {
                    abs.wrapping_sub(current)
                } else {
                    abs.wrapping_add(ts)
                };
                frame[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            }
            pos = i + 5;
        }
        start = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_reader_is_msb_first_within_little_endian_words() {
        // 0x12 0x34 → 字 0x3412；前 8 位 = 0x34，后 8 位 = 0x12
        let mut br = BitReader::new(&[0x12, 0x34]);
        assert_eq!(br.read_bits(8).unwrap(), 0x34);
        assert_eq!(br.read_bits(8).unwrap(), 0x12);
        // 跨字：0xAAAA 0x5555 → 读 16 位得 0xAAAA，再读 16 位得 0x5555
        let mut br = BitReader::new(&[0xAA, 0xAA, 0x55, 0x55]);
        assert_eq!(br.read_bits(16).unwrap(), 0xAAAA);
        assert_eq!(br.read_bits(16).unwrap(), 0x5555);
    }

    #[test]
    fn a_canonical_tree_decodes_known_codes() {
        // 长度 [1,2,2]：符号 0 的码是 0，符号 1 是 10，符号 2 是 11
        let t = Huffman::from_lengths(&[1, 2, 2], "t").unwrap();
        // 位序列：0 10 11 → 字 = 0b0101_1000_0000_0000 = 0x5800，小端字节 00 58
        let mut br = BitReader::new(&[0x00, 0x58]);
        assert_eq!(t.decode(&mut br).unwrap(), 0);
        assert_eq!(t.decode(&mut br).unwrap(), 1);
        assert_eq!(t.decode(&mut br).unwrap(), 2);
    }

    #[test]
    fn an_over_subscribed_tree_is_rejected() {
        // 三个长度 1 的符号：Kraft 和 = 3/2 > 1
        let e = Huffman::from_lengths(&[1, 1, 1], "t").unwrap_err();
        assert!(matches!(e, LzxError::TreeOverSubscribed { .. }));
    }

    #[test]
    fn an_empty_tree_errors_only_when_used() {
        let t = Huffman::from_lengths(&[0, 0, 0], "t").unwrap();
        let mut br = BitReader::new(&[0, 0]);
        assert!(matches!(t.decode(&mut br), Err(LzxError::EmptyTree { .. })));
    }

    #[test]
    fn position_slots_follow_the_fixed_table() {
        assert_eq!(footer_bits(0), 0);
        assert_eq!(footer_bits(3), 0);
        assert_eq!(footer_bits(4), 1);
        assert_eq!(footer_bits(35), 16);
        assert_eq!(footer_bits(36), 17);
        assert_eq!(base_position(0), 0);
        assert_eq!(base_position(1), 1);
        assert_eq!(base_position(3), 3);
        // slot 4：base = 3 + 2^0 = 4；slot 5：4 + 2 = 6
        assert_eq!(base_position(4), 4);
        assert_eq!(base_position(5), 6);
    }

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        assert!(decompress(&[0x01], 21, 1024).is_err());
        assert!(decompress(&[], 21, 1024).is_err());
        assert!(decompress(&[0u8; 8], 21, 1 << 20).is_err());
    }
}

#[cfg(test)]
mod trace_tests {
    use super::*;

    #[test]
    fn rust_bitreader_matches_the_reference_prefix_parse() {
        let cab = include_bytes!("../tests/fixtures/lzx_text.cab");
        let start = u32::from_le_bytes([cab[0x24], cab[0x25], cab[0x26], cab[0x27]]) as usize;
        let cb = u16::from_le_bytes([cab[start + 4], cab[start + 5]]) as usize;
        let body = &cab[start + 8..start + 8 + cb];
        let mut br = BitReader::new(body);
        let flag = br.read_bits(1).unwrap();
        let intel = if flag == 1 {
            (br.read_bits(16).unwrap() << 16) | br.read_bits(16).unwrap()
        } else {
            0
        };
        let ty = br.read_bits(3).unwrap();
        let size = br.read_u24_be().unwrap();
        let mut aligned = [0u32; 8];
        for a in aligned.iter_mut() {
            *a = br.read_bits(3).unwrap();
        }
        let mut pre = [0u32; 20];
        for p in pre.iter_mut() {
            *p = br.read_bits(4).unwrap();
        }
        let lens: Vec<u8> = pre.iter().map(|x| *x as u8).collect();
        let tree = Huffman::from_lengths(&lens, "pretree").unwrap();
        let mut codes = Vec::new();
        for _ in 0..40 {
            codes.push(tree.decode(&mut br).unwrap_or(999));
        }
        eprintln!("rust pretree 码: {codes:?}");
        eprintln!("flag={flag} intel={intel:#x} type={ty} size={size}");
        eprintln!("aligned={aligned:?}");
        eprintln!("pretree={pre:?}");
        assert_eq!(flag, 1);
        assert_eq!(ty, 2);
        assert_eq!(size, 32768);
        assert_eq!(aligned, [0, 4, 4, 1, 0, 3, 3, 3]);
        assert_eq!(
            pre,
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 3, 4, 5, 0, 0, 0, 4, 5, 0]
        );
    }
}
