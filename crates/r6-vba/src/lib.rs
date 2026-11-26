//! MS-OVBA（VBA 工程）解析：压缩容器解压 + `dir` 记录走表 + 模块源码提取（M6-2）。
//!
//! 为什么需要它：Office/WPS 文档里的宏源码是**压缩存放**的（MS-OVBA §2.4.1），
//! 所以 M6-1 那种"把流读出来扫字面串"对宏**完全无效** —— 流里的字节不是源码，
//! 是 LZ 压缩过的一团。这一层把源码变回可扫的文本，宏才第一次进入内容通道。
//!
//! 两处"格式陷阱"，都在真实数据上验过（见 `tests/`）：
//!
//! 1. **复制令牌的长度/偏离切分随 chunk 内位置变化**（§2.4.1.3.19.1）：
//!    `bit_count = max(ceil(log2(pos_in_chunk)), 4)`。常见的"高 4 位是偏离"写法
//!    只在 chunk 前 16 字节里碰巧成立 —— 写错了不会报错，只会解出一段乱码。
//! 2. **模块流 = 性能缓存（裸字节） + 压缩容器（源码）**，`MODULEOFFSET` 是容器在流里的起点。
//!    整条流从头解压会得到"看起来解成功了"的二进制垃圾 —— 静默的错比报错更难发现。
//!
//! 纪律：与 `r6-cfb` 同源（零 panic、越界必报错、上限保护）。**吞掉错误的解压不许返回部分结果**：
//! 一份"解出来一半"的宏源码会让内容层以为"这个宏里没有那些字符串"。
//!
//! 外部对账：解压器与 **oletools**（`olevba.decompress_stream`）在真实工程上逐字节相同；
//! `dir` 记录的次序与形状由 `tools/vba_dir_dump.py` 从真实工程转储后照写。

#![forbid(unsafe_code)]

pub mod behavior;
pub mod ppt;
pub mod xlm;

use r6_cfb::Cfb;

/// 解压输出的硬上限：敌意文件 нельзя 用一条 copy token 把内存撑爆。
/// 现实的宏源码是几十 KB 量级，4 MiB 已经宽松到不可能挡真文件。
pub const MAX_DECOMPRESSED: usize = 4 * 1024 * 1024;
/// 单个 chunk 的解压上限由格式钉死（4096 字节数据 + 2 字节头）。
const CHUNK_DATA_MAX: usize = 4096;
const SIGNATURE: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VbaError {
    NotCompressed {
        first: Option<u8>,
    },
    BadChunkSignature {
        at: usize,
        got: u8,
    },
    Truncated {
        what: &'static str,
        at: usize,
    },
    CopyOutOfRange {
        offset: usize,
        pos: usize,
    },
    TooLarge {
        limit: usize,
    },
    NoProject {
        why: &'static str,
    },
    BadRecord {
        at: usize,
        why: String,
    },
    /// PPT 记录的 zlib 头不合法（CM≠8 或 FCHECK 不整除 31）
    BadZlibHeader {
        cmf: u8,
        flg: u8,
    },
    /// zlib/deflate 解压失败（r6-inflate 的错误文本）
    Inflate(String),
    /// PPT 记录头不自洽（不是原子记录、或 instance 不是 0/1）
    BadPptRecord {
        at: usize,
        why: &'static str,
    },
    /// 压缩记录声明的解压长度与实际不符（数据仍会交给后续 CFB 解析，但要记账）
    PptSizeMismatch {
        declared: usize,
        got: usize,
    },
}

impl std::fmt::Display for VbaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use VbaError::*;
        match self {
            NotCompressed { first } => {
                write!(f, "不是压缩容器：首字节是 {:02X?}（应为 01）", first)
            }
            BadChunkSignature { at, got } => {
                write!(f, "chunk 签名不是 0b011（@{at}，实为 {got:03b}）")
            }
            Truncated { what, at } => write!(f, "{what} 在 @{at} 处越界"),
            CopyOutOfRange { offset, pos } => {
                write!(f, "复制令牌越界：偏离 {offset} > 已解出 {pos}")
            }
            TooLarge { limit } => write!(f, "解压结果超过上限 {limit} 字节"),
            NoProject { why } => write!(f, "没有可用的 VBA 工程：{why}"),
            BadRecord { at, why } => write!(f, "dir 流 @{at} 处的记录有问题：{why}"),
            BadZlibHeader { cmf, flg } => {
                write!(f, "zlib 头不合法（CMF={cmf:#04x} FLG={flg:#04x}）")
            }
            Inflate(e) => write!(f, "deflate 解压失败：{e}"),
            BadPptRecord { at, why } => write!(f, "PPT 记录 @{at}：{why}"),
            PptSizeMismatch { declared, got } => {
                write!(f, "PPT 压缩记录声明解压 {declared} 字节，实得 {got}")
            }
        }
    }
}

impl std::error::Error for VbaError {}

/// MS-OVBA §2.4.1.3.19.1 CopyToken Help：长度/偏离的位数切分。
///
/// 返回 `(bit_count, length_mask, offset_mask)`。位置越靠后，偏离占的位越多。
fn copytoken_split(pos_in_chunk: usize) -> (u32, u16, u16) {
    // ceil(log2(n)) == (n-1).bit_length() == (n-1).checked_ilog2() + 1（n>=1），
    // 与 oletools 的 math.ceil(log(n, 2)) 等价。
    //
    // 这里的算术必须对**任意** pos 成立：`pos_in_chunk` 是从畸形容器里读出来的长度，不受信。
    // 两件事各自对应一个真实的炸法：
    //  - **`ilog2` 换成 `checked_ilog2`**：前者在 0 上直接 panic（"argument of integer
    //    logarithm must be positive"），而 pos==1 时 (pos-1) 正好是 0。这是 r6-fuzz 第二轮
    //    量出来的，输入只有 8 个字节。原来那条"pos==0 提前返回"的分支把 pos==1 一起掩盖了
    //    —— 少一处分支就少一处会漏的情形，所以它被删掉，0 与 1 落到同一个值。
    //  - **上限钉在 15，不是 16**：u16 的移位必须 < 16，所以 16 本身就是一次 panic
    //    （"attempt to shift right with overflow"）。这条不是推测：新加的全域测试
    //    把 pos=65_536 递进去，第一次跑就是它自己炸的 —— 旧写法 `ilog2()+1` 在
    //    pos ≥ 65537 时给的就是 17。规范里 CopyToken 的 PosInChunk ≤ 4095（一个 chunk
    //    最多解出 4096 字节），那位数根本到不了 15；把上界写成**算术允许的最大值**，
    //    是承认"畸形容器能走到这里"这件事不该由调用者的自觉来兜。
    let bit_count = pos_in_chunk
        .saturating_sub(1)
        .checked_ilog2()
        .map_or(0, |l| l + 1)
        .clamp(4, 15);
    let length_mask = 0xFFFFu16 >> bit_count;
    let offset_mask = !length_mask;
    (bit_count, length_mask, offset_mask)
}

/// 解压一个 MS-OVBA 压缩容器。**失败即失败**：不返回"解到一半"的结果。
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, VbaError> {
    match data.first() {
        Some(&SIGNATURE) => {}
        other => {
            return Err(VbaError::NotCompressed {
                first: other.copied(),
            })
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i = 1usize;
    while i + 1 < data.len() {
        let chunk_start = out.len();
        let header = u16::from_le_bytes([data[i], data[i + 1]]);
        i += 2;
        let chunk_size = (header & 0x0FFF) as usize + 3;
        let signature = ((header >> 12) & 0b111) as u8;
        if signature != 0b011 {
            return Err(VbaError::BadChunkSignature {
                at: i - 2,
                got: signature,
            });
        }
        let compressed = (header >> 15) & 1 == 1;
        let chunk_end = (i + chunk_size - 2).min(data.len());
        if !compressed {
            // RawChunk：数据原样是 4096 字节
            let take = CHUNK_DATA_MAX.min(chunk_end - i);
            out.extend_from_slice(&data[i..i + take]);
            i = chunk_end;
            continue;
        }
        while i < chunk_end {
            let flag = data[i];
            i += 1;
            for bit in 0..8 {
                if i >= chunk_end {
                    break;
                }
                if flag & (1 << bit) == 0 {
                    out.push(data[i]);
                    i += 1;
                    continue;
                }
                if i + 1 >= chunk_end {
                    return Err(VbaError::Truncated {
                        what: "复制令牌",
                        at: i,
                    });
                }
                let token = u16::from_le_bytes([data[i], data[i + 1]]);
                i += 2;
                let pos_in_chunk = out.len() - chunk_start;
                let (bit_count, length_mask, offset_mask) = copytoken_split(pos_in_chunk);
                let length = (token & length_mask) as usize + 3;
                let offset = ((token & offset_mask) >> (16 - bit_count)) as usize + 1;
                if offset > pos_in_chunk {
                    return Err(VbaError::CopyOutOfRange {
                        offset,
                        pos: pos_in_chunk,
                    });
                }
                if out.len() + length > MAX_DECOMPRESSED {
                    return Err(VbaError::TooLarge {
                        limit: MAX_DECOMPRESSED,
                    });
                }
                let src = out.len() - offset;
                for k in 0..length {
                    let b = out[src + k];
                    out.push(b);
                }
            }
        }
        i = chunk_end;
        if out.len() > MAX_DECOMPRESSED {
            return Err(VbaError::TooLarge {
                limit: MAX_DECOMPRESSED,
            });
        }
    }
    Ok(out)
}

/// 一个模块在 `dir` 流里的登记项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleEntry {
    pub name: String,
    /// 承载源码的流名（`VBA/<stream_name>`）。
    pub stream_name: String,
    /// 压缩容器在模块流里的起点（性能缓存长度）。
    pub text_offset: usize,
    /// `false` = 普通模块（0x0021），`true` = 文档/类/设计器模块（0x0022）。
    pub is_class: bool,
}

/// 提取出来的一段宏源码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSource {
    pub name: String,
    pub stream: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub modules: Vec<ModuleEntry>,
}

/// `dir` 流里那些"只有保留字段、没有长度和载荷"的记录（MS-OVBA §2.3.4.2.3.2.8~11）。
/// 按 `[id][size][payload]` 通用规则读它们会把保留字段当长度、把下一个记录的 id 当载荷 ——
/// 记录边界从此错位，而现象只是"少解析出一个模块"。
fn reserved_only(id: u16) -> bool {
    matches!(id, 0x0021 | 0x0022 | 0x0025 | 0x0028 | 0x002B)
}

fn read_u16(d: &[u8], at: usize) -> Result<u16, VbaError> {
    d.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(VbaError::Truncated { what: "u16", at })
}

fn read_u32(d: &[u8], at: usize) -> Result<u32, VbaError> {
    d.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(VbaError::Truncated { what: "u32", at })
}

impl Project {
    /// 从 `dir` 流的**解压后字节**解析模块表。
    ///
    /// 走法照真实工程转储的次序（`tools/vba_dir_dump.py`）：
    /// 项目级记录 → 若干 REFERENCE 记录 → PROJECTMODULES → 模块记录序列。
    /// 未知 id 按 `[id][size][payload]` 跳过（这样加新记录不会崩），
    /// 但**位置越界一律报错**：宽进是为了前进，不是为了假装读懂了。
    pub fn parse_dir(dir: &[u8]) -> Result<Self, VbaError> {
        let mut i = 0usize;
        let mut modules: Vec<ModuleEntry> = Vec::new();
        // 当前正在读的模块（遇到下一个 MODULENAME 就收口）
        let mut cur: Option<ModuleEntry> = None;
        let mut seen_modules_record = false;
        while i + 6 <= dir.len() {
            let id = read_u16(dir, i)?;
            if id == 0x0010 {
                break; // dir 结束
            }
            if reserved_only(id) {
                // 模块类型藏在 id 里（0x0021 = 普通模块，0x0022 = 文档/类/设计器模块）
                if let Some(m) = cur.as_mut() {
                    if id == 0x0021 || id == 0x0022 {
                        m.is_class = id == 0x0022;
                    }
                }
                i += 6;
                continue;
            }
            if id == 0x0009 {
                // PROJECTVERSION：`[id][保留 u32][主版本 u32][次版本 u16]`
                read_u32(dir, i + 2)?;
                read_u32(dir, i + 6)?;
                read_u16(dir, i + 10)?;
                i += 12;
                continue;
            }
            {
                let size = read_u32(dir, i + 2)? as usize;
                let start = i + 6;
                let end = start.checked_add(size).ok_or(VbaError::BadRecord {
                    at: i,
                    why: "长度字段溢出".into(),
                })?;
                if end > dir.len() {
                    return Err(VbaError::BadRecord {
                        at: i,
                        why: format!("载荷 {size} 字节越界（到 {end}，流长 {}）", dir.len()),
                    });
                }
                let payload = &dir[start..end];
                i = end;
                match id {
                    0x000F => {
                        // PROJECTMODULES：载荷头 2 字节是模块数（后面还有 cookie 记录，不必读）
                        seen_modules_record = true;
                    }
                    0x0019 => {
                        // 新模块开始：收口上一个
                        if let Some(m) = cur.take() {
                            modules.push(m);
                        }
                        cur = Some(ModuleEntry {
                            name: String::from_utf8_lossy(payload).into_owned(),
                            stream_name: String::new(),
                            text_offset: 0,
                            is_class: false,
                        });
                    }
                    0x001A => {
                        if let Some(m) = cur.as_mut() {
                            m.stream_name = String::from_utf8_lossy(payload).into_owned();
                        }
                    }
                    0x0031 => {
                        if let Some(m) = cur.as_mut() {
                            if payload.len() >= 4 {
                                m.text_offset = u32::from_le_bytes([
                                    payload[0], payload[1], payload[2], payload[3],
                                ]) as usize;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some(m) = cur.take() {
            modules.push(m);
        }
        if !seen_modules_record && modules.is_empty() {
            return Err(VbaError::NoProject {
                why: "dir 流里没有 PROJECTMODULES 记录",
            });
        }
        Ok(Project { modules })
    }

    /// 从 CFB 容器里取工程：找 `VBA/dir`，解析模块表。
    pub fn from_cfb(cfb: &Cfb<'_>) -> Result<Self, VbaError> {
        let dir_entry = cfb.stream("VBA/dir").ok_or(VbaError::NoProject {
            why: "没有 VBA/dir 流",
        })?;
        let raw = cfb.read(dir_entry).map_err(|_| VbaError::NoProject {
            why: "VBA/dir 读不出来",
        })?;
        if raw.first() != Some(&SIGNATURE) {
            return Err(VbaError::NoProject {
                why: "VBA/dir 不是压缩容器（首字节不是 01）",
            });
        }
        let dir = decompress(&raw)?;
        Self::parse_dir(&dir)
    }

    /// 取出每个模块的源码文本。
    ///
    /// 模块流 = 性能缓存（裸字节） + 压缩容器（源码），`text_offset` 是容器起点。
    /// **从 0 整条解压会得到"看起来成功"的二进制垃圾** —— 这条在真实工程上验过。
    pub fn extract_sources(&self, cfb: &Cfb<'_>) -> Vec<Result<ModuleSource, VbaError>> {
        let mut out = Vec::new();
        for m in &self.modules {
            let path = format!("VBA/{}", m.stream_name);
            let res = (|| -> Result<ModuleSource, VbaError> {
                let e = cfb.stream(&path).ok_or(VbaError::NoProject {
                    why: "模块流不在容器里",
                })?;
                let raw = cfb.read(e).map_err(|_| VbaError::NoProject {
                    why: "模块流读不出来",
                })?;
                let tail = raw.get(m.text_offset.min(raw.len())..).unwrap_or(&[]);
                let bytes = decompress(tail)?;
                // 代码页在 dir 里（我们没解析它）：按 Latin-1 兜底解码 —— VBA 源码绝大多数
                // 是 ASCII，非 ASCII 字节按位置 1:1 映射，不会丢掉长度信息。
                let source: String = bytes.iter().map(|b| *b as char).collect();
                Ok(ModuleSource {
                    name: m.name.clone(),
                    stream: path.clone(),
                    source,
                })
            })();
            out.push(res);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("夹具 {} 必须在场：{e}", p.display()))
    }

    #[test]
    fn a_compressed_container_with_only_literals_round_trips() {
        // 全字面量的最小容器：`01` + chunk 头 + flag 0x00 + 8 字节载荷。
        // 头里那个 12 位长度是**整个 chunk 的字节数 - 3**（含 2 字节头与 1 字节 flag），
        // 按"载荷长度"算会少发一个字节 —— 解出来就少一个字符（这条测试第一次就是那么红的）。
        let payload = b"Module1!";
        let mut data = vec![0x01u8];
        let mut body = vec![0x00u8];
        body.extend_from_slice(payload);
        let header: u16 = ((body.len() + 2 - 3) as u16) | (0b011 << 12) | (1 << 15);
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&body);
        assert_eq!(decompress(&data).unwrap(), payload);
    }

    /// fuzz 第二轮量出来的炸点：`ilog2(0)`。8 个字节的容器就够走到它。
    ///
    /// 记下来是因为它**不在任何一条既有测试的射程里**：夹具都是合法容器或整体截断，
    /// 而这条需要"签名合法 + chunk 头合法 + 第一个令牌就落在 pos==1"——
    /// 是畸变出来的形状，不是人手会构造的形状。
    #[test]
    fn an_eight_byte_container_reproducing_the_ilog2_panic_returns_an_error() {
        let repro = [0x01u8, 0xff, 0xbb, 0x5a, 0x00, 0x00, 0xff, 0xff];
        let r = std::panic::catch_unwind(|| decompress(&repro));
        assert!(
            r.is_ok(),
            "8 字节的畸形容器让解压 unwind：解析面炸掉等于整台机器的扫描停摆"
        );
        // 结果本身允许是错（这就是个坏容器），不允许是炸。
        let _ = r.unwrap();
    }

    /// 位数切分必须在**整个 usize 定义域**上是全函数：pos 来自不受信的字节流。
    ///
    /// 这条测试自己又抓到一个炸点：把 pos=65_536 递进第一版修法时，
    /// `0xFFFFu16 >> 16` 就是 "attempt to shift right with overflow"。
    /// 也就是说 `ilog2` 那处只是**先炸的那个**，不是唯一的那个。
    #[test]
    fn copytoken_split_is_total_over_the_whole_domain() {
        for pos in [0usize, 1, 2, 3, 8, 4096, 65_536, 65_537, usize::MAX] {
            let (bits, _, _) = copytoken_split(pos);
            assert!(
                (4..=15).contains(&bits),
                "pos={pos} 给出 bit_count={bits}：这个位数会让下一句移位炸掉"
            );
        }
        // 手算的期望值（oletools 是 ceil(log2(pos))，位宽至少 4）。这里刻意不用
        // `checked_ilog2` 去算期望值 —— 那就是拿实现验实现，绿得没有意义。
        for (pos, want) in [
            (2u32, 4u32),
            (3, 4),
            (4, 4),
            (16, 4),
            (17, 5),
            (4096, 12),
            (8193, 14),
            (65_536, 15),
            (1_000_000, 15),
        ] {
            assert_eq!(copytoken_split(pos as usize).0, want, "pos={pos}");
        }
    }

    #[test]
    fn a_copy_token_references_earlier_output() {
        // `ABCD` + 回引：位置 4 时 bit_count = 4、长度上限 12；offset=4 → 那 4 个字节
        let mut data = vec![0x01u8];
        let mut body = vec![0x00u8]; // flag：第 0 位字面量…
        body.push(b'A');
        // 手工拼一个 flag=0b00000010 的组：bit0 字面量 'B'? —— 直接用两组的形状：
        // 组1：8 个字面量（'A'..'H'），组2：bit0 = 复制令牌
        let mut out = Vec::new();
        out.push(0x00u8);
        out.extend_from_slice(b"ABCDEFGH");
        out.push(0x01u8); // 组2：bit0 = 复制令牌
        let bit_count = 4u32;
        let offset = 8usize;
        let length = 8usize;
        let token: u16 = (((offset - 1) as u16) << (16 - bit_count)) | ((length - 3) as u16);
        out.extend_from_slice(&token.to_le_bytes());
        body = out;
        let header: u16 = ((body.len() + 2 - 3) as u16) | (0b011 << 12) | (1 << 15);
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&body);
        let got = decompress(&data).unwrap();
        assert_eq!(got, b"ABCDEFGHABCDEFGH");
    }

    #[test]
    fn a_bad_chunk_signature_is_a_loud_error_not_garbage() {
        let mut data = vec![0x01u8];
        let header: u16 = 0x1601; // 签名 0b001（真实 Module1 流开头那两字节）
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            decompress(&data).unwrap_err(),
            VbaError::BadChunkSignature { .. }
        ));
    }

    #[test]
    fn not_a_container_is_rejected() {
        assert!(matches!(
            decompress(b"\xCCnot-compressed").unwrap_err(),
            VbaError::NotCompressed { first: Some(0xCC) }
        ));
        assert!(matches!(
            decompress(b"").unwrap_err(),
            VbaError::NotCompressed { first: None }
        ));
    }

    #[test]
    fn a_back_reference_before_the_start_is_rejected() {
        // 位置 0 就来一个复制令牌：偏离必越界
        let mut data = vec![0x01u8];
        let body = vec![0x01u8, 0x00, 0x00];
        let header: u16 = ((body.len() + 2 - 3) as u16) | (0b011 << 12) | (1 << 15);
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&body);
        assert!(matches!(
            decompress(&data).unwrap_err(),
            VbaError::CopyOutOfRange { .. }
        ));
    }

    #[test]
    fn random_inputs_never_panic() {
        let base = fixture("vba_project.bin");
        for i in 0..base.len() {
            for bit in [0x01u8, 0x80] {
                let mut d = base.clone();
                d[i] ^= bit;
                // 允许任何结果，但不允许 panic / 死循环
                let _ = Cfb::parse(&d).map(|c| {
                    Project::from_cfb(&c)
                        .map(|p| p.extract_sources(&c).len())
                        .ok()
                });
            }
        }
    }
}
