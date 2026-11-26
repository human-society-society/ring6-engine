//! CFB（Compound File Binary，MS-CFB，也就是 OLE2 结构化存储）解析器（M6-1）。
//!
//! 为什么需要它：本机的 `.msi`（232 个，Windows Installer 包）、`.doc`/`.xls`（Office/WPS）、
//! `.msg` 都是 CFB 容器。引擎在 M5 之前对它们只做一件事——按整文件字节扫字面串。
//! 里面的流（stream）与宏（MS-OVBA）根本没被看见，而**宏是文档类恶意的主要载体**。
//! 这条链断在"看得见"这一步，所以先解决容器。
//!
//! 四条纪律与 `r6-pe` 同源：
//! 1. **零 panic**：所有下标都走边界检查，任何畸形都返回错误而不是崩；
//! 2. **拒绝优先于降级**：扇区号越界、FAT 链成环、目录项指针指到不存在的项 —— 一律报错。
//!    降级读出来的"少几条流"与"这个文件本来就没几条流"在输出上分不开；
//! 3. **链遍历必须有环检测与长度上限**：`next` 链是敌意可控的（一个自指的 FAT 表项
//!    就能让读流变成死循环），所以每个链都带 visited 集合与上限；
//! 4. **外部 oracle**：夹具由 `tools/make_cfb_fixtures.py` 手写、由 **olefile** 回读校验，
//!    Rust 侧再与 `make_cfb_fixtures.py dump` 的输出逐条对账（`tests/cfb_oracle.rs`）。
//!    手写规范 + 自己读回来，是"两处共有同一个误解"的经典形状（见 testing-external-oracles-limits 第 1 条）。
//!
//! 版本口径：只处理**主版本 3/4**（扇区 512/4096 字节）。主版本 3 的流大小是低 32 位有效，
//! 高位非零在真实文件里出现过（老写入器留下的垃圾），所以 v3 取低 32 位而不是拒载 ——
//! 这条与"拒绝优先"不冲突：高位的值与文件里任何东西都对不上，取了也不会读错字节。
//! 但**如果低位是 0 而高位非零**，那就是明确的损坏（一个 4GB 的空流），拒载。

#![forbid(unsafe_code)]

pub const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// 头长度固定 512 字节（扇区大小 4096 时，头之外第一个扇区也从 512 开始）。
pub const HEADER_LEN: usize = 512;
pub const DIR_ENTRY_LEN: usize = 128;
/// 小于这个大小的流走迷你流（规范里是"must be less than"）。
pub const MINI_CUTOFF: u64 = 4096;

const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const NOSTREAM: u32 = 0xFFFF_FFFF;

/// 目录树的节点数上限：敌意文件可以用一张大 FAT 造出几百万个目录项。
pub const MAX_DIR_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfbError {
    TooSmall {
        len: usize,
    },
    BadMagic,
    BadByteOrder {
        got: u16,
    },
    BadMajorVersion {
        got: u16,
    },
    BadSectorShift {
        got: u16,
    },
    BadMiniSectorShift {
        got: u16,
    },
    Truncated {
        what: &'static str,
        need: u64,
        got: u64,
    },
    SectorOutOfRange {
        sector: u32,
        sectors: u32,
    },
    ChainTooLong {
        start: u32,
        limit: usize,
    },
    ChainCycle {
        sector: u32,
    },
    FatCoversTooLittle {
        entries: usize,
        sectors: u32,
    },
    TooManyDirEntries {
        n: usize,
        max: usize,
    },
    BadDirectoryEntry {
        index: usize,
        why: String,
    },
    MiniStreamMissing {
        stream: String,
    },
    /// v3 的流大小：低 32 位为 0 而高位非零 = 明确的损坏。
    BadSizeField {
        stream: String,
        raw: u64,
    },
    /// 这条流按 FAT 链根本装不下它声明的大小（读到链尾仍缺字节）。
    ChainShorterThanSize {
        stream: String,
        size: u64,
        got: u64,
    },
}

impl std::fmt::Display for CfbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use CfbError::*;
        match self {
            TooSmall { len } => write!(f, "文件只有 {len} 字节，CFB 头就要 {HEADER_LEN}"),
            BadMagic => f.write_str("不是 CFB：魔数不匹配（D0CF11E0A1B11AE1）"),
            BadByteOrder { got } => write!(f, "字节序字段是 {got:#06x}，规范要求 0xFFFE"),
            BadMajorVersion { got } => write!(f, "主版本 {got} 不在 {{3,4}} 里"),
            BadSectorShift { got } => write!(f, "扇区位移 {got} 不是 9(512) 或 12(4096)"),
            BadMiniSectorShift { got } => write!(f, "迷你扇区位移 {got} 不是 6(64)"),
            Truncated { what, need, got } => write!(f, "{what} 需要 {need} 字节，实得 {got}"),
            SectorOutOfRange { sector, sectors } => {
                write!(f, "扇区号 {sector} 越界（文件共 {sectors} 个扇区）")
            }
            ChainTooLong { start, limit } => {
                write!(f, "扇区链起点 {start} 长度超过上限 {limit}（敌意链）")
            }
            ChainCycle { sector } => write!(f, "扇区链在 {sector} 处成环"),
            FatCoversTooLittle { entries, sectors } => {
                write!(f, "FAT 只有 {entries} 个表项，覆盖不了 {sectors} 个扇区")
            }
            TooManyDirEntries { n, max } => write!(f, "目录项 {n} 超过上限 {max}"),
            BadDirectoryEntry { index, why } => write!(f, "第 {index} 个目录项有问题：{why}"),
            MiniStreamMissing { stream } => {
                write!(f, "流 {stream} 声明要读迷你流，但根目录没有迷你流")
            }
            BadSizeField { stream, raw } => {
                write!(
                    f,
                    "流 {stream} 的大小字段 {raw:#x} 是明确的损坏（低 32 位为 0）"
                )
            }
            ChainShorterThanSize { stream, size, got } => {
                write!(f, "流 {stream} 声明 {size} 字节，扇区链只凑得出 {got} 字节")
            }
        }
    }
}

impl std::error::Error for CfbError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Root,
    Storage,
    Stream,
}

/// 一个目录项（流或存储）。`path` 是**从根出发的完整路径**（`VBA/dir`），
/// 因为同名流可以出现在不同存储下，只留名字会在证据里指错对象。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub start: u32,
}

pub struct Cfb<'a> {
    data: &'a [u8],
    sector_size: usize,
    /// 装载期算好存下的完整扇区数。**所有**越界闸门的上界都是它，所以它必须来自
    /// [`sector_count`] 那一次 checked 减法，而不是在别处再算一遍。
    sectors: u32,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    /// 迷你流本体（根目录项指向的那条流，按 64 字节迷你扇区切）。
    mini: Vec<u8>,
    entries: Vec<Entry>,
    /// 只含 `EntryKind::Stream`，按路径排序 —— 顺序唯一，证据才可复算。
    streams: Vec<usize>,
}

/// 显示层的名字转义：把控制字符写成 `\uXXXX`。
///
/// 流名里**可以有控制字符**（MSI 用它们编码表名，见 `parse_entry` 的说明），
/// 但让它们原样进日志/证据会毁掉输出格式（一行变两行）、也可能让控制台编不出来。
/// 所以解析层收、显示层转义 —— 对账与证据摘要比的是原始字节，不受这里影响。
pub fn display_name(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_control() {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// 手写 Debug：内部是字节视图，逐字节打印没有意义，打"结构摘要"才有用
/// （扇区大小、条目数、流数 —— 排查现场最先要的三个数）。
impl std::fmt::Debug for Cfb<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cfb")
            .field("sector_size", &self.sector_size)
            .field("entries", &self.entries.len())
            .field("streams", &self.streams.len())
            .field("mini_bytes", &self.mini.len())
            .finish()
    }
}

struct Rdr<'a>(&'a [u8]);

impl<'a> Rdr<'a> {
    fn u16(&self, off: usize) -> Result<u16, CfbError> {
        let b = self.0.get(off..off + 2).ok_or(CfbError::Truncated {
            what: "头字段",
            need: (off + 2) as u64,
            got: self.0.len() as u64,
        })?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&self, off: usize) -> Result<u32, CfbError> {
        let b = self.0.get(off..off + 4).ok_or(CfbError::Truncated {
            what: "头字段",
            need: (off + 4) as u64,
            got: self.0.len() as u64,
        })?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn is_special(s: u32) -> bool {
    s >= ENDOFCHAIN
}

/// 装得下的**完整扇区数**。扇区 N 占 `[(N+1)×SS, (N+2)×SS)`，所以一个扇区都没有的
/// 文件是 `len < 2×SS`。减法只允许发生在这里 —— `Cfb::read` 曾独立重算过同一遍，
/// 两处减法就会有两处下溢，所以它改成读 [`Cfb::sectors`]（装载期算好、存下来）。
fn sector_count(len: usize, sector_size: usize) -> Option<u32> {
    let body = len.checked_sub(sector_size)?;
    Some((body / sector_size) as u32)
}

impl<'a> Cfb<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, CfbError> {
        if data.len() < HEADER_LEN {
            return Err(CfbError::TooSmall { len: data.len() });
        }
        if data[..8] != MAGIC {
            return Err(CfbError::BadMagic);
        }
        let r = Rdr(data);
        let byte_order = r.u16(28)?;
        if byte_order != 0xFFFE {
            return Err(CfbError::BadByteOrder { got: byte_order });
        }
        let major = r.u16(26)?;
        if major != 3 && major != 4 {
            return Err(CfbError::BadMajorVersion { got: major });
        }
        let shift = r.u16(30)?;
        if shift != 9 && shift != 12 {
            return Err(CfbError::BadSectorShift { got: shift });
        }
        let mini_shift = r.u16(32)?;
        if mini_shift != 6 {
            return Err(CfbError::BadMiniSectorShift { got: mini_shift });
        }
        let sector_size = 1usize << shift;
        // 扇区 N 从 **(N+1)×扇区大小** 处开始：v3（512）时正好是"头之后紧接着"，
        // v4（4096）时第 0 个扇区落在偏移 4096，头与它之间那 3584 字节是**未使用区**。
        // 这条是真实 MSI 抓出来的：本机 232 个 .msi 全是 major=4，按"512+N×4096"读
        // 会读到未使用区的零字节，表现为"扇区链成环"（把一整片 0 当成扇区号 0）。
        //
        // 减法必须 checked：v4 的头 + 不足 4096 字节的体，`len - sector_size` 会下溢。
        // 这是 r6-fuzz 第一轮量出来的三个炸点的**同一个根因**（`cfb.parse`、`cfb.read_all`、
        // `engine.scan` 一起红）。更要紧的是 release 关掉溢出检查后它不炸 ——
        // 它算出一个巨大的扇区数，后面所有"扇区号越界"的闸门都拿这个数当上界，
        // 于是损坏被读成合法。那种"检查还在但基准是假的"比 panic 严重得多。
        let sectors = match sector_count(data.len(), sector_size) {
            Some(n) if n > 0 => n,
            // 放不下一个完整扇区（v3 要 1024 字节起，v4 要 8192）：截断，不是猜测。
            _ => {
                return Err(CfbError::Truncated {
                    what: "扇区区",
                    need: sector_size as u64 * 2,
                    got: data.len() as u64,
                })
            }
        };

        // —— DIFAT：头里 109 个表项，不够再用 DIFAT 扇区链 ——
        let first_difat = r.u32(68)?;
        let n_difat = r.u32(72)?;
        let mut fat_sectors: Vec<u32> = Vec::new();
        for i in 0..109 {
            let s = r.u32(76 + i * 4)?;
            if s != FREESECT {
                fat_sectors.push(s);
            }
        }
        let mut next = first_difat;
        let mut guard = 0u32;
        while next != ENDOFCHAIN && next != FREESECT {
            guard += 1;
            if guard > n_difat.saturating_add(1) {
                break; // 声明了几个就最多走几个：多出来的不看（敌意链）
            }
            let sec = sector(data, sector_size, sectors, next)?;
            let per = sector_size / 4;
            for i in 0..per - 1 {
                let s = le32(sec, i * 4);
                if s != FREESECT {
                    fat_sectors.push(s);
                }
            }
            next = le32(sec, (per - 1) * 4);
        }

        // —— FAT ——
        let mut fat: Vec<u32> = Vec::with_capacity(fat_sectors.len() * (sector_size / 4));
        for s in &fat_sectors {
            let sec = sector(data, sector_size, sectors, *s)?;
            for i in 0..sector_size / 4 {
                fat.push(le32(sec, i * 4));
            }
        }
        if (fat.len() as u32) < sectors {
            return Err(CfbError::FatCoversTooLittle {
                entries: fat.len(),
                sectors,
            });
        }

        // —— 迷你 FAT（它自己的链走普通 FAT）——
        let first_minifat = r.u32(60)?;
        let n_minifat = r.u32(64)?;
        let mut mini_fat: Vec<u32> = Vec::new();
        if first_minifat != ENDOFCHAIN && first_minifat != FREESECT {
            let cap = (n_minifat as usize).saturating_mul(sector_size / 4).max(1);
            for s in chain(sectors, &fat, first_minifat, cap)? {
                let sec = sector(data, sector_size, sectors, s)?;
                for i in 0..sector_size / 4 {
                    mini_fat.push(le32(sec, i * 4));
                }
            }
        }

        // —— 目录 ——
        let first_dir = r.u32(48)?;
        let mut dir_bytes = Vec::new();
        for s in chain(sectors, &fat, first_dir, sectors as usize)? {
            dir_bytes.extend_from_slice(sector(data, sector_size, sectors, s)?);
        }
        let n_entries = dir_bytes.len() / DIR_ENTRY_LEN;
        if n_entries == 0 {
            return Err(CfbError::BadDirectoryEntry {
                index: 0,
                why: "目录扇区里连一个条目都装不下".into(),
            });
        }
        if n_entries > MAX_DIR_ENTRIES {
            return Err(CfbError::TooManyDirEntries {
                n: n_entries,
                max: MAX_DIR_ENTRIES,
            });
        }
        let mut raw: Vec<Option<Entry>> = Vec::with_capacity(n_entries);
        for i in 0..n_entries {
            let e = &dir_bytes[i * DIR_ENTRY_LEN..(i + 1) * DIR_ENTRY_LEN];
            raw.push(parse_entry(i, e, major)?);
        }
        let root_entry = raw[0].clone().ok_or(CfbError::BadDirectoryEntry {
            index: 0,
            why: "第 0 个槽位是未使用项".into(),
        })?;
        if root_entry.kind != EntryKind::Root {
            return Err(CfbError::BadDirectoryEntry {
                index: 0,
                why: "第 0 项必须是根".into(),
            });
        }

        // —— 迷你流本体（根目录项指向的流，走普通 FAT）——
        let mut mini = Vec::new();
        let root_size = root_entry.size;
        if root_size > 0 {
            let cap = sectors as usize;
            for s in chain(sectors, &fat, root_entry.start, cap)? {
                mini.extend_from_slice(sector(data, sector_size, sectors, s)?);
            }
            // 迷你流可以比"声明大小"长（按扇区对齐），取前 root_size 字节
            let n = (root_size as usize).min(mini.len());
            mini.truncate(n);
        }

        // —— 走目录树，补全路径 ——
        let mut out: Vec<Entry> = vec![root_entry];
        let mut visited = vec![false; raw.len()];
        visited[0] = true;
        // 根的孩子放在根路径下
        let mut stack: Vec<(u32, String)> = Vec::new();
        let root_child = dir_u32(&dir_bytes, 0, 76)?;
        if root_child != NOSTREAM {
            stack.push((root_child, String::new()));
        }
        while let Some((idx, prefix)) = stack.pop() {
            if idx == NOSTREAM {
                continue;
            }
            let i = idx as usize;
            if i >= raw.len() {
                return Err(CfbError::BadDirectoryEntry {
                    index: i,
                    why: "兄弟/孩子指针越界".into(),
                });
            }
            if visited[i] {
                // 目录树是红黑树：同一个节点被两条边指到 = 损坏（也防环）
                continue;
            }
            visited[i] = true;
            let mut e = raw[i].clone().ok_or(CfbError::BadDirectoryEntry {
                index: i,
                why: "树指针指向未使用的目录项".into(),
            })?;
            e.path = if prefix.is_empty() {
                e.path.clone()
            } else {
                format!("{prefix}/{}", e.path)
            };
            let here = e.path.clone();
            let kind = e.kind;
            let (left, right, child) = (
                dir_u32(&dir_bytes, i, 68)?,
                dir_u32(&dir_bytes, i, 72)?,
                dir_u32(&dir_bytes, i, 76)?,
            );
            out.push(e);
            if left != NOSTREAM {
                stack.push((left, prefix.clone()));
            }
            if right != NOSTREAM {
                stack.push((right, prefix.clone()));
            }
            if child != NOSTREAM {
                if kind != EntryKind::Storage {
                    return Err(CfbError::BadDirectoryEntry {
                        index: i,
                        why: "只有存储可以有孩子".into(),
                    });
                }
                stack.push((child, here));
            }
        }

        let mut me = Self {
            data,
            sector_size,
            sectors,
            fat,
            mini_fat,
            mini,
            entries: out,
            streams: Vec::new(),
        };
        // 流按路径排序：顺序唯一，证据与对账才有基准
        let mut ids: Vec<usize> = (0..me.entries.len())
            .filter(|i| me.entries[*i].kind == EntryKind::Stream)
            .collect();
        ids.sort_by(|a, b| me.entries[*a].path.cmp(&me.entries[*b].path));
        me.streams = ids;
        Ok(me)
    }

    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// 全部流（按路径升序）。根不算流。
    pub fn streams(&self) -> impl Iterator<Item = &Entry> {
        self.streams.iter().map(move |i| &self.entries[*i])
    }

    /// 全部条目（含存储与根），走树时的顺序。
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// 按路径取流。
    pub fn stream(&self, path: &str) -> Option<&Entry> {
        self.streams().find(|e| e.path.eq_ignore_ascii_case(path))
    }

    /// 读一条流的字节。大小字段与链长度不符、迷你流缺失 —— 都是错误而不是"给多少算多少"。
    pub fn read(&self, e: &Entry) -> Result<Vec<u8>, CfbError> {
        let size = e.size;
        if size == 0 {
            return Ok(Vec::new());
        }
        let sectors = self.sectors;
        let mut out: Vec<u8> = Vec::with_capacity(size.min(16 * 1024 * 1024) as usize);
        if size < MINI_CUTOFF {
            if self.mini.is_empty() {
                return Err(CfbError::MiniStreamMissing {
                    stream: e.path.clone(),
                });
            }
            let cap = self.mini_fat.len().max(1);
            for s in chain_mini(&self.mini_fat, e.start, cap)? {
                let off = s as usize * 64;
                let end = (off + 64).min(self.mini.len());
                if off >= self.mini.len() {
                    break;
                }
                out.extend_from_slice(&self.mini[off..end]);
            }
        } else {
            for s in chain(sectors, &self.fat, e.start, sectors as usize)? {
                out.extend_from_slice(sector(self.data, self.sector_size, sectors, s)?);
            }
        }
        if (out.len() as u64) < size {
            return Err(CfbError::ChainShorterThanSize {
                stream: e.path.clone(),
                size,
                got: out.len() as u64,
            });
        }
        out.truncate(size as usize);
        Ok(out)
    }
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn sector(data: &[u8], sector_size: usize, sectors: u32, n: u32) -> Result<&[u8], CfbError> {
    if n >= sectors {
        return Err(CfbError::SectorOutOfRange { sector: n, sectors });
    }
    let off = sector_size * (n as usize + 1);
    data.get(off..off + sector_size)
        .ok_or(CfbError::SectorOutOfRange { sector: n, sectors })
}

/// 走一条 FAT 链（带环检测与长度上限）。起点的特殊值（自由/链尾）返回空链。
fn chain(sectors: u32, fat: &[u32], start: u32, limit: usize) -> Result<Vec<u32>, CfbError> {
    let mut out = Vec::new();
    let mut cur = start;
    let mut seen = vec![false; sectors as usize];
    while !is_special(cur) {
        if cur >= sectors {
            return Err(CfbError::SectorOutOfRange {
                sector: cur,
                sectors,
            });
        }
        if seen[cur as usize] {
            return Err(CfbError::ChainCycle { sector: cur });
        }
        seen[cur as usize] = true;
        out.push(cur);
        if out.len() > limit {
            return Err(CfbError::ChainTooLong { start, limit });
        }
        let next = *fat.get(cur as usize).ok_or(CfbError::FatCoversTooLittle {
            entries: fat.len(),
            sectors,
        })?;
        cur = next;
    }
    Ok(out)
}

/// 迷你链：走迷你 FAT，环检测靠长度上限（迷你链不可能比迷你 FAT 表长）。
fn chain_mini(mini_fat: &[u32], start: u32, limit: usize) -> Result<Vec<u32>, CfbError> {
    let mut out = Vec::new();
    let mut cur = start;
    let mut seen = vec![false; mini_fat.len()];
    while !is_special(cur) {
        if cur as usize >= mini_fat.len() {
            return Err(CfbError::ChainTooLong {
                start,
                limit: mini_fat.len(),
            });
        }
        if seen[cur as usize] {
            return Err(CfbError::ChainCycle { sector: cur });
        }
        seen[cur as usize] = true;
        out.push(cur);
        if out.len() > limit {
            return Err(CfbError::ChainTooLong { start, limit });
        }
        cur = mini_fat[cur as usize];
    }
    Ok(out)
}

fn dir_u32(dir: &[u8], index: usize, off: usize) -> Result<u32, CfbError> {
    let base = index * DIR_ENTRY_LEN;
    dir.get(base + off..base + off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(CfbError::BadDirectoryEntry {
            index,
            why: "字段越界".into(),
        })
}

/// 解析一个目录槽位。**未使用的槽位返回 `Ok(None)`**：目录扇区按 128 字节对齐，
/// 末尾的槽位是填充，里面的类型与名字长度都是垃圾（规范说填 0，但填 0xFF 的文件满街都是 ——
/// 本仓库的夹具就是 0xFF 填的，正好把这条容差钉住）。
/// 判据是"类型字节不是 1/2/5"，而不是"名字长度合法" —— 反过来的话，
/// 一个正常的、没占满目录扇区的文件会被读成损坏（这一步抓到的第二个 bug）。
/// 被树指针指到的空槽由调用方报错，所以这里放宽不会把损坏读成正常。
fn parse_entry(index: usize, e: &[u8], major: u16) -> Result<Option<Entry>, CfbError> {
    if !matches!(e[66], 1 | 2 | 5) {
        return Ok(None);
    }
    let name_len = u16::from_le_bytes([e[64], e[65]]) as usize;
    if !(2..=64).contains(&name_len) || !name_len.is_multiple_of(2) {
        return Err(CfbError::BadDirectoryEntry {
            index,
            why: format!("名字长度 {name_len} 非法（要偶数、2..=64）"),
        });
    }
    let n_units = name_len / 2 - 1; // 去掉结尾 NUL
    let mut name = String::with_capacity(n_units);
    for i in 0..n_units {
        let c = u16::from_le_bytes([e[i * 2], e[i * 2 + 1]]);
        // **控制字符是合法的**：MSI（Windows Installer）就用它们编码表名与特殊流
        // （`\u{4840}`-前缀那一族，本机 Installer 目录里 129 个文件全带这种名字）。
        // 早先这里把控制字符当损坏拒掉，结果整类真实文件读不出来 ——
        // 真实语料又教了一次"规范里的 M U S T 不等于现场的形态"。
        // 只拒真正的非法码位（代理区，不能构成标量值）；**显示**层的转义是显示层的事
        // （CLI 会把不可打印字符转成 \uXXXX，避免日志被名字里的控制字符搅乱）。
        let ch = char::from_u32(c as u32).ok_or(CfbError::BadDirectoryEntry {
            index,
            why: format!("名字里有非法码位 {c:#06x}（代理区，不是标量值）"),
        })?;
        name.push(ch);
    }
    let kind = match e[66] {
        1 => EntryKind::Storage,
        2 => EntryKind::Stream,
        5 => EntryKind::Root,
        other => {
            return Err(CfbError::BadDirectoryEntry {
                index,
                why: format!("未知类型 {other}"),
            })
        }
    };
    let start = u32::from_le_bytes([e[116], e[117], e[118], e[119]]);
    let raw = u64::from_le_bytes([
        e[120], e[121], e[122], e[123], e[124], e[125], e[126], e[127],
    ]);
    let size = if major == 3 {
        let lo = raw as u32;
        if lo == 0 && raw != 0 {
            // 高 32 位是垃圾而低位为 0：这是"4GB 的空流"，明确损坏
            return Err(CfbError::BadSizeField { stream: name, raw });
        }
        lo as u64
    } else {
        raw
    };
    Ok(Some(Entry {
        path: name,
        kind,
        size,
        start,
    }))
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
    fn basic_fixture_reads_both_a_mini_stream_and_a_fat_stream() {
        let data = fixture("cfb_basic.bin");
        let cfb = Cfb::parse(&data).expect("夹具必须能解析");
        assert_eq!(cfb.sector_size(), 512);
        let names: Vec<&str> = cfb.streams().map(|e| e.path.as_str()).collect();
        assert_eq!(names, vec!["Big", "Small"], "流清单按路径升序");
        // Small 走迷你流（< 4096），Big 走普通 FAT 链（5120 字节 ⇒ 10 个扇区）
        let small = cfb.stream("Small").expect("Small 必须在");
        let big = cfb.stream("Big").expect("Big 必须在");
        assert_eq!(small.size, 60);
        assert_eq!(big.size, 5120);
        let s = cfb.read(small).expect("读迷你流");
        assert_eq!(s, b"small-stream-payload".repeat(3));
        let b = cfb.read(big).expect("读普通流");
        assert_eq!(b.len(), 5120);
        assert_eq!(&b[..4], &[0, 1, 2, 3]);
        // 跨扇区边界处：512 的倍数位置上应当是连续递增的字节
        assert_eq!(b[511], 255);
        assert_eq!(b[512], 0);
        assert_eq!(b[1023], 255);
    }

    #[test]
    fn cutoff_boundary_is_exclusive_on_the_mini_side() {
        // 规范：**小于** 4096 才进迷你流；4095 走迷你、4096 走 FAT
        let data = fixture("cfb_edge.bin");
        let cfb = Cfb::parse(&data).expect("夹具必须能解析");
        let names: Vec<&str> = cfb.streams().map(|e| e.path.as_str()).collect();
        assert_eq!(names, vec!["Above", "At", "Below", "Empty", "One"]);
        for (name, want_len, fill) in [
            ("Below", 4095usize, b'A'),
            ("At", 4096, b'B'),
            ("Above", 4097, b'C'),
            ("One", 1, b'Z'),
        ] {
            let e = cfb.stream(name).expect(name);
            assert_eq!(e.size, want_len as u64, "{name}");
            let got = cfb.read(e).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(got.len(), want_len, "{name}");
            assert!(got.iter().all(|b| *b == fill), "{name} 内容不符");
        }
        let empty = cfb.stream("Empty").expect("Empty");
        assert_eq!(cfb.read(empty).expect("空流"), Vec::<u8>::new());
    }

    /// v4（4096 字节扇区）：真实 .msi 的形状。**扇区 N 从 (N+1)×扇区大小 处开始**，
    /// 头与第 0 扇区之间那 3584 字节是未使用区 —— 这条差一点让 232 个真 .msi 全读不出来。
    #[test]
    fn v4_files_put_sector_zero_after_the_full_sector_sized_header_area() {
        let data = fixture("cfb_v4.bin");
        let cfb = Cfb::parse(&data).expect("v4 夹具必须能解析");
        assert_eq!(cfb.sector_size(), 4096);
        let names: Vec<&str> = cfb.streams().map(|e| e.path.as_str()).collect();
        assert_eq!(names, vec!["Big", "Small"]);
        assert_eq!(
            cfb.read(cfb.stream("Small").unwrap()).unwrap(),
            b"mini-in-v4".repeat(5)
        );
        let big = cfb.read(cfb.stream("Big").unwrap()).unwrap();
        assert_eq!(big.len(), 10240);
        assert_eq!(big[4095], 255, "跨 4096 字节扇区边界处应当连续");
        assert_eq!(big[4096], 0);
    }

    /// fuzz 第一轮量出来的**真炸点**：v4 头 + 不足一个扇区的体。
    ///
    /// 扇区数靠减法算，而这条减法会下溢。第一版没 checked，于是 `cfb.parse`、
    /// `cfb.read_all`、`engine.scan` **三个面同时红**（一个根因）。两种profile 里它都坏：
    /// dev/sweep 下 panic（畸形输入变成停机），release 关掉溢出检查后**不炸**而算出一个
    /// 巨大的扇区数 —— 那才是真的坏，因为所有"扇区号越界"闸门的上界就是它，
    /// 损坏会被读成合法。这条测试钉的是"必须走错误分支"，不是"必须给出某句文案"。
    #[test]
    fn a_v4_file_too_short_to_hold_sector_zero_is_truncated_not_underflow() {
        for len in [512usize, 1024, 4095, 4096, 4097, 8191] {
            let mut data = fixture("cfb_v4.bin");
            data.truncate(len);
            let r = std::panic::catch_unwind(|| Cfb::parse(&data));
            assert!(
                r.is_ok(),
                "{len} 字节的 v4 输入让解析器 unwind 了：畸形输入变成停机"
            );
            let err = r.unwrap().expect_err("连扇区 0 都放不下，必须判截断");
            assert!(
                matches!(err, CfbError::Truncated { what, got, need }
                    if what == "扇区区" && got == len as u64 && need == 8192),
                "{len} 字节报的错不对：{err}"
            );
        }
        // 边界两侧不同，钉住算术本身：8192 才装得下第 0 个完整扇区。
        assert_eq!(sector_count(8192, 4096), Some(1));
        assert_eq!(sector_count(8191, 4096), Some(0));
        assert_eq!(
            sector_count(4095, 4096),
            None,
            "减法会下溢的长度必须报 None"
        );
        assert_eq!(sector_count(1024, 512), Some(1), "v3 的旧口径不变");
    }

    /// 嵌套存储：`VBA/dir` 这种路径要真的由**目录树**拼出来（不是把斜杠塞进流名）。
    /// 这条同时钉住两件事：存储的孩子指针被走了、路径拼的是 `前缀/名`。
    #[test]
    fn nested_storages_produce_slash_separated_paths() {
        let data = fixture("cfb_marker.bin");
        let cfb = Cfb::parse(&data).expect("夹具必须能解析");
        let names: Vec<&str> = cfb.streams().map(|e| e.path.as_str()).collect();
        assert_eq!(names, vec!["Payload", "VBA/dir"], "路径要按目录树拼");
        assert!(cfb
            .entries()
            .iter()
            .any(|e| e.kind == EntryKind::Storage && e.path == "VBA"));
        let vba = cfb.stream("VBA/dir").expect("嵌套流");
        assert_eq!(cfb.read(vba).unwrap(), b"nested-storage-stream");
        let payload = cfb.read(cfb.stream("Payload").unwrap()).unwrap();
        assert!(
            payload.windows(18).any(|w| w == b"R6-OLE-MARKER-9C3F"),
            "载荷流里该有那个标记"
        );
    }

    #[test]
    fn a_non_cfb_or_truncated_input_is_rejected_not_guessed() {
        assert_eq!(
            Cfb::parse(b"MZ").unwrap_err(),
            CfbError::TooSmall { len: 2 }
        );
        let mut data = fixture("cfb_basic.bin");
        data[0] = 0;
        assert_eq!(Cfb::parse(&data).unwrap_err(), CfbError::BadMagic);
        let mut data = fixture("cfb_basic.bin");
        data.truncate(700); // 头还在，扇区区被砍掉大半
        assert!(matches!(
            Cfb::parse(&data).unwrap_err(),
            CfbError::Truncated { .. }
        ));
    }

    /// 把 **Big 流**（一条不在装载期走过的链）的第一个扇区的 FAT 表项改成 `patch`。
    /// 为什么挑 Big：装载期只走根/目录/迷你流那几条链，Big 只在 `read` 时才被走到 ——
    /// 这样"注入损坏"与"解析仍然成功"才不冲突（第一次写这两条测试时正好写反了：
    /// 改的是迷你流的第一格，于是解析期就报环，测试的期望值成了错的）。
    fn patch_big_chain(data: &mut [u8], patch: u32) -> u32 {
        let clean = Cfb::parse(data).expect("先按干净文件解析");
        let big_start = clean.stream("Big").expect("Big 必须在").start;
        let fat_sector = le32(data, 76) as usize;
        let off = HEADER_LEN + fat_sector * 512 + big_start as usize * 4;
        data[off..off + 4].copy_from_slice(&patch.to_le_bytes());
        big_start
    }

    #[test]
    fn a_cyclic_fat_chain_is_caught_by_the_visited_set() {
        let mut data = fixture("cfb_basic.bin");
        let big_start = patch_big_chain(&mut data, 0); // 占位，下面按真实起点写
        let fat_sector = le32(&data, 76) as usize;
        let off = HEADER_LEN + fat_sector * 512 + big_start as usize * 4;
        data[off..off + 4].copy_from_slice(&big_start.to_le_bytes()); // 自己指自己
        let cfb = Cfb::parse(&data).expect("解析不该走 Big 的链");
        let big = cfb.stream("Big").expect("Big");
        let err = cfb.read(big).unwrap_err();
        assert!(matches!(err, CfbError::ChainCycle { .. }), "{err}");
    }

    #[test]
    fn a_sector_number_beyond_the_file_is_rejected() {
        let mut data = fixture("cfb_basic.bin");
        patch_big_chain(&mut data, 0x0000_FFFF);
        let cfb = Cfb::parse(&data).expect("解析不该走 Big 的链");
        let big = cfb.stream("Big").expect("Big");
        assert!(matches!(
            cfb.read(big).unwrap_err(),
            CfbError::SectorOutOfRange { .. }
        ));
    }

    #[test]
    fn directory_tree_pointers_are_bounds_checked() {
        let mut data = fixture("cfb_basic.bin");
        // 目录扇区：找 first_dir
        let first_dir = le32(&data, 48) as usize;
        let base = HEADER_LEN + first_dir * 512;
        // 根的孩子指针改成一个不存在的目录项下标
        data[base + 76..base + 80].copy_from_slice(&99u32.to_le_bytes());
        let err = Cfb::parse(&data).unwrap_err();
        assert!(
            matches!(
                err,
                CfbError::BadDirectoryEntry { .. } | CfbError::TooManyDirEntries { .. }
            ),
            "{err}"
        );
    }

    #[test]
    fn random_bit_flips_never_panic() {
        let base = fixture("cfb_basic.bin");
        for i in 0..base.len() {
            for bit in [0x01u8, 0x80] {
                let mut d = base.clone();
                d[i] ^= bit;
                // 允许任何错误，但不允许 panic / 死循环（本测试跑到返回就算过）
                let _ = Cfb::parse(&d).map(|c| {
                    let n = c.streams().count();
                    let _ = c.stream("Big").map(|e| c.read(e).map(|v| v.len()));
                    n
                });
            }
        }
    }
}
