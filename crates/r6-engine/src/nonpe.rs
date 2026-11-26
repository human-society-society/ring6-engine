//! L9 非 PE 结构判据层（2026-11-21 架构改动）。
//!
//! ## 为什么要有这一层
//!
//! 在此之前，非 PE 输入在 `ml_contributions` 里只拿到一句
//! 「L3 未评分：不是可解析出头的 PE」，然后就没有任何**结构性观测**：
//! ELF 的程序头、Mach-O 的 load command、文本里的长编码游程全都没被看过。
//! V0 因此同时表示「看过了没问题」和「根本没看」—— 能力边界的 ρ 在这种
//! 口径下没法诚实计算。这一层把两者分开。
//!
//! ## 它不做什么（同等重要）
//!
//! 1. **不造检出**：只出 `Layer::Specialized` / `Strength::Indicative`，
//!    分数上限 240 < `FusePolicy::prompt_min`(300) ⇒ 单独永远只到 V1(Record)。
//!    它把「V0=没看」改成「V1=看过并记下结构事实」，不制造 V3。
//! 2. **不改模型**：`r6-vec1220` 的 1220 维布局、`.mod`/`.cal` 一个字节都不动。
//!    GBDT 只看 PE，这是事实；补的是**另一条观测面**，不是把 ELF 硬塞进 PE 特征表。
//! 3. **不做字面串匹配**：那是 L2 rulev2 的 ELF/JS/sh/ps1 四族的工作。
//!    这里全是规则语言表达不了的东西（标志位、区间、游程长度、熵）。
//! 4. **不对无分母的面计分**：容器/未知二进制没有良性分母，只产
//!    `gap:no_benign_denominator`；Mach-O 良性分母只有 9 件，同样只产 GAP。
//!
//! ## 权重从哪来
//!
//! `nonpe_axes.inc.rs` 由 `tools/nonpe_decide.py` 从声明分母上的量尺生成，
//! 判据定义由 `tools/nonpe_facts.py` 独立实现（Python oracle），
//! 逐文件对账走 `tools/nonpe_oracle.py`。**本文件手写会漂移的只有解析逻辑**，
//! 任何权重数字都不在这里拍。
//!
//! ## 保守口径
//!
//! 同一层里多个判据**只取最强的一轴，不求和**：ELF 判据的有效独立数只有
//! 5.02/13、文本 4.51/10，求和会系统性高估证据（上一轮 ELF 12 条规则
//! 2.35/12 的教训）。跨包 q 取最小、分层 LLR 取最小、任一项坍缩即零权重。

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// 一条判据轴。`include!` 的表由量尺生成，字段语义见生成脚本。
pub struct Axis {
    pub name: &'static str,
    pub fmt: &'static str,
    pub members: &'static [&'static str],
    pub mutable: bool,
    pub llr: f64,
    pub weight: u16,
}

include!("nonpe_axes.inc.rs");

/// 一次结构观测。**事实与缺口分开**：事实是「看到了什么」，缺口是「没能力看到什么」。
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    /// elf / macho / text / container / blob
    pub fmt: &'static str,
    /// 全部判据码（含 `o_` 观测标记和 `w_` 判据），排序后给出，便于逐字节对账。
    pub facts: Vec<&'static str>,
    /// 覆盖缺口，机器可读，不藏在中文备注里。
    pub gaps: Vec<&'static str>,
    /// 最强轴的权重（0 = 只有观测、不计分）。
    pub score: u16,
    /// 这条结论是否完全建立在攻击者可改字段上（ELF/Mach-O 头）。
    pub mutable_only: bool,
    pub best_axis: Option<&'static str>,
    pub best_llr: f64,
    /// 给人看的一行结构摘要（class/machine/段数等），只做说明，不参与判决。
    pub detail: String,
}

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

fn u16at(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    let a = [s[0], s[1]];
    Some(if le {
        u16::from_le_bytes(a)
    } else {
        u16::from_be_bytes(a)
    })
}

fn u32at(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if le {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    })
}

fn u64at(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(if le {
        u64::from_le_bytes(a)
    } else {
        u64::from_be_bytes(a)
    })
}

fn count_sub(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    for &x in b {
        c[x as usize] += 1;
    }
    let n = b.len() as f64;
    c.iter().filter(|&&v| v > 0).fold(0.0f64, |acc, &v| {
        let p = v as f64 / n;
        acc - p * p.log2()
    })
}

fn longest_run(b: &[u8], allowed: &[u8; 256], floor: usize) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for &x in b {
        if allowed[x as usize] != 0 {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    if best >= floor {
        best
    } else {
        0
    }
}

fn charset(chars: &[u8]) -> [u8; 256] {
    let mut t = [0u8; 256];
    for &c in chars {
        t[c as usize] = 1;
    }
    t
}

// ---- ELF ------------------------------------------------------------------

struct Load {
    off: u64,
    filesz: u64,
    vaddr: u64,
    memsz: u64,
    flags: u32,
    align: u64,
}

fn elf_facts(b: &[u8], size: u64, f: &mut BTreeSet<&'static str>) -> String {
    if b.len() < 16 || !b.starts_with(b"\x7fELF") {
        return String::new();
    }
    let cls = b[4];
    let endian = b[5];
    if !matches!(cls, 1 | 2) || !matches!(endian, 1 | 2) {
        f.insert("w_elf_bad_ident");
        return String::new();
    }
    let le = endian == 1;
    let is64 = cls == 2;
    let need = if is64 { 64 } else { 52 };
    if b.len() < need {
        f.insert("w_elf_truncated_ehdr");
        return format!(
            "class={} endian={}",
            if is64 { 64 } else { 32 },
            if le { "le" } else { "be" }
        );
    }
    let (etype, machine, entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) =
        if is64 {
            (
                u16at(b, 16, le),
                u16at(b, 18, le),
                u64at(b, 24, le),
                u64at(b, 32, le),
                u64at(b, 40, le),
                u16at(b, 54, le),
                u16at(b, 56, le),
                u16at(b, 58, le),
                u16at(b, 60, le),
                u16at(b, 62, le),
            )
        } else {
            (
                u16at(b, 16, le),
                u16at(b, 18, le),
                u32at(b, 24, le).map(u64::from),
                u32at(b, 28, le).map(u64::from),
                u32at(b, 32, le).map(u64::from),
                u16at(b, 42, le),
                u16at(b, 44, le),
                u16at(b, 46, le),
                u16at(b, 48, le),
                u16at(b, 50, le),
            )
        };
    // 头已经在长度检查里保证可读；这里只做防御性 unwrap，避免把 Option 铺满后续逻辑。
    let (etype, machine, entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = match (
        etype, machine, entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx,
    ) {
        (
            Some(a),
            Some(b),
            Some(c),
            Some(d),
            Some(e),
            Some(g),
            Some(h),
            Some(i),
            Some(j),
            Some(k),
        ) => (a, b, c, d, e, g, h, i, j, k),
        _ => {
            f.insert("w_elf_truncated_ehdr");
            return String::new();
        }
    };
    let detail = format!(
        "class={} endian={} type={} machine={} phnum={} shnum={} e_entry=0x{:x}",
        if is64 { 64 } else { 32 },
        if le { "le" } else { "be" },
        etype,
        machine,
        phnum,
        shnum,
        entry
    );
    f.insert("o_elf_hdr_ok");
    if phoff == 0 || phnum == 0 {
        f.insert("w_elf_no_phdr");
    }
    if shoff == 0 && shnum == 0 {
        f.insert("w_elf_no_shdr");
    }
    if shnum == 0 && shstrndx == 0 {
        f.insert("w_elf_no_shstr");
    }
    if phoff != 0 && phnum != 0 && phentsize != 0 {
        let table_end = phoff.saturating_add((phnum as u64).saturating_mul(phentsize as u64));
        if table_end > size {
            f.insert("w_elf_phdr_beyond_eof");
        }
        if table_end > b.len() as u64 {
            f.insert("w_elf_phdr_truncated");
        }
    }
    if shoff != 0
        && shnum != 0
        && shentsize != 0
        && shoff.saturating_add((shnum as u64).saturating_mul(shentsize as u64)) > size
    {
        f.insert("w_elf_shdr_beyond_eof");
    }
    if entry == 0 {
        f.insert("w_elf_entry_zero");
    }

    let phent_min: u16 = if is64 { 56 } else { 32 };
    if phentsize < phent_min {
        f.insert("w_elf_bad_phentsize");
        return detail;
    }

    let mut loads: Vec<Load> = Vec::new();
    let mut has_interp = false;
    let mut has_stack = false;
    let mut exec_stack = false;
    let mut wx = false;
    let mut ok = true;
    for i in 0..phnum.min(4096) {
        let off = match phoff.checked_add((i as u64).saturating_mul(phentsize as u64)) {
            Some(v) => v as usize,
            None => {
                ok = false;
                break;
            }
        };
        if off.saturating_add(phent_min as usize) > b.len() {
            ok = false;
            break;
        }
        let (ptype, pflags, poff, pvaddr, pfilesz, pmemsz, palign) = if is64 {
            match (
                u32at(b, off, le),
                u32at(b, off + 4, le),
                u64at(b, off + 8, le),
                u64at(b, off + 16, le),
                u64at(b, off + 32, le),
                u64at(b, off + 40, le),
                u64at(b, off + 48, le),
            ) {
                (Some(a), Some(b2), Some(c), Some(d), Some(e), Some(g), Some(h)) => {
                    (a, b2, c, d, e, g, h)
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        } else {
            match (
                u32at(b, off, le),
                u32at(b, off + 24, le),
                u32at(b, off + 4, le).map(u64::from),
                u32at(b, off + 8, le).map(u64::from),
                u32at(b, off + 16, le).map(u64::from),
                u32at(b, off + 20, le).map(u64::from),
                u32at(b, off + 28, le).map(u64::from),
            ) {
                (Some(a), Some(b2), Some(c), Some(d), Some(e), Some(g), Some(h)) => {
                    (a, b2, c, d, e, g, h)
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        };
        if ptype == PT_INTERP {
            has_interp = true;
        }
        if ptype == PT_GNU_STACK {
            has_stack = true;
            if pflags & PF_X != 0 {
                exec_stack = true;
            }
        }
        if ptype == PT_LOAD {
            if (pflags & PF_X != 0) && (pflags & PF_W != 0) {
                wx = true;
            }
            loads.push(Load {
                off: poff,
                filesz: pfilesz,
                vaddr: pvaddr,
                memsz: pmemsz,
                flags: pflags,
                align: palign,
            });
        }
    }
    if !ok {
        f.insert("w_elf_phdr_truncated");
    }
    f.insert(if ok {
        "o_elf_phdr_ok"
    } else {
        "o_elf_phdr_partial"
    });
    if wx {
        f.insert("w_elf_wx_load");
    }
    if exec_stack {
        f.insert("w_elf_exec_stack");
    }
    if !has_stack && (etype == 2 || etype == 3) {
        f.insert("w_elf_no_gnu_stack");
    }
    if !has_interp && (etype == 2 || etype == 3) {
        f.insert("w_elf_no_interp");
    }
    if !loads.is_empty() {
        if entry != 0
            && !loads
                .iter()
                .any(|l| l.vaddr <= entry && entry < l.vaddr.saturating_add(l.memsz.max(1)))
        {
            f.insert("w_elf_entry_outside_load");
        }
        let in_x = loads.iter().any(|l| {
            l.flags & PF_X != 0
                && l.vaddr <= entry
                && entry < l.vaddr.saturating_add(l.memsz.max(1))
        });
        let in_nonx = loads.iter().any(|l| {
            l.flags & PF_X == 0
                && l.vaddr <= entry
                && entry < l.vaddr.saturating_add(l.memsz.max(1))
        });
        if entry != 0 && in_nonx && !in_x {
            f.insert("w_elf_entry_in_nonexec_load");
        }
        if loads
            .iter()
            .any(|l| l.memsz > l.filesz.saturating_mul(4).saturating_add(4096))
        {
            f.insert("w_elf_bss_inflate");
        }
        if loads.iter().any(|l| l.align != 0 && l.align < 0x1000) {
            f.insert("w_elf_small_align");
        }
        let mut ranges: Vec<(u64, u64)> = loads
            .iter()
            .filter(|l| l.filesz > 0)
            .map(|l| (l.off, l.off.saturating_add(l.filesz)))
            .collect();
        ranges.sort();
        if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
            f.insert("w_elf_overlap_load");
        }
        if loads.len() <= 1 {
            f.insert("w_elf_single_load");
        }
    }
    detail
}

// ---- Mach-O ---------------------------------------------------------------

fn macho_facts(b: &[u8], size: u64, f: &mut BTreeSet<&'static str>) -> String {
    if b.len() < 8 {
        f.insert("w_macho_truncated");
        return String::new();
    }
    // (字段字节序 little?, bitness)。magic 的字节摆放与字段字节序是反着写的，
    // 与 Python oracle `MH_MAGICS` 一致（这里踩过一次：写反会让 8/9 良性 Mach-O 全被判成截断）。
    let thin: Option<(bool, u32)> = if b.starts_with(b"\xfe\xed\xfa\xce") {
        Some((false, 32))
    } else if b.starts_with(b"\xce\xfa\xed\xfe") {
        Some((true, 32))
    } else if b.starts_with(b"\xfe\xed\xfa\xcf") {
        Some((false, 64))
    } else if b.starts_with(b"\xcf\xfa\xed\xfe") {
        Some((true, 64))
    } else {
        None
    };
    let fat_le = b.starts_with(b"\xbe\xba\xfe\xca");
    let fat_be = b.starts_with(b"\xca\xfe\xba\xbe");
    if thin.is_none() {
        if fat_be || fat_le {
            let n = u32at(b, 4, fat_le).unwrap_or(0);
            f.insert("o_macho_fat");
            if n == 0 || n > 32 {
                f.insert("w_macho_fat_bad_count");
            }
            return format!("fat nfat_arch={n}");
        }
        f.insert("w_macho_bad_magic");
        return String::new();
    }
    let (le, bits) = thin.unwrap();
    let hdr = if bits == 64 { 32usize } else { 28usize };
    if b.len() < hdr {
        f.insert("w_macho_truncated");
        return String::new();
    }
    let cputype = u32at(b, 4, le).unwrap_or(0);
    let filetype = u32at(b, 12, le).unwrap_or(0);
    let ncmds = u32at(b, 16, le).unwrap_or(0);
    let sizeofcmds = u32at(b, 20, le).unwrap_or(0);
    f.insert("o_macho_hdr_ok");
    let detail = format!("cputype=0x{cputype:x} filetype={filetype} ncmds={ncmds}");

    const LC_CODE_SIGNATURE: u32 = 0x1d;
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_UUID: u32 = 0x1b;
    const LC_RPATH: u32 = 0x8000_001c;
    const LC_ENCRYPTION_INFO: u32 = 0x21;
    const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
    const LC_LOAD_DYLIB: u32 = 0xc;

    let mut off = hdr;
    let mut has_sig = false;
    let mut has_uuid = false;
    let mut has_rpath = false;
    let mut encrypted = false;
    let mut wx = false;
    let mut ndylib = 0u32;
    let mut ok = true;
    for _ in 0..ncmds.min(4096) {
        if off.saturating_add(8) > b.len() {
            ok = false;
            break;
        }
        let (cmd, cmdsize) = match (u32at(b, off, le), u32at(b, off + 4, le)) {
            (Some(a), Some(c)) => (a, c as usize),
            _ => {
                ok = false;
                break;
            }
        };
        if cmdsize < 8 || off.saturating_add(cmdsize) > b.len() {
            if (off as u64).saturating_add(cmdsize as u64) > size {
                ok = false;
            }
            break;
        }
        match cmd {
            LC_CODE_SIGNATURE => has_sig = true,
            LC_UUID => has_uuid = true,
            LC_RPATH => has_rpath = true,
            LC_LOAD_DYLIB => ndylib += 1,
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
                if off + 24 <= b.len() && u32at(b, off + 16, le).unwrap_or(0) != 0 {
                    encrypted = true;
                }
            }
            LC_SEGMENT | LC_SEGMENT_64 => {
                let p = if bits == 64 { off + 56 } else { off + 44 };
                let seg_sz = if bits == 64 { 72 } else { 56 };
                if off + seg_sz <= b.len() {
                    let maxprot = u32at(b, p, le).unwrap_or(0);
                    if maxprot & 2 != 0 && maxprot & 4 != 0 {
                        wx = true;
                    }
                }
            }
            _ => {}
        }
        off = off.saturating_add(cmdsize);
    }
    if off as u64 > (hdr as u64).saturating_add(sizeofcmds as u64) {
        f.insert("w_macho_cmd_overrun");
    }
    if !ok {
        f.insert("w_macho_cmds_truncated");
    }
    f.insert(if ok {
        "o_macho_cmds_ok"
    } else {
        "o_macho_cmds_partial"
    });
    if !has_sig {
        f.insert("w_macho_unsigned");
    }
    if !has_uuid {
        f.insert("w_macho_no_uuid");
    }
    if has_rpath {
        f.insert("w_macho_rpath");
    }
    if encrypted {
        f.insert("w_macho_encrypted");
    }
    if wx {
        f.insert("w_macho_wx_maxprot");
    }
    if ndylib == 0 {
        f.insert("w_macho_no_dylib");
    }
    detail
}

// ---- 文本 ------------------------------------------------------------------

/// UTF-8 感知的可打印率：高位字节（多字节序列）也算文本。
/// 只用 ASCII 判会把中文 JS/PS1 误判成二进制 —— oracle 对账实测 1278 件。
fn text_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let n = b
        .iter()
        .filter(|&&x| (32..127).contains(&x) || x == 9 || x == 10 || x == 13 || x >= 0x80)
        .count();
    n as f64 / b.len() as f64
}

fn text_facts(b: &[u8], f: &mut BTreeSet<&'static str>) -> String {
    let win = &b[..b.len().min(65_536)];
    if win.is_empty() {
        f.insert("o_text_empty");
        return "empty".into();
    }
    let ratio = text_ratio(win);
    let ent = entropy(win);
    f.insert("o_text_ok");
    if win.contains(&0) {
        f.insert("w_text_nul_inside");
    }
    if ratio < 0.55 {
        f.insert("w_text_low_printable");
    }
    let b64set = charset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");
    let b64 = longest_run(win, &b64set, 256);
    if b64 > 0 {
        f.insert("w_text_b64_ge_256");
    }
    if b64 >= 1024 {
        f.insert("w_text_b64_ge_1024");
    }
    let hexset = charset(b"0123456789abcdefABCDEF");
    if longest_run(win, &hexset, 512) > 0 {
        f.insert("w_text_hex_ge_512");
    }
    let mut maxline = 0usize;
    let mut cur = 0usize;
    for &x in win {
        if x == 10 || x == 13 {
            maxline = maxline.max(cur);
            cur = 0;
        } else {
            cur += 1;
        }
    }
    maxline = maxline.max(cur);
    if maxline >= 10_000 {
        f.insert("w_text_line_ge_10000");
    }
    if maxline >= 2_000 {
        f.insert("w_text_line_ge_2000");
    }
    let esc = count_sub(win, b"\\x") + count_sub(win, b"\\u") + count_sub(win, b"%u");
    if esc as f64 * 1024.0 / win.len() as f64 >= 20.0 {
        f.insert("w_text_escape_density");
    }
    let cc = count_sub(win, b"fromCharCode") + count_sub(win, b"charCodeAt");
    if cc >= 5 {
        f.insert("w_text_charcode_chain");
    }
    if ent >= 5.4 {
        f.insert("w_text_high_entropy");
    }
    format!("printable={ratio:.4} entropy={ent:.3} longest_b64={b64} max_line={maxline}")
}

// ---- 入口 ------------------------------------------------------------------

fn is_container_head(b: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!",
        b"%PDF",
        b"\xd0\xcf\x11\xe0",
        b"\x1f\x8b",
        b"\xfd7zXZ\x00",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
        b"MSCF",
    ];
    MAGICS.iter().any(|m| b.starts_with(m))
}

/// 探测格式。与 `tools/nonpe_facts.py::detect` + `nonpe_probe.py::build_lists`
/// 的分流规则一致（容器优先，再看可打印率）。
pub fn format_of(b: &[u8]) -> &'static str {
    if b.starts_with(b"\x7fELF") {
        return "elf";
    }
    const MACHO: &[&[u8]] = &[
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ];
    if MACHO.iter().any(|m| b.starts_with(m)) {
        return "macho";
    }
    if b.starts_with(b"MZ") {
        return "pe";
    }
    if is_container_head(b) {
        return "container";
    }
    let head = &b[..b.len().min(4096)];
    if !head.is_empty() && !head.contains(&0) && text_ratio(head) >= 0.9 {
        "text"
    } else {
        "blob"
    }
}

/// 主入口。`size` 是**对象真实字节数**（可能与 `data` 不同：容器成员、
/// 解码层会给截断视图；判据里的 beyond_eof 必须用真实大小）。
pub fn analyze(data: &[u8], size: u64) -> Option<Observation> {
    let fmt = format_of(data);
    if fmt == "pe" {
        return None; // PE 有自己的完整管线，不重复观测
    }
    let mut f: BTreeSet<&'static str> = BTreeSet::new();
    let mut gaps: Vec<&'static str> = Vec::new();
    let detail = match fmt {
        "elf" => elf_facts(data, size, &mut f),
        "macho" => {
            // 本引擎检出判据面基于 x86/PE 生态；Mach-O（含 arm64 与 fat）只做结构观测，
            // 不出检出判定。
            //
            // 良性分母（2026-11-22 实测）：**672 件** macOS wheel 原生二进制
            // （36 个包 × arm64/x86_64，按魔数取自 numpy/scipy/lxml/pyarrow/…）。
            // 这个分母只够给"观察档规则的误报率"用，撑不起 LLR 轴：结构轴仍然是 0 分，
            // 表示"未观测到可计分证据"，不是"干净"。4 条 `r6_macho_v2_*` 观察规则另有
            // 自己的类型闸（只对 MH_EXECUTE 求值），见 `r6_sig::rulev2::macho_filetype_of`。
            gaps.push("gap:benign_denominator_n672");
            gaps.push("gap:x86_scope_non_x86_observation_only");
            macho_facts(data, size, &mut f)
        }
        "text" => text_facts(data, &mut f),
        "container" => {
            f.insert("o_container_ok");
            gaps.push("gap:no_benign_denominator");
            "container head recognised; member expansion handled by L0".into()
        }
        _ => {
            f.insert("o_blob_ok");
            gaps.push("gap:no_benign_denominator");
            gaps.push("gap:no_format_parser");
            "unrecognised binary; header only".into()
        }
    };

    let mut best: Option<&Axis> = None;
    for axis in AXES {
        if axis.fmt != fmt || axis.weight == 0 {
            continue;
        }
        if axis.members.iter().any(|m| f.contains(m))
            && best.map_or(true, |b| axis.weight > b.weight)
        {
            best = Some(axis);
        }
    }
    Some(Observation {
        fmt,
        facts: f.into_iter().collect(),
        gaps,
        score: best.map_or(0, |a| a.weight),
        mutable_only: best.map_or(false, |a| a.mutable),
        best_axis: best.map(|a| a.name),
        best_llr: best.map_or(0.0, |a| a.llr),
        detail,
    })
}

/// 给 `Scanned.structural` 用的机器可读行：事实码 + 缺口码 + 最强轴。
pub fn structural_lines(o: &Observation) -> Vec<String> {
    let mut v: Vec<String> = o.facts.iter().map(|s| (*s).to_string()).collect();
    for g in &o.gaps {
        v.push((*g).to_string());
    }
    if let Some(a) = o.best_axis {
        v.push(format!("axis:{a}:{}bit:{}permille", o.best_llr, o.score));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_elf_never_panics() {
        // 与 Python oracle 一致：连 e_ident 都不全时**不产任何判据**，只记 fmt=elf。
        let b = b"\x7fELF\x02\x01\x01\x00";
        let o = analyze(b, b.len() as u64).unwrap();
        assert_eq!(o.fmt, "elf");
        assert!(o.facts.is_empty());
        assert_eq!(o.score, 0);
        // e_ident 齐了但 ehdr 截断 => 显式记截断。
        let mut b2 = vec![0u8; 20];
        b2[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        let o2 = analyze(&b2, 20).unwrap();
        assert!(o2.facts.contains(&"w_elf_truncated_ehdr"));
    }

    #[test]
    fn adversarial_offsets_are_bounded() {
        let mut b = vec![0u8; 64];
        b[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff 故意溢出
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        b[56..58].copy_from_slice(&4096u16.to_le_bytes()); // e_phnum
        let o = analyze(&b, 64).unwrap();
        assert!(
            o.facts.contains(&"w_elf_phdr_truncated") || o.facts.contains(&"w_elf_phdr_beyond_eof")
        );
        assert!(o.facts.contains(&"o_elf_phdr_partial"));
    }

    #[test]
    fn pe_is_not_observed_twice() {
        assert!(analyze(b"MZ\x90\x00", 4).is_none());
    }

    #[test]
    fn structural_score_stays_below_prompt_min() {
        for a in AXES {
            assert!(a.weight < 300, "{} 权重 {} 越过了询问档", a.name, a.weight);
        }
    }

    #[test]
    fn non_x86_macho_is_observation_only_not_clean() {
        // 非 x86 只做结构观测：0 分 + 显式 gap，绝不静默当成"干净"。
        // 用 64 位小端 Mach-O 魔数（cf fa ed fe）。
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
        let o = analyze(&b, b.len() as u64).unwrap();
        assert_eq!(o.fmt, "macho");
        assert_eq!(o.score, 0, "非 x86 不产出检出分");
        assert!(o.best_axis.is_none(), "非 x86 不应命中任何检出轴");
        assert!(o.gaps.contains(&"gap:x86_scope_non_x86_observation_only"));
        assert!(o.gaps.contains(&"gap:benign_denominator_n672"));
        // structural_lines 机器可读行里必须能读到这个边界声明。
        let lines = structural_lines(&o);
        assert!(lines
            .iter()
            .any(|l| l == "gap:x86_scope_non_x86_observation_only"));
    }
}
