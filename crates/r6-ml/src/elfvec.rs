//! `r6-elfvec` 的 Rust 抽取器 —— 服务侧实现，**必须与 `tools/elf_vector.py` 逐列一致**。
//!
//! ## 架构无关是本模块最硬的约束
//!
//! 恶意 ELF 的 83% 是非 x86_64（ARM/MIPS/SPARC/x86-32），而良性分母是 100% x86_64。
//! 在这种分布上学任何「架构相关」特征，学到的都是 K（工具链）而不是 Y（意图）——
//! `docs/判据几何-理论框架-2026-11-20.md` 命题 1 已证明 K⊥̸Y|C 时任何足够拟合的
//! 模型都会依赖 K，**与模型族/正则/轮数无关**。所以本模块承诺：**同一份源码换个架构
//! 编译，除 `elf.machine_class` / `elf.class32` / `elf.big_endian` 三列外，
//! 结构判据列的值不变**。这三列登记为 mutable 且只许作分层键。
//!
//! `tools/elf_epsilon.py` 用 9 架构 × 5 配置的矩阵直接量这件事。
//!
//! ## 与 Python 的对账是硬门
//!
//! `tools/vec1220_oracle.py` 的教训：两侧独立实现、逐列 ≤1e-12 对账，是唯一能发现
//! 「某列静默恒 0」的门 —— 服务侧曾经有 21 列就是这样死掉的（键名漂移、取整口径不同），
//! 而分数照常输出。本模块由 `tools/elf_vector_oracle.py` 逐列比对
//! `tools/elf_vector.py` 在同一批文件上的输出。
//!
//! ## 定点口径
//!
//! 与 `r6-ml::trees::FIXED_SCALE`(1000) 一致。Python 侧用
//! `clock.floor(x*1000+0.5)`；这里用 [`fixed`]，对非负数与四舍五入等价。
//! **中间过程不量化**，只在最后一列落地时取整。

#![forbid(unsafe_code)]

use crate::trees::FIXED_SCALE;

/// 布局 id。写进模型文件，装载时逐字比对。
pub const LAYOUT: &str = "r6-elfvec";

/// 抽取器契约 id。改任何一列的语义都要升这个号 —— 它是「改义不改名」唯一可机器判定的锚点。
pub const EXTRACTOR_ID: &str = "elfvec@1";

/// 维数契约。权威是 `layouts/r6-elfvec.tsv`，这里写死一份是为了让「TSV 改了维数」
/// 在 debug 构建里立刻炸，而不是让模型拿到 63/65 维的向量。
pub const N_DIMS: usize = 64;

/// 列名全文（`include_str!` 编译期内置，与 `gen_elf_vector_layout.py` 同源）。
const NAMES: &str = include_str!("../layouts/r6-elfvec.names.txt");

/// 攻击者可单方改写的列。判据同 `vec1220::MUTABLE_COLUMNS`：
/// **改写它不需要重写代码，也不会让文件跑不起来**。
///
/// 结构事实（节头/程序头的形状）整片可变：改 ELF 头一个字节就能改，
/// 且改动不破坏可执行性。载荷统计（熵、可打印占比、块熵占比）不可变：
/// 改它们要么破坏功能，要么需要真的重写代码 —— 这是本布局唯一的不可变依据来源，
/// 也是让 ELF 从 V1 走到 V3 的资格所在。
pub const MUTABLE_COLUMNS: &[&str] = &[
    "elf.class32",
    "elf.machine_class",
    "elf.big_endian",
    "elf.type_exec",
    "elf.type_dyn",
    "elf.type_other",
    "elf.header_pad_bytes",
    "elf.shdr_absent",
    "elf.shstr_absent",
    "elf.shdr_beyond_eof",
    "elf.shnum.bucket",
    "elf.shdr_empty_name_ratio",
    "elf.sh_flag_wx_count",
    "elf.sh_flag_alloc_noexec_count",
    "elf.sh_code_sections",
    "elf.sh_overlap_count",
    "elf.sh_beyond_eof_count",
    "elf.sh_zero_size_code",
    "elf.phdr_absent",
    "elf.phdr_beyond_eof",
    "elf.phnum.bucket",
    "elf.load_count",
    "elf.load_single",
    "elf.load_overlap",
    "elf.load_wx",
    "elf.exec_stack",
    "elf.no_gnu_stack",
    "elf.bss_inflate",
    "elf.interp_absent",
    "elf.entry_zero",
    "elf.entry_in_exec",
    "elf.entry_in_nonexec",
    "elf.entry_outside_load",
    "elf.entry_file_off.log2",
    "elf.entry_section_idx",
    "elf.load_align_min.log2",
    "elf.load_align_odd",
    "elf.notes_sections",
    "elf.debug_sections",
    "elf.reloc_sections",
    "elf.dynsym_absent",
    "payload.overlay_ratio",
    "consist.symbols_present",
    "consist.strtab_size_ratio",
    "consist.dynsym_count.bucket",
    "consist.version_sections",
];

/// 非 PE 布局永不该被 PE 路径调用。这里给一个**会 panic** 的占位而不是返回空：
/// 静默返回空会让"走错路径"变成"这个文件没有特征"，而 panic 会立刻指出调用点。
pub fn panic_extractor(_pe: &r6_pe::PeView<'_>, _b: &[u8], _now: Option<i64>) -> Vec<i64> {
    panic!("r6-elfvec 是非 PE 布局，必须走 extract_bytes；调用方用错了路由")
}

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_NOTE: u32 = 7;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;

fn fixed(x: f64) -> i64 {
    if !x.is_finite() {
        return 0;
    }
    (x * FIXED_SCALE as f64 + 0.5).floor() as i64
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

fn bucket_log2(v: u64, cap: u32) -> f64 {
    if v == 0 {
        0.0
    } else {
        (v.ilog2() + 1).min(cap) as f64
    }
}

fn bucket_shnum(n: u64) -> f64 {
    match n {
        0 => 0.0,
        1..=8 => 1.0,
        9..=16 => 2.0,
        17..=24 => 3.0,
        25..=32 => 4.0,
        _ => 5.0,
    }
}

fn bucket_phnum(n: u64) -> f64 {
    match n {
        0 => 0.0,
        1..=4 => 1.0,
        5..=8 => 2.0,
        9..=12 => 3.0,
        _ => 4.0,
    }
}

fn longest_printable_run(b: &[u8]) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for &x in b {
        if (0x20..=0x7e).contains(&x) || x == 0x09 || x == 0x0a || x == 0x0d {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

fn block_entropy_ratio(b: &[u8], thresh: f64, blk: usize) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = 0usize;
    let mut hot = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let end = (i + blk).min(b.len());
        let seg = &b[i..end];
        if seg.len() >= 128 {
            n += 1;
            if entropy(seg) >= thresh {
                hot += 1;
            }
        }
        i += blk;
    }
    if n == 0 {
        0.0
    } else {
        hot as f64 / n as f64
    }
}

fn machine_class(m: u16) -> f64 {
    match m {
        3 => 1.0,
        62 => 2.0,
        40 => 3.0,
        183 => 4.0,
        8 => 5.0,
        10 => 6.0,
        2 | 21 => 7.0,
        _ => 0.0,
    }
}

#[inline]
fn u16at(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    let a = [s[0], s[1]];
    Some(if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
}

#[inline]
fn u32at(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
}

#[inline]
fn u64at(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
}

struct Sec {
    name: String,
    typ: u32,
    flags: u64,
    addr: u64,
    off: u64,
    size: u64,
}

struct Load {
    off: u64,
    filesz: u64,
    vaddr: u64,
    memsz: u64,
    flags: u32,
    align: u64,
}

fn is_code_name(n: &str) -> bool {
    matches!(n, ".text" | ".code" | ".init" | ".fini" | ".plt" | ".text.startup") || n.starts_with(".text")
}

/// 抽取 64 维定点向量。不是可解析 ELF 返回 None（**不补零**，由调用方记账）。
pub fn extract(data: &[u8], _now: Option<i64>) -> Vec<i64> {
    let mut v = [0i64; N_DIMS];
    if data.len() < 16 || &data[0..4] != b"\x7fELF" {
        return Vec::new();
    }
    let cls = data[4];
    let endian = data[5];
    if !matches!(cls, 1 | 2) || !matches!(endian, 1 | 2) {
        return Vec::new();
    }
    let le = endian == 1;
    let is64 = cls == 2;
    let need = if is64 { 64 } else { 52 };
    if data.len() < need {
        return Vec::new();
    }
    let size = data.len() as u64;

    // 字段偏移逐项取，不整块 unpack：e_flags 是 4 字节，把它当 H 会让其后
    // 六个字段全部右移 2 字节 ⇒ 节表/程序头全解析失败、几十列静默恒 0，
    // 而文件照样"解析成功"。
    let (e_type, e_machine) = match (u16at(data, 16, le), u16at(data, 18, le)) {
        (Some(a), Some(b)) => (a, b),
        _ => return Vec::new(),
    };
    let (e_entry, e_phoff, e_shoff, e_flags) = if is64 {
        match (u64at(data, 24, le), u64at(data, 32, le), u64at(data, 40, le), u32at(data, 48, le)) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => return Vec::new(),
        }
    } else {
        match (u32at(data, 24, le), u32at(data, 28, le), u32at(data, 32, le), u32at(data, 36, le)) {
            (Some(a), Some(b), Some(c), Some(d)) => (a as u64, b as u64, c as u64, d),
            _ => return Vec::new(),
        }
    };
    let tail = if is64 { 52 } else { 40 };
    let (e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = match (
        u16at(data, tail, le), u16at(data, tail + 2, le), u16at(data, tail + 4, le),
        u16at(data, tail + 6, le), u16at(data, tail + 8, le), u16at(data, tail + 10, le),
    ) {
        (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) => (a, b, c, d, e, f),
        _ => return Vec::new(),
    };

    // ── 头与整体 ──────────────────────────────────────────────────────
    v[0] = if is64 { 0 } else { FIXED_SCALE };
    // `machine_class` 与 `entry_section_idx` 是**序号**，不是需要定点的实数：
    // 乘 1000 只是把同一个离散取值放大，对树的阈值语义没有帮助，
    // 反而让"14000 vs 14"这类两侧偏斜看起来像"数值不同"而不是"口径不同"。
    // 这条由 `tools/elf_vector_oracle.py` 的取值集合比对准住。
    v[1] = machine_class(e_machine) as i64;
    v[2] = if le { 0 } else { FIXED_SCALE };
    v[3] = if e_type == 2 { FIXED_SCALE } else { 0 };
    v[4] = if e_type == 3 { FIXED_SCALE } else { 0 };
    v[5] = if !matches!(e_type, 2 | 3) { FIXED_SCALE } else { 0 };
    v[6] = fixed(bucket_log2((size / 1024).max(0), 40));
    let std_ehsize: u16 = if is64 { 64 } else { 52 };
    v[7] = fixed((e_ehsize.saturating_sub(std_ehsize)).min(64) as f64);

    // ── 节头表 ────────────────────────────────────────────────────────
    let shdr_ok = e_shoff != 0 && e_shnum != 0;
    v[8] = if shdr_ok { 0 } else { FIXED_SCALE };
    v[9] = if shdr_ok && e_shstrndx != 0 { 0 } else { FIXED_SCALE };
    let shent_min: u16 = if is64 { 40 } else { 36 };
    let shdr_end = if shdr_ok {
        e_shoff.saturating_add((e_shnum as u64).saturating_mul(e_shentsize as u64))
    } else {
        0
    };
    v[10] = if shdr_ok && shdr_end > size { FIXED_SCALE } else { 0 };
    v[11] = fixed(bucket_shnum(if shdr_ok { e_shnum as u64 } else { 0 }));

    let mut secs: Vec<Sec> = Vec::new();
    let mut shstr: Vec<u8> = Vec::new();
    if shdr_ok && e_shentsize >= shent_min {
        for i in 0..e_shnum.min(4096) as u64 {
            let off = match e_shoff.checked_add(i.saturating_mul(e_shentsize as u64)) {
                Some(x) => x as usize,
                None => break,
            };
            if off.saturating_add(shent_min as usize) > data.len() {
                break;
            }
            let (name_o, typ, flags, addr, offo, sz) = if is64 {
                match (
                    u32at(data, off, le), u32at(data, off + 4, le), u64at(data, off + 8, le),
                    u64at(data, off + 16, le), u64at(data, off + 24, le), u64at(data, off + 32, le),
                ) {
                    (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) => (a, b, c, d, e, f),
                    _ => break,
                }
            } else {
                match (
                    u32at(data, off, le), u32at(data, off + 4, le), u32at(data, off + 8, le),
                    u32at(data, off + 12, le), u32at(data, off + 16, le), u32at(data, off + 20, le),
                ) {
                    (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) =>
                        (a, b, c as u64, d as u64, e as u64, f as u64),
                    _ => break,
                }
            };
            secs.push(Sec { name: String::new(), typ, flags, addr, off: offo, size: sz });
            let _ = name_o;
            // 名字稍后统一解析（要先拿到 shstrtab 的内容）
            secs.last_mut().unwrap().name = String::from("\u{0}") + &name_o.to_string();
        }
        // 用序号回填真实名字：上面把 name_o 暂存进 name 字段（前缀 \0 + 序号）
        if (e_shstrndx as usize) < secs.len() {
            let s = &secs[e_shstrndx as usize];
            if s.off < size {
                let end = (s.off + s.size).min(size) as usize;
                shstr = data[s.off as usize..end].to_vec();
            }
        }
        let mut real: Vec<(String, usize)> = Vec::new();
        for (i, s) in secs.iter().enumerate() {
            let name_o: usize = s.name[1..].parse().unwrap_or(0);
            let nm = if shstr.is_empty() || name_o >= shstr.len() {
                String::new()
            } else {
                let z = shstr[name_o..].iter().position(|&c| c == 0).map(|p| name_o + p);
                let end = z.unwrap_or(shstr.len());
                String::from_utf8_lossy(&shstr[name_o..end]).into_owned()
            };
            real.push((nm, i));
        }
        for (nm, i) in real {
            secs[i].name = nm;
        }
    }

    let n_sec = secs.len();
    let empty_names = secs.iter().filter(|s| s.name.is_empty()).count();
    v[12] = if n_sec > 0 { fixed(empty_names as f64 / n_sec as f64) } else { 0 };
    v[13] = fixed(secs.iter().filter(|s| s.flags & SHF_WRITE != 0 && s.flags & SHF_EXECINSTR != 0).count() as f64);
    v[14] = fixed(secs.iter().filter(|s| s.flags & SHF_ALLOC != 0 && s.flags & SHF_EXECINSTR == 0).count() as f64);
    v[15] = fixed(secs.iter().filter(|s| is_code_name(&s.name)).count() as f64);
    let mut spans: Vec<(u64, u64)> = secs.iter()
        .filter(|s| s.typ != SHT_NOBITS && s.size > 0)
        .map(|s| (s.off, s.off.saturating_add(s.size)))
        .collect();
    spans.sort();
    v[16] = fixed(spans.windows(2).filter(|w| w[1].0 < w[0].1).count() as f64);
    v[17] = fixed(secs.iter().filter(|s| s.size > 0 && s.off.saturating_add(s.size) > size).count() as f64);
    v[18] = fixed(secs.iter().filter(|s| is_code_name(&s.name) && s.size == 0).count() as f64);
    let sec_ent: Vec<f64> = secs.iter()
        .filter(|s| s.size > 0 && s.off < size)
        .map(|s| {
            let end = (s.off + s.size).min(size) as usize;
            entropy(&data[s.off as usize..end])
        })
        .collect();
    v[19] = fixed(sec_ent.iter().cloned().fold(0.0f64, f64::max));

    // ── 程序头 ────────────────────────────────────────────────────────
    let phdr_ok = e_phoff != 0 && e_phnum != 0;
    v[20] = if phdr_ok { 0 } else { FIXED_SCALE };
    let phent_min: u16 = if is64 { 56 } else { 32 };
    let phdr_end = if phdr_ok {
        e_phoff.saturating_add((e_phnum as u64).saturating_mul(e_phentsize as u64))
    } else {
        0
    };
    v[21] = if phdr_ok && phdr_end > size { FIXED_SCALE } else { 0 };
    v[22] = fixed(bucket_phnum(if phdr_ok { e_phnum as u64 } else { 0 }));

    let mut loads: Vec<Load> = Vec::new();
    let mut has_interp = false;
    let mut has_stack = false;
    let mut exec_stack = false;
    if phdr_ok && e_phentsize >= phent_min {
        for i in 0..e_phnum.min(4096) as u64 {
            let off = match e_phoff.checked_add(i.saturating_mul(e_phentsize as u64)) {
                Some(x) => x as usize,
                None => break,
            };
            if off.saturating_add(phent_min as usize) > data.len() {
                break;
            }
            let (ptype, pflags, poff, pvaddr, pfilesz, pmemsz, palign) = if is64 {
                match (
                    u32at(data, off, le), u32at(data, off + 4, le), u64at(data, off + 8, le),
                    u64at(data, off + 16, le), u64at(data, off + 32, le),
                    u64at(data, off + 40, le), u64at(data, off + 48, le),
                ) {
                    (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f), Some(g)) =>
                        (a, b, c, d, e, f, g),
                    _ => break,
                }
            } else {
                match (
                    u32at(data, off, le), u32at(data, off + 24, le), u32at(data, off + 4, le),
                    u32at(data, off + 8, le), u32at(data, off + 16, le),
                    u32at(data, off + 20, le), u32at(data, off + 28, le),
                ) {
                    (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f), Some(g)) =>
                        (a, b, c as u64, d as u64, e as u64, f as u64, g as u64),
                    _ => break,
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
                loads.push(Load { off: poff, filesz: pfilesz, vaddr: pvaddr, memsz: pmemsz, flags: pflags, align: palign });
            }
        }
    }

    v[23] = fixed(loads.len() as f64);
    v[24] = if loads.len() == 1 { FIXED_SCALE } else { 0 };
    let mut lspans: Vec<(u64, u64)> = loads.iter().filter(|l| l.filesz > 0)
        .map(|l| (l.off, l.off.saturating_add(l.filesz))).collect();
    lspans.sort();
    v[25] = if lspans.windows(2).any(|w| w[1].0 < w[0].1) { FIXED_SCALE } else { 0 };
    v[26] = if loads.iter().any(|l| l.flags & PF_W != 0 && l.flags & PF_X != 0) { FIXED_SCALE } else { 0 };
    v[27] = if exec_stack { FIXED_SCALE } else { 0 };
    v[28] = if !has_stack && matches!(e_type, 2 | 3) { FIXED_SCALE } else { 0 };
    v[29] = if loads.iter().any(|l| l.memsz > l.filesz.saturating_mul(4).saturating_add(4096)) { FIXED_SCALE } else { 0 };
    v[30] = if !has_interp && matches!(e_type, 2 | 3) { FIXED_SCALE } else { 0 };
    v[31] = if e_entry == 0 { FIXED_SCALE } else { 0 };

    // ── 入口与段 ──────────────────────────────────────────────────────
    let contains = |addr: u64, want_exec: Option<bool>| -> Option<&Load> {
        loads.iter().find(|l| {
            l.vaddr <= addr && addr < l.vaddr.saturating_add(l.memsz.max(1))
                && want_exec.is_none_or(|w| (l.flags & PF_X != 0) == w)
        })
    };
    let in_exec = if e_entry != 0 { contains(e_entry, Some(true)) } else { None };
    let in_any = if e_entry != 0 { contains(e_entry, None) } else { None };
    v[32] = if in_exec.is_some() { FIXED_SCALE } else { 0 };
    v[33] = if e_entry != 0 && in_exec.is_none() && contains(e_entry, Some(false)).is_some() { FIXED_SCALE } else { 0 };
    v[34] = if e_entry != 0 && !loads.is_empty() && in_any.is_none() { FIXED_SCALE } else { 0 };
    let entry_off: Option<u64> = in_any.map(|l| l.off.saturating_add(e_entry.saturating_sub(l.vaddr)));
    v[35] = entry_off.map(|o| fixed(bucket_log2(o, 32))).unwrap_or(0);
    let ent_sec = secs.iter().position(|s| s.addr <= e_entry && e_entry < s.addr.saturating_add(s.size.max(1)));
    v[36] = match ent_sec { Some(i) => (i as i64) + 1, None => 0 };
    let aligns: Vec<u64> = loads.iter().map(|l| l.align).filter(|a| *a > 0).collect();
    v[37] = aligns.iter().min().map(|&a| fixed(bucket_log2(a, 24))).unwrap_or(0);
    v[38] = if aligns.iter().any(|a| a & a.wrapping_sub(1) != 0) { FIXED_SCALE } else { 0 };
    if !loads.is_empty() {
        let total: u64 = loads.iter().map(|l| l.filesz.max(1)).sum();
        let mut w: [u64; 8] = [0; 8];
        for l in &loads {
            w[(l.flags & 7) as usize] += l.filesz.max(1);
        }
        let e: f64 = w.iter().filter(|&&x| x > 0).map(|&x| {
            let p = x as f64 / total as f64;
            -p * p.log2()
        }).sum();
        v[39] = fixed(e);
    }
    v[40] = fixed(secs.iter().filter(|s| s.name.starts_with(".note") || s.name.contains("_note")).count() as f64);
    v[41] = fixed(secs.iter().filter(|s| s.name.starts_with(".debug") || s.name.starts_with(".line") || s.name.starts_with(".stab")).count() as f64);
    v[42] = fixed(secs.iter().filter(|s| s.typ == SHT_RELA || s.typ == SHT_REL).count() as f64);
    v[43] = if secs.iter().any(|s| s.typ == SHT_DYNSYM) { 0 } else { FIXED_SCALE };

    // ── 载荷统计 ──────────────────────────────────────────────────────
    // **代码段的两种取法，必须与 Python 侧逐字相同**：
    // ① 有节名表且能找到代码节 ⇒ 取前 4 个代码节；
    // ② 否则（strip 掉节头表/节名全是空串）⇒ 退化为**第一个可执行 PT_LOAD**。
    // 只写 ① 会让"无节名表的壳"这类样本的 text_* 列全是 0 而 Python 有值 ——
    // 2026-11-21 在 120 件真实恶意 ELF 上，`consist.text_in_load` 就是这样分叉的
    // （py=1000 rs=0）。**退化规则不是可选的优化，是两个实现之间的契约。**
    let text_idx: Vec<usize> = secs.iter().enumerate()
        .filter(|(_, s)| is_code_name(&s.name) && s.size > 0 && s.off < size)
        .map(|(i, _)| i).collect();
    // ② 的退化产物：一个合成的"伪节"，只用于 text_in_load 与 text_* 统计
    let exec_load_fallback: Option<(u64, u64)> = loads.iter()
        .find(|l| l.flags & PF_X != 0 && l.filesz > 0 && l.off < size)
        .map(|l| (l.off, l.filesz.min(size.saturating_sub(l.off))));
    let mut code: Vec<u8> = Vec::new();
    if text_idx.is_empty() {
        if let Some((o, n)) = exec_load_fallback {
            let end = (o + n).min(size) as usize;
            code.extend_from_slice(&data[o as usize..end]);
        }
    } else {
        for &i in text_idx.iter().take(4) {
            let s = &secs[i];
            let end = (s.off + s.size).min(size) as usize;
            code.extend_from_slice(&data[s.off as usize..end]);
        }
    }
    v[45] = fixed(entropy(&code));
    if !code.is_empty() {
        let pr = code.iter().filter(|&&x| (0x20..=0x7e).contains(&x) || x == 0x09 || x == 0x0a || x == 0x0d).count();
        let zr = code.iter().filter(|&&x| x == 0).count();
        v[46] = fixed(pr as f64 / code.len() as f64);
        v[47] = fixed(zr as f64 / code.len() as f64);
        let mut seen = [false; 256];
        for &x in &code {
            seen[x as usize] = true;
        }
        v[48] = fixed(seen.iter().filter(|&&b| b).count() as f64);
    }

    let data_bytes: Vec<u8> = secs.iter()
        .filter(|s| matches!(s.name.as_str(), ".data" | ".bss") && s.size > 0 && s.off < size)
        .take(4)
        .flat_map(|s| {
            let end = (s.off + s.size).min(size) as usize;
            data[s.off as usize..end].to_vec()
        })
        .collect();
    v[49] = fixed(entropy(&data_bytes));

    let ro_bytes: Vec<u8> = secs.iter()
        .filter(|s| matches!(s.name.as_str(), ".rodata" | ".rdata") && s.size > 0 && s.off < size)
        .take(4)
        .flat_map(|s| {
            let end = (s.off + s.size).min(size) as usize;
            data[s.off as usize..end].to_vec()
        })
        .collect();
    if !ro_bytes.is_empty() {
        let pr = ro_bytes.iter().filter(|&&x| (0x20..=0x7e).contains(&x) || x == 0x09 || x == 0x0a || x == 0x0d).count();
        v[50] = fixed(pr as f64 / ro_bytes.len() as f64);
    }

    let head_end = (size.min(1 << 20)) as usize;
    v[51] = fixed(bucket_log2(longest_printable_run(&data[..head_end]) as u64, 24));
    v[52] = fixed(block_entropy_ratio(data, 7.5, 4096));
    if !sec_ent.is_empty() {
        let mean = sec_ent.iter().sum::<f64>() / sec_ent.len() as f64;
        let var = sec_ent.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / sec_ent.len() as f64;
        v[53] = fixed(var.sqrt());
    }
    let mut covered: u64 = 0;
    for s in &secs {
        covered = covered.max(s.off.saturating_add(s.size));
    }
    for l in &loads {
        covered = covered.max(l.off.saturating_add(l.filesz));
    }
    v[54] = if size > 0 {
        fixed((size.saturating_sub(covered)) as f64 / size as f64)
    } else {
        0
    };
    if !code.is_empty() && matches!(e_machine, 3 | 62) {
        const COMMON: &[u8] = &[0x55, 0x48, 0x89, 0x8b, 0x83, 0xe8, 0xe9, 0xc3, 0x31, 0x39,
                                0x0f, 0x85, 0x74, 0x8d, 0xc7, 0x45, 0x66, 0xf3];
        let n = code.len().min(4096);
        let hits = code[..n].iter().filter(|x| COMMON.contains(x)).count();
        v[55] = fixed(hits as f64 / n as f64);
    }

    // ── 一致性 ────────────────────────────────────────────────────────
    v[56] = if !shdr_ok || shdr_end <= size { FIXED_SCALE } else { 0 };
    v[57] = if lspans.windows(2).any(|w| w[1].0 < w[0].1) { FIXED_SCALE } else { 0 };
    let text_in_load = if exec_load_fallback.is_some() && text_idx.is_empty() {
        // 退化路径：伪节本身就是"某个 PT_LOAD 的可执行区间"，按定义成立。
        // 与 Python 侧同一判定（它把伪节直接塞进 text_secs，然后走同一个 all(...) 判断）。
        true
    } else if !text_idx.is_empty() && !loads.is_empty() {
        text_idx.iter().take(2).all(|&i| {
            let s = &secs[i];
            loads.iter().any(|l| l.off <= s.off && s.off.saturating_add(s.size) <= l.off.saturating_add(l.filesz))
        })
    } else {
        false
    };
    v[58] = if text_in_load { FIXED_SCALE } else { 0 };
    v[59] = match ent_sec {
        Some(i) if is_code_name(&secs[i].name) => FIXED_SCALE,
        _ => 0,
    };
    v[60] = if secs.iter().any(|s| s.typ == SHT_SYMTAB) { FIXED_SCALE } else { 0 };
    let strtab: u64 = secs.iter().filter(|s| s.typ == SHT_STRTAB && s.size > 0).map(|s| s.size).sum();
    v[61] = if size > 0 { fixed(strtab as f64 / size as f64) } else { 0 };
    let dynsym = secs.iter().find(|s| s.typ == SHT_DYNSYM && s.size > 0 && s.off > 0 && s.off < size);
    let cnt = dynsym.map(|s| {
        let ent: u64 = if is64 { 24 } else { 16 };
        (s.size / ent).saturating_sub(1)
    }).unwrap_or(0);
    v[62] = fixed(bucket_log2(cnt, 20));
    v[63] = fixed(secs.iter().filter(|s| s.name.contains(".gnu.version")).count() as f64);

    v.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_dims_agree() {
        let n: Vec<&str> = NAMES.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
        assert_eq!(n.len(), N_DIMS, "names.txt 与 N_DIMS 不一致");
    }

    #[test]
    fn non_elf_is_empty_not_zero_padded() {
        assert!(extract(b"not an elf at all", None).is_empty());
        assert!(extract(&[0x7f, b'E', b'L', b'F'], None).is_empty());
    }

    #[test]
    fn mutable_columns_are_all_real_columns() {
        let n: Vec<&str> = NAMES.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
        for m in MUTABLE_COLUMNS {
            assert!(n.contains(m), "登记的 mutable 列 {m} 不在名字表里");
        }
    }

    /// 载荷统计列必须**不在**可变表里 —— 否则 ELF 永远拿不到不可变依据，也就永远不能到 V3。
    #[test]
    fn payload_stats_are_immutable() {
        for c in ["payload.text_entropy", "payload.text_printable_ratio",
                  "payload.high_entropy_span_ratio", "elf.sh_max_entropy"] {
            assert!(!MUTABLE_COLUMNS.contains(&c), "{c} 是可观测的载荷统计，不该登记为可变");
        }
    }
}
