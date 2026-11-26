//! `r6-vec1220`：朋友 `SevenEngine.py::extract_features` 的 Rust 移植（**独立布局**）。
//!
//! 为什么不并入 `r6-vec3`：两者维数不同（1220 vs 316），且 `hist[i]` 的口径根本不同 ——
//! 这里是**整文件前 2 MiB**（含 DOS 头、节表、证书、overlay），`r6-vec3` 是节区原始数据的
//! 去重叠并集。若沿用同一个 id，旧模型会照常装载、照常出分，只是每个阈值都在比较一列
//! 含义被换掉的特征 —— 决策文档 §1.3 点名的「偏且不报错」。所以本布局用自己的 id 与
//! `extractor_id`，在 `layouts::REGISTRY` 单独登记，引擎按 id 路由，旧模型一个字节不动。
//!
//! **口径**：所有列按 Python 源码算出同一个 f64，最后模拟 `astype(np.float32)` 再定点 ×1000。
//! 中间不引入二次量化（对齐 `vec2.rs` 的纪律）。`tools/vec1220_oracle.py` 对同一批 PE
//! 逐列 diff，是本移植唯一的验收门。
//!
//! **诚实边界**：`UNVERIFIABLE_RANGES` 里的块本轮没有移植（当前为空），一律输出 0 并登记
//! 原因；`CLOCK_DEPENDENT_RANGES` 只列「需要参考时刻才有意义」的两列（`sig[12]/[13]`），
//! 引擎路径不传时钟即输出 0；`ALWAYS_ZERO_RANGES` 是 Python 侧自身就恒 0 的版本资源块
//! （决策文档 §1.2：信息缺失、无原始样本可补回），输出 0 是忠实值。
//! 这些列**不参与任何判决**：本抽取器只产向量，引擎侧 ML 恒 `Indicative`。
//!
//! 本模块不接 pickle、不读时钟、不读路径、不产生 `Strength::Definitive`。
//! 「不读时钟」是**实测约束不是口号**：签名块原本要 `time(NULL)` 才能算两列，
//! 我们把它改成显式入参（[`extract_at`]），引擎路径拿不到时钟就不出那两列。

use crate::trees::FIXED_SCALE;
use r6_pe::PeView;
use std::collections::{HashMap, HashSet};

pub const LAYOUT: &str = "r6-vec1220";
pub const N_DIMS: usize = 1220;
pub const EXTRACTOR_ID: &str = "seven@1";

const BYTE_STAT_CAP: usize = 2 * 1024 * 1024;
const N_CHUNKS: usize = 128;
const N_SECTIONS: usize = 16;

/// 攻击者不改载荷行为就能单方改写的列。判据同 `vec2.rs::MUTABLE_COLUMNS`：
/// 不是「这个字段在头里」，而是「改写它不需要重写代码，也不会让文件跑不起来」。
/// 本布局额外包含整文件直方图/块统计（追加 overlay 字节即可推开），这正是它与
/// r6-vec3 最重要的安全性质差异 —— 那 256+384 列在 r6-vec3 里是不可变的。
pub const MUTABLE_COLUMNS: &[&str] = &[
    "glob[2]",             // tstamp 派生
    "glob[3]",             // optsize
    "glob[12]",            // sizeheaders
    "glob[13]",            // checksum
    "glob[22]",            // overlay / len(data)
    "glob[23]",            // 入口是否在节内（改节名/节表即可动）
    "glob_ext[11]",        // tstamp 异常标志
    "sec_char[0]",         // 节执行位
    "sec_char[1]",
    "sec_char[2]",
    "sec_char[3]",
    "sec_char[4]",
    "sec_char[5]",
    "sec_char[6]",
    "sec_char[7]",
    "sec_char[8]",
    "sec_char[9]",
    "sec_char[10]",
    "sec_char[11]",
    "sec_char[12]",
    "sec_char[13]",
    "sec_char[14]",
    "sec_char[15]",
    "sec_char[21]",        // 节名分类
    "sec_char[22]",        // 壳节名
    "lde[0]",              // 链接器版本
    "lde[1]",
    "lde[10]",             // 入口节名
    "imp[0]",              // 导入 DLL 白名单覆盖（塞 junk import 即动）
    "imp[5]",
    "imp[9]",
    "imp[11]",
    "tsc[0]",              // 时间戳
    "tsc[3]",
    "stc[0]",              // filealign
    // ── sig 24 列（940..964）────────────────────────────────────────────
    // 为什么整块都算可变：签名表在**所有节之外**（`DataDir[4]` 存的是文件偏移），
    // 剥离或替换它不需要碰一个字节的代码，`signtool remove` 就是标准操作。
    // 所以「有签名 / 签名里有微软 CN / 证书没过期」这些列，攻击者单方就能改。
    // 判据层因此不许它们单独顶到 V3 —— ML 恒 Indicative，且这些列在
    // `MUTABLE_ONLY_CAP` 的口径里算可变贡献。
    "sig.has_cert_blob",
    "sig.num_blobs_div8",
    "sig.cert_count_div16",
    "sig.signer_count_div8",
    "sig.ms_ts_flag",
    "sig.sha256",
    "sig.sha1",
    "sig.ecdsa",
    "sig.selfsigned_div4",
    "sig.vendor_present",
    "sig.vendor_hits_div4",
    "sig.chain_links_div8",
    "sig.all_certs_currently_valid",
    "sig.any_expired",
    "sig.nb_year_ge2015",
    "sig.validity_span_div3650",
    "sig.subj_cn_entropy_div8",
    "sig.serial_len_div16",
    "sig.ms_ts_flag_dup",
    "sig.rfc3161",
    "sig.has_subj_cn",
    "sig.has_issuer_cn",
    "sig.cert_total_div64K",
    "sig.walk_and_parse_ok",
];

/// 本轮**未移植**的块：输出 0，登记原因。文档必须逐块列出，不许包装成「逐列一致」。
///
/// **空**：`sig` 24 列已在 2026-11-20 按 `sev_pe.c::sig_feats` 移植（见 [`crate::vec1220_sig`]），
/// rich / exp / res / pdb 更早已按 Python 源码补齐。数组留在这里是为了让「哪些块没移植」
/// 有一个**永远能被 grep 到的位置** —— 下次真的新增未移植块时直接往里加，不用改结构。
pub const UNVERIFIABLE_RANGES: &[(usize, usize, &str)] = &[];

/// 依赖「参考时刻」的列：**没有参考时刻时输出 0，且不许解释成"没有过期"**。
///
/// `sig[12]`（全部证书当前有效）与 `sig[13]`（有证书已过期）都靠 `now` 判；
/// 原实现读系统时钟，同一份文件会随日期改分。这里改成显式入参（见 [`extract_at`]），
/// 引擎路径不传时钟，于是这两列恒 0 —— 既不说"全有效"也不说"已过期"。
pub const CLOCK_DEPENDENT_RANGES: &[(usize, usize, &str)] = &[(
    952,
    954,
    "sig[12..14): 依赖参考时刻判断证书是否有效期内；引擎路径不传时钟 ⇒ 0",
)];

/// 本轮样本上 Python 侧实测恒 0 的块（决策文档 §1.2：pkl 中亦恒 0，信息缺失无法补回）。
/// 输出 0 是忠实值，但不把它算进「逐列一致」的分子 —— 见 oracle 报告分类。
pub const ALWAYS_ZERO_RANGES: &[(usize, usize, &str)] = &[
    (862, 878, "extra.ver: RT_VERSION 16 列；本轮 5 份样本上原始提取器实测全 0"),
];

// ── 小端读取（越界一律返回 0，绝不 panic） ──────────────────────────────────

fn u8at(d: &[u8], o: usize) -> u8 {
    d.get(o).copied().unwrap_or(0)
}
pub(crate) fn u16le(d: &[u8], o: usize) -> u32 {
    if o + 2 > d.len() { return 0; }
    u32::from(d[o]) | (u32::from(d[o + 1]) << 8)
}
pub(crate) fn u32le(d: &[u8], o: usize) -> u32 {
    if o + 4 > d.len() { return 0; }
    u32::from(d[o]) | (u32::from(d[o + 1]) << 8) | (u32::from(d[o + 2]) << 16) | (u32::from(d[o + 3]) << 24)
}
fn u64le(d: &[u8], o: usize) -> u64 {
    if o + 8 > d.len() { return 0; }
    u64::from(u32le(d, o)) | (u64::from(u32le(d, o + 4)) << 32)
}

/// 香农熵（bit），与 Python `-(p*log2(p)).sum()` 同口径。`len<2` 返回 0。
pub(crate) fn entropy(raw: &[u8]) -> f64 {
    if raw.len() < 2 { return 0.0; }
    let mut c = [0u64; 256];
    for &b in raw { c[b as usize] += 1; }
    let n = raw.len() as f64;
    let mut h = 0.0f64;
    for &k in &c {
        if k > 0 {
            let p = k as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn slice<'a>(d: &'a [u8], off: usize, len: usize) -> &'a [u8] {
    if off >= d.len() { return &[]; }
    let end = off.saturating_add(len).min(d.len());
    &d[off..end]
}

fn read_cstr(d: &[u8], off: Option<usize>, limit: usize) -> String {
    let Some(o) = off else { return String::new() };
    if o >= d.len() { return String::new(); }
    let end = o.saturating_add(limit).min(d.len());
    let mut out = Vec::new();
    for i in o..end {
        if d[i] == 0 { break; }
        out.push(d[i]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone)]
struct Section {
    vsize: u32,
    vaddr: u32,
    rawsize: u32,
    rawptr: u32,
    chars: u32,
    sent: f64,
    name: String,
}

struct Info {
    sections: Vec<Section>,
    dlls: Vec<String>,
    funcs: Vec<String>,
    ordinal_count: u32,
    dd: Vec<(u32, u32)>,
    pe32plus: bool,
    e_lfanew: usize,
    imagebase: u64,
    checksum: u32,
    tstamp: u32,
    ep: u32,
    ep_off: Option<usize>,
    machine: u32,
    nsec: u32,
    optsize: u32,
    chars: u32,
    magic: u32,
    sizecode: u32,
    sizeinit: u32,
    sizeuninit: u32,
    basecode: u32,
    sizeimage: u32,
    sizeheaders: u32,
    subsystem: u32,
    dllchar: u32,
    rva_and_sizes: u32,
    linker: (u8, u8),
    filealign: u32,
    secalign: u32,
    dos_msg: bool,
}

/// 与 Python `_rva_to_off` 逐字对齐：`span = max(vsize, rawsize, 1)`，
/// 且 `delta < rawsize` 才映射 —— 少这一条会让「虚拟大小大于原始数据」的节里
/// 落到文件外，而表现只是某几列静默变 0。
fn rva_to_off(rva: u64, info: &Info, len: usize) -> Option<usize> {
    for s in &info.sections {
        let start = u64::from(s.vaddr);
        let span = u64::from(s.vsize.max(s.rawsize).max(1));
        if rva >= start && rva < start + span {
            let delta = rva - start;
            if delta < u64::from(s.rawsize) {
                let off = (u64::from(s.rawptr) + delta) as usize;
                if off < len { return Some(off); }
            }
            return None;
        }
    }
    None
}

fn latin1_name(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        if c == 0 { break; }
        s.push(c as char);
    }
    s.trim_end_matches(['\0', ' ', '\t']).to_string()
}

fn parse(d: &[u8]) -> Info {
    let mut i = Info {
        sections: Vec::new(), dlls: Vec::new(), funcs: Vec::new(), ordinal_count: 0,
        dd: vec![(0, 0); 16], pe32plus: false, e_lfanew: 0, imagebase: 0,
        checksum: 0, tstamp: 0, ep: 0, ep_off: None, machine: 0, nsec: 0,
        optsize: 0, chars: 0, magic: 0, sizecode: 0, sizeinit: 0, sizeuninit: 0,
        basecode: 0, sizeimage: 0, sizeheaders: 0, subsystem: 0, dllchar: 0,
        rva_and_sizes: 0, linker: (0, 0), filealign: 0, secalign: 0, dos_msg: false,
    };
    if d.len() < 0x40 { return i; }
    i.e_lfanew = u32le(d, 0x3C) as usize;
    let e = i.e_lfanew;
    if e + 24 > d.len() || &d[e..e + 4] != b"PE\0\0" { return i; }
    i.machine = u16le(d, e + 4);
    i.nsec = u16le(d, e + 6);
    i.tstamp = u32le(d, e + 8);
    i.optsize = u16le(d, e + 20);
    i.chars = u16le(d, e + 22);
    let off = e + 24;
    if off + i.optsize as usize > d.len() || i.optsize < 70 { return i; }
    i.magic = u16le(d, off);
    i.pe32plus = i.magic == 0x20B;
    if i.magic != 0x20B && i.magic != 0x10B { return i; }
    let dd_base = off + if i.pe32plus { 112 } else { 96 };
    let dd_ok = dd_base + 128 <= d.len();

    i.sizecode = u32le(d, off + 4);
    i.sizeinit = u32le(d, off + 8);
    i.sizeuninit = u32le(d, off + 12);
    i.ep = u32le(d, off + 16);
    i.basecode = u32le(d, off + 20);
    i.imagebase = if i.pe32plus { u64le(d, off + 24) } else { u64::from(u32le(d, off + 28)) };
    i.sizeimage = u32le(d, off + 56);
    i.sizeheaders = u32le(d, off + 60);
    i.checksum = u32le(d, off + 64);
    i.subsystem = u16le(d, off + 68);
    i.dllchar = u16le(d, off + 70);
    i.rva_and_sizes = u32le(d, off + if i.pe32plus { 108 } else { 92 });
    i.linker = (u8at(d, off + 2), u8at(d, off + 3));
    i.filealign = u32le(d, off + 36);
    i.secalign = u32le(d, off + 32);

    if dd_ok {
        for k in 0..16 {
            i.dd[k] = (u32le(d, dd_base + k * 8), u32le(d, dd_base + k * 8 + 4));
        }
    }

    let sec_off = off + i.optsize as usize;
    for k in 0..(i.nsec.min(N_SECTIONS as u32) as usize) {
        let so = sec_off + k * 40;
        if so + 40 > d.len() { break; }
        let vsize = u32le(d, so + 8);
        let vaddr = u32le(d, so + 12);
        let rawsize = u32le(d, so + 16);
        let rawptr = u32le(d, so + 20);
        let chars = u32le(d, so + 36);
        let name = latin1_name(slice(d, so, 8));
        // Python: data[rawptr : rawptr+min(rawsize,CAP)] 若整段在文件内，否则切到 EOF
        let raw_len = if rawptr as usize + rawsize as usize <= d.len() {
            (rawsize as usize).min(BYTE_STAT_CAP)
        } else {
            rawsize as usize
        };
        let raw = slice(d, rawptr as usize, raw_len);
        i.sections.push(Section { vsize, vaddr, rawsize, rawptr, chars, sent: entropy(raw), name });
    }

    if e > 0x40 {
        let dos = slice(d, 0x40, (e.min(0x40 + 256)).saturating_sub(0x40));
        i.dos_msg = dos.windows(38).any(|w| w == b"This program cannot be run in DOS mode");
    }
    i.ep_off = if i.ep != 0 { rva_to_off(u64::from(i.ep), &i, d.len()) } else { None };

    // 导入表：与 Python 同样的 IMAGE_IMPORT_DESCRIPTOR 走法
    let (imp_rva, imp_size) = i.dd[1];
    if imp_rva != 0 && imp_size != 0 {
        let mut cur = rva_to_off(u64::from(imp_rva), &i, d.len());
        let step = if i.pe32plus { 8usize } else { 4usize };
        let ordinal_flag: u64 = if i.pe32plus { 1u64 << 63 } else { 1u64 << 31 };
        let mut func_total = 0usize;
        for _ in 0..4096 {
            let Some(c) = cur else { break };
            if c + 20 > d.len() { break; }
            let oft = u32le(d, c);
            let name_rva = u32le(d, c + 12);
            let ft = u32le(d, c + 16);
            if oft == 0 && name_rva == 0 && ft == 0 { break; }
            let dll = read_cstr(d, rva_to_off(u64::from(name_rva), &i, d.len()), 256);
            if !dll.is_empty() { i.dlls.push(dll); }
            let thunk_rva = if oft != 0 { oft } else { ft };
            let mut t = if thunk_rva != 0 { rva_to_off(u64::from(thunk_rva), &i, d.len()) } else { None };
            let mut cnt = 0usize;
            while cnt < 8192 && func_total < 16384 {
                let Some(p) = t else { break };
                if p + step > d.len() { break; }
                let val = if i.pe32plus { u64le(d, p) } else { u64::from(u32le(d, p)) };
                if val == 0 { break; }
                if val & ordinal_flag == 0 {
                    let hoff = rva_to_off(val & 0x7FFF_FFFF, &i, d.len());
                    let fname = read_cstr(d, hoff.map(|x| x + 2), 256);
                    if !fname.is_empty() { i.funcs.push(fname); }
                } else {
                    i.ordinal_count += 1;
                }
                cnt += 1;
                func_total += 1;
                t = Some(p + step);
            }
            cur = Some(c + 20);
        }
    }
    i
}

fn checksum_valid(d: &[u8], info: &Info) -> f64 {
    let cval = u64::from(info.checksum);
    if cval == 0 { return 0.0; }
    let cf = info.e_lfanew + 24 + 64;
    let orig_len = d.len() as u64;
    let mut sum: u64 = 0;
    let mut k = 0usize;
    while k < d.len() {
        let mut word = 0u64;
        for j in 0..4 {
            word |= u64::from(u8at(d, k + j)) << (8 * j);
        }
        if cf % 4 == 0 && k == cf { word = 0; }
        sum = sum.wrapping_add(word);
        k += 4;
    }
    // Python 先把全部 DWORD 相加（uint64 累加），再折叠
    while sum >= 0x1_0000_0000 { sum = (sum & 0xFFFF_FFFF) + (sum >> 32); }
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum += sum >> 16;
    sum = (sum & 0xFFFF) + orig_len;
    if sum == cval { 1.0 } else { 0.0 }
}

fn tls_callback_count(d: &[u8], info: &Info) -> f64 {
    let (rva, size) = info.dd[9];
    if rva == 0 || size < 16 { return 0.0; }
    let Some(off) = rva_to_off(u64::from(rva), info, d.len()) else { return 0.0 };
    let cb = off + if info.pe32plus { 24 } else { 12 };
    let step = if info.pe32plus { 8usize } else { 4usize };
    if cb + step > d.len() { return 0.0; }
    let va = if info.pe32plus { u64le(d, cb) } else { u64::from(u32le(d, cb)) };
    if va == 0 { return 0.0; }
    let Some(mut coff) = rva_to_off(va.wrapping_sub(info.imagebase), info, d.len()) else { return 0.0 };
    let mut cnt = 0usize;
    while cnt < 64 && coff + step <= d.len() {
        let v = if info.pe32plus { u64le(d, coff) } else { u64::from(u32le(d, coff)) };
        if v == 0 { break; }
        cnt += 1;
        coff += step;
    }
    cnt as f64
}

/// `[\x20-\x7E]{5,}` 的非重叠扫描，等价 Python `re.findall`。
fn printable_strings(region: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (k, &b) in region.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if start.is_none() { start = Some(k); }
        } else {
            if let Some(s) = start.take() {
                if k - s >= 5 { out.push(&region[s..k]); }
            }
        }
    }
    if let Some(s) = start {
        if region.len() - s >= 5 { out.push(&region[s..]); }
    }
    out
}

fn has_ip(s: &[u8]) -> bool {
    let is_digit = |b: u8| b.is_ascii_digit();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for k in 0..s.len() {
        if k > 0 && is_word(s[k - 1]) { continue; }
        let mut p = k;
        let mut groups = 0;
        while groups < 4 {
            let mut n = 0;
            while p < s.len() && is_digit(s[p]) && n < 3 { p += 1; n += 1; }
            if n == 0 { break; }
            groups += 1;
            if groups < 4 {
                if p >= s.len() || s[p] != b'.' { break; }
                p += 1;
            }
        }
        if groups == 4 && (p >= s.len() || !is_word(s[p])) { return true; }
    }
    false
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() { return false; }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn lower_ascii(b: &[u8]) -> Vec<u8> {
    b.iter().map(|c| c.to_ascii_lowercase()).collect()
}

fn fixed(x: f64) -> i64 {
    if !x.is_finite() { return 0; }
    // Python 最末尾做 astype(np.float32)；先模拟这一步才能逐列对上。
    let v = f64::from(x as f32) * FIXED_SCALE as f64;
    if v <= 0.0 { 0 } else { (v + 0.5).floor() as i64 }
}

/// `_walk_res`：资源目录递归（最多 3 层）。`tid` 只在第一层按 ID 序号赋值，
/// 与 Python 一致 —— 这也正是 `RT_VERSION` 那 16 列在多数样本上恒 0 的原因。
fn walk_res(d: &[u8], dir_off: usize, base: usize, depth: u32, tid: i32,
            out: &mut Vec<(i32, u32, u32)>) {
    if depth > 3 || out.len() >= 512 || dir_off + 16 > d.len() { return; }
    let nnamed = u16le(d, dir_off + 12) as usize;
    let nid = u16le(d, dir_off + 14) as usize;
    let n = (nnamed + nid).min(4096);
    for i in 0..n {
        if out.len() >= 512 { return; }
        let eo = dir_off + 16 + i * 8;
        if eo + 8 > d.len() { return; }
        let nxt = u32le(d, eo + 4);
        let cur_tid = if depth == 1 {
            if i < nid { i as i32 } else { -1 }
        } else { tid };
        if nxt & 0x8000_0000 != 0 {
            walk_res(d, base.saturating_add((nxt & 0x7FFF_FFFF) as usize), base,
                     depth + 1, cur_tid, out);
        } else {
            let lo = base.saturating_add(nxt as usize);
            if lo + 16 <= d.len() {
                out.push((cur_tid, u32le(d, lo), u32le(d, lo + 4)));
            }
        }
    }
}

fn res_leaves(d: &[u8], info: &Info) -> Vec<(i32, u32, u32)> {
    let mut out = Vec::new();
    let (rva, size) = info.dd[2];
    if rva == 0 || size == 0 { return out; }
    if let Some(base) = rva_to_off(u64::from(rva), info, d.len()) {
        walk_res(d, base, base, 1, -1, &mut out);
    }
    out
}

fn rich_info(d: &[u8], e_lfanew: usize) -> Option<(Vec<u32>, Vec<u32>, usize)> {
    let limit = e_lfanew.min(d.len());
    if limit < 16 { return None; }
    let idx = d[..limit].windows(4).position(|w| w == b"Rich")?;
    if idx < 8 || idx + 8 > d.len() { return None; }
    let key = u32le(d, idx + 4);
    let dans = (0x536E_6144 ^ key).to_le_bytes();
    let start = d[..idx].windows(4).position(|w| w == dans)?;
    let mut ids = Vec::new();
    let mut counts = Vec::new();
    let mut p = start + 16;
    while p + 8 <= idx && ids.len() < 512 {
        let a = u32le(d, p) ^ key;
        let b = u32le(d, p + 4) ^ key;
        if a == 0 && b == 0 { break; }
        ids.push(a);
        counts.push(b);
        p += 8;
    }
    Some((ids, counts, idx))
}

/// 抽取 1220 维定点向量。`pe` 是注册表签名要求的参数；本移植刻意直接从原始字节
/// 解析（与 Python 同源），避免 `PeView` 的抽象口径悄悄改变某一列的语义。
///
/// 引擎路径。`sig[12]/[13]` 需要"当前时刻"才能算，这里**不读时钟** —— 见 [`extract_at`]。
pub fn extract(pe: &PeView<'_>, data: &[u8]) -> Vec<i64> {
    extract_at(pe, data, None)
}

/// 只算签名 24 列（940..964），返回**未定点化**的 f64。
///
/// 给两种场合用：①与朋友 C 实现逐列对账（`examples/sig_diff.rs`），定点化会吃掉
/// 差异的细节；②人肉查一份文件的签名为什么是这个分。引擎不走这里。
pub fn sig_feats_for_bytes(data: &[u8], now: Option<i64>) -> [f64; crate::vec1220_sig::N_DIMS] {
    let info = parse(data);
    let (off, size) = info.dd[4];
    crate::vec1220_sig::feats(data, off, size, now)
}

/// 带参考时刻的抽取。`now` 是 Unix 秒，只影响 `sig[12]`（全部证书当前有效）与
/// `sig[13]`（有证书已过期）两列；传 `None` 时这两列输出 0 并登记在
/// [`CLOCK_DEPENDENT_RANGES`]。
///
/// 为什么把时钟做成入参而不是在函数里读：同一份文件不能因为系统时钟走到第二天就换一个分。
/// 真要判"证书现在还有效吗"，调用方拿**已经写进证据的那个时刻**传进来，重放时就传同一个值。
pub fn extract_at(_pe: &PeView<'_>, data: &[u8], now: Option<i64>) -> Vec<i64> {
    let mut f = vec![0.0f64; N_DIMS];
    let info = parse(data);
    let cap = data.len().min(BYTE_STAT_CAP);
    let buf = &data[..cap];
    let n = buf.len().max(1) as f64;

    // ── 0..256 整文件字节直方图 ──────────────────────────────────────────
    let mut h = [0u64; 256];
    for &b in buf { h[b as usize] += 1; }
    for k in 0..256 { f[k] = h[k] as f64 / n; }

    // ── 256..640 128 块熵 / 均值 / 多样性 ────────────────────────────────
    let padded_len = ((buf.len() + N_CHUNKS - 1) / N_CHUNKS) * N_CHUNKS;
    let block = padded_len / N_CHUNKS;
    for c in 0..N_CHUNKS {
        let mut cnt = [0u64; 256];
        let start = c * block;
        for j in 0..block {
            let p = start + j;
            let b = if p < buf.len() { buf[p] } else { 0 };
            cnt[b as usize] += 1;
        }
        let bn = block.max(1) as f64;
        let mut ent = 0.0f64;
        let mut mean = 0.0f64;
        let mut div = 0u32;
        for (v, &k) in cnt.iter().enumerate() {
            if k > 0 {
                let p = k as f64 / bn;
                ent -= p * p.log2();
                mean += (v as f64) * (k as f64);
                div += 1;
            }
        }
        f[256 + c] = ent;
        f[384 + c] = mean / bn;
        f[512 + c] = div as f64 / 256.0;
    }

    // ── 640..736 节特征（16 节 × 6） ─────────────────────────────────────
    for (k, s) in info.sections.iter().take(N_SECTIONS).enumerate() {
        let b = 640 + k * 6;
        f[b] = f64::from(s.vsize) / 16_777_216.0;
        f[b + 1] = f64::from(s.vaddr) / 16_777_216.0;
        f[b + 2] = f64::from(s.rawsize) / 16_777_216.0;
        f[b + 3] = f64::from(s.rawptr) / 16_777_216.0;
        f[b + 4] = s.sent;
        f[b + 5] = if s.vsize > 0 { f64::from(s.rawsize) / f64::from(s.vsize) } else { 0.0 };
    }

    // ── 736..760 global 24 列（Python 列了 30 项后截断到 24） ─────────────
    let max_end = info.sections.iter().map(|s| s.rawptr.saturating_add(s.rawsize)).max().unwrap_or(0) as usize;
    let overlay = (data.len().saturating_sub(max_end)) as f64;
    let ep_bytes: &[u8] = match info.ep_off { Some(o) => slice(data, o, 256), None => &[] };
    let ep_entropy = entropy(ep_bytes);
    let head_entropy = entropy(slice(data, 0, 1024));
    let ep_in_sec = info.sections.iter().any(|s| {
        u64::from(info.ep) >= u64::from(s.vaddr)
            && u64::from(info.ep) < u64::from(s.vaddr) + u64::from(s.vsize.max(1))
    });
    let g = [
        f64::from(info.machine) / 65535.0,
        (info.nsec.min(16) as f64) / 16.0,
        f64::from(info.tstamp % 1_000_000) / 1_000_000.0,
        (info.optsize.min(480) as f64) / 480.0,
        f64::from(info.chars) / 65535.0,
        f64::from(info.magic) / 547.0,
        f64::from(info.sizecode) / 4_194_304.0,
        f64::from(info.sizeinit) / 4_194_304.0,
        f64::from(info.sizeuninit) / 4_194_304.0,
        f64::from(info.ep) / 4_194_304.0,
        f64::from(info.basecode) / 4_194_304.0,
        f64::from(info.sizeimage) / 33_554_432.0,
        f64::from(info.sizeheaders) / 65_536.0,
        f64::from(info.checksum) / 4_294_967_295.0,
        f64::from(info.subsystem) / 20.0,
        f64::from(info.dllchar) / 65535.0,
        f64::from(info.rva_and_sizes) / 16.0,
        f64::from(info.dd[1].1) / 65_536.0,
        f64::from(info.dd[2].1) / 4_194_304.0,
        f64::from(info.dd[9].1) / 1024.0,
        ep_entropy,
        head_entropy,
        overlay / (data.len().max(1) as f64),
        if ep_in_sec { 1.0 } else { 0.0 },
    ];
    f[736..760].copy_from_slice(&g);

    // ── 760..776 导入统计 ────────────────────────────────────────────────
    let mut per_dll: HashMap<&str, usize> = HashMap::new();
    for d in &info.dlls { *per_dll.entry(d.as_str()).or_insert(0) += 1; }
    let counts: Vec<f64> = per_dll.values().map(|&v| v as f64).collect();
    let nd = info.dlls.len().max(1) as f64;
    let nf = info.funcs.len().max(1) as f64;
    let cmean = if counts.is_empty() { 0.0 } else { counts.iter().sum::<f64>() / counts.len() as f64 };
    let cstd = if counts.is_empty() { 0.0 } else {
        (counts.iter().map(|v| (v - cmean) * (v - cmean)).sum::<f64>() / counts.len() as f64).sqrt()
    };
    let uniq_f = info.funcs.iter().collect::<HashSet<_>>().len() as f64;
    let uniq_d = per_dll.len() as f64;
    let sum_dll_len: usize = info.dlls.iter().map(String::len).sum();
    let sum_func_len: usize = info.funcs.iter().map(String::len).sum();
    f[760] = info.dlls.len() as f64 / 64.0;
    f[761] = info.funcs.len() as f64 / 8192.0;
    f[762] = counts.iter().cloned().fold(0.0, f64::max) / 2048.0;
    f[763] = cmean / 128.0;
    f[764] = cstd / 64.0;
    f[765] = uniq_f / nf;
    f[766] = ((info.funcs.len() as f64) / (buf.len() as f64 / 1024.0).max(1.0)).min(10.0) / 10.0;
    f[767] = (sum_dll_len as f64 / nd) / 64.0;
    f[768] = (sum_func_len as f64 / nf) / 128.0;
    f[769] = if counts.is_empty() {
        0.0
    } else {
        counts.iter().cloned().fold(f64::INFINITY, f64::min) / 64.0
    };
    f[770] = f64::from(info.ordinal_count)
        / (info.funcs.len() as f64 + f64::from(info.ordinal_count)).max(1.0);
    f[771] = uniq_d / nd;
    f[772] = if info.dlls.iter().any(|d| d.ends_with(".dll")) { 1.0 } else { 0.0 };
    f[773] = if info.dlls.iter().any(|d| d.is_empty()) { 1.0 } else { 0.0 };
    f[774] = (nf.min(16384.0)) / 16384.0;
    f[775] = if info.dlls.is_empty() { 1.0 } else { 0.0 };

    // ── 776..800 节区属性 24 ─────────────────────────────────────────────
    let nsec = info.sections.len();
    if nsec > 0 {
        let ns = nsec as f64;
        let exec: Vec<bool> = info.sections.iter().map(|s| s.chars & 0x2000_0000 != 0).collect();
        for k in 0..nsec.min(16) { f[776 + k] = if exec[k] { 1.0 } else { 0.0 }; }
        let wx: Vec<bool> = info.sections.iter().map(|s| s.chars & 0x2000_0000 != 0 && s.chars & 0x8000_0000 != 0).collect();
        f[776 + 16] = wx.iter().filter(|&&v| v).count() as f64 / ns;
        f[776 + 17] = if wx.iter().any(|&v| v) { 1.0 } else { 0.0 };
        let ep_sec = info.sections.iter().position(|s| {
            u64::from(info.ep) >= u64::from(s.vaddr)
                && u64::from(info.ep) < u64::from(s.vaddr) + u64::from(s.vsize.max(1))
        });
        f[776 + 18] = if ep_sec.is_some_and(|k| wx.get(k).copied().unwrap_or(false)) { 1.0 } else { 0.0 };
        f[776 + 19] = info.sections.iter().filter(|s| s.chars & 0x20 != 0).count() as f64 / ns;
        f[776 + 20] = info.sections.iter().filter(|s| s.rawsize == 0 && s.vsize > 0).count() as f64 / ns;
        const COMMON: &[&str] = &[
            ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".tls", ".rsrc",
            ".reloc", ".pdata", ".debug", ".crt", ".gfx", ".didata", ".xdata",
            "idata", "edata", "bss", "tls", "rsrc", "reloc", "pdata", "text", "data", "rdata",
        ];
        const PACKER: &[&str] = &[
            "upx0", "upx1", "upx2", "upx!", "aspack", "adata", "aspack1", "aspack2",
            "enigma1", "enigma2", "themida", "winlicen", "vmp0", "vmp1", "vmp2",
            "mpress1", "mpress2", "petite", "pec1", "pec2", "pebundle", "mew", "nsp0", "nsp1", "nsp2",
        ];
        let names: Vec<String> = info.sections.iter()
            .map(|s| s.name.to_ascii_lowercase().trim_start_matches('.').to_string()).collect();
        let common_hits = names.iter().filter(|nm| COMMON.contains(&nm.as_str())).count() as f64;
        f[776 + 21] = 1.0 - common_hits / ns;
        f[776 + 22] = if names.iter().any(|nm| PACKER.contains(&nm.as_str())) { 1.0 } else { 0.0 };
        f[776 + 23] = info.sections.iter().filter(|s| s.vsize > s.rawsize.saturating_mul(2)).count() as f64 / ns;
    }

    // ── 800..816 全局扩展 16 ─────────────────────────────────────────────
    {
        let dd = &info.dd;
        let e = 800;
        f[e] = if dd[4].1 != 0 { 1.0 } else { 0.0 };
        f[e + 1] = (dd[4].1.min(65536) as f64) / 65536.0;
        f[e + 2] = if dd[14].1 != 0 { 1.0 } else { 0.0 };
        f[e + 3] = if dd[9].1 != 0 { 1.0 } else { 0.0 };
        f[e + 4] = tls_callback_count(data, &info) / 64.0;
        if let Some(k) = info.sections.iter().position(|s| {
            u64::from(info.ep) >= u64::from(s.vaddr)
                && u64::from(info.ep) < u64::from(s.vaddr) + u64::from(s.vsize.max(1))
        }) {
            f[e + 5] = if k + 1 == info.sections.len() { 1.0 } else { 0.0 };
            let s = &info.sections[k];
            f[e + 6] = f64::from(info.ep.saturating_sub(s.vaddr)) / f64::from(s.vsize.max(1));
            f[e + 12] = if s.chars & 0x8000_0000 != 0 { 1.0 } else { 0.0 };
        }
        let ov = slice(data, max_end, 1_048_576);
        f[e + 7] = entropy(ov) / 8.0;
        f[e + 9] = if dd[6].1 != 0 { 1.0 } else { 0.0 };
        f[e + 10] = dd.iter().filter(|(r, s)| *r != 0 && *s != 0).count() as f64 / 16.0;
        f[e + 13] = {
            let mut overlap = false;
            for x in 0..nsec {
                for y in (x + 1)..nsec {
                    let a = &info.sections[x]; let b = &info.sections[y];
                    if a.rawsize != 0 && b.rawsize != 0
                        && a.rawptr < b.rawptr.saturating_add(b.rawsize)
                        && b.rawptr < a.rawptr.saturating_add(a.rawsize) { overlap = true; }
                }
            }
            if overlap { 1.0 } else { 0.0 }
        };
        f[e + 14] = if dd[10].1 != 0 { 1.0 } else { 0.0 };
        f[e + 15] = if dd[5].1 != 0 { 1.0 } else { 0.0 };
        f[e + 11] = if info.tstamp == 0 || info.tstamp > 2_147_483_647 { 1.0 } else { 0.0 };
        f[e + 8] = checksum_valid(data, &info);
    }

    // ── 816..824 Rich Header 8 ───────────────────────────────────────────
    {
        let e = 816;
        if let Some((ids, counts, ridx)) = rich_info(data, info.e_lfanew) {
            if !ids.is_empty() {
                let prods: HashSet<u32> = ids.iter().map(|a| a >> 16).collect();
                let builds: HashSet<u32> = ids.iter().map(|a| a & 0xFFFF).collect();
                f[e] = 1.0;
                f[e + 1] = ids.len() as f64 / 512.0;
                f[e + 2] = prods.len() as f64 / 256.0;
                f[e + 3] = builds.len() as f64 / 1024.0;
                f[e + 4] = counts.iter().map(|&c| f64::from(c)).sum::<f64>() / 4096.0;
                f[e + 5] = f64::from(counts.iter().copied().max().unwrap_or(0)) / 1024.0;
                f[e + 6] = ridx as f64 / (info.e_lfanew.max(1) as f64);
                f[e + 7] = if counts.iter().all(|&c| c > 0) { 1.0 } else { 0.0 };
            }
        }
    }

    // ── 824..832 导出表 8 ────────────────────────────────────────────────
    {
        let e = 824;
        let (rva, size) = info.dd[0];
        if rva != 0 && size != 0 {
            if let Some(off) = rva_to_off(u64::from(rva), &info, data.len()) {
                if off + 40 <= data.len() {
                    let nfuncs = u32le(data, off + 20).min(65536);
                    let nnames = u32le(data, off + 24).min(65536);
                    let afuncs = u32le(data, off + 28);
                    let anames = u32le(data, off + 32);
                    f[e] = if nfuncs != 0 { 1.0 } else { 0.0 };
                    f[e + 1] = f64::from(nfuncs) / 8192.0;
                    f[e + 2] = f64::from(nnames) / f64::from(nfuncs.max(1));
                    f[e + 6] = f64::from(size.min(65536)) / 65536.0;
                    f[e + 7] = if nfuncs != 0 && nnames == 0 { 1.0 } else { 0.0 };
                    let checked = nfuncs.min(1024) as usize;
                    if let Some(foff) = rva_to_off(u64::from(afuncs), &info, data.len()) {
                        let mut fwd = 0usize;
                        for k in 0..checked {
                            let p = foff + k * 4;
                            if p + 4 > data.len() { break; }
                            let frva = u32le(data, p);
                            if frva >= rva && frva < rva.saturating_add(size) { fwd += 1; }
                        }
                        f[e + 3] = fwd as f64 / (checked.max(1) as f64);
                    }
                    if nnames != 0 {
                        if let Some(noff) = rva_to_off(u64::from(anames), &info, data.len()) {
                            let cnt = (nnames.min(2048)) as usize;
                            let mut total_len = 0usize;
                            let mut blob: Vec<u8> = Vec::new();
                            for k in 0..cnt {
                                let p = noff + k * 4;
                                if p + 4 > data.len() { break; }
                                let nrva = u32le(data, p);
                                let nm = read_cstr(data, rva_to_off(u64::from(nrva), &info, data.len()), 128);
                                total_len += nm.len();
                                blob.extend(nm.bytes());
                            }
                            if total_len != 0 {
                                f[e + 4] = (total_len as f64 / cnt as f64) / 64.0;
                                blob.truncate(65536);
                                f[e + 5] = entropy(&blob).min(8.0) / 8.0;
                            }
                        }
                    }
                }
            }
        }
    }

    // ── 832..844 资源树 12 ───────────────────────────────────────────────
    {
        let e = 832;
        let leaves = res_leaves(data, &info);
        if !leaves.is_empty() {
            let total: u64 = leaves.iter().map(|(_, _, s)| u64::from((*s).min(16_777_216))).sum();
            let maxs = leaves.iter().map(|(_, _, s)| (*s).min(16_777_216)).max().unwrap_or(0);
            let mut ents = Vec::new();
            let mut types = HashSet::new();
            for &(tid, drva, dsize) in &leaves {
                types.insert(tid);
                if let Some(off) = rva_to_off(u64::from(drva), &info, data.len()) {
                    ents.push(entropy(slice(data, off, (dsize as usize).min(262_144))));
                }
            }
            f[e] = leaves.len() as f64 / 64.0;
            f[e + 1] = total as f64 / (data.len().max(1) as f64);
            f[e + 2] = f64::from(maxs) / (data.len().max(1) as f64);
            if !ents.is_empty() {
                f[e + 3] = (ents.iter().sum::<f64>() / ents.len() as f64) / 8.0;
                f[e + 4] = ents.iter().cloned().fold(0.0, f64::max) / 8.0;
            }
            let flags: &[(i32, usize)] = &[(5, 5), (16, 6), (24, 7), (3, 8), (6, 9), (2, 10)];
            let known: HashSet<i32> = [5i32, 16, 24, 3, 6, 2, 1, 4].into_iter().collect();
            f[e + 11] = if types.iter().any(|t| !known.contains(t)) { 1.0 } else { 0.0 };
            for &(t, pos) in flags {
                if types.contains(&t) { f[e + pos] = 1.0; }
            }
        }
    }

    // ── 844..854 敏感 API 10 ─────────────────────────────────────────────
    {
        const SENSITIVE: &[&str] = &[
            "createremotethread", "writeprocessmemory", "ntunmapviewofsection",
            "queueuserapc", "setthreadcontext", "setwindowshookex", "urldownloadtofile",
            "cryptencrypt", "systemfunction032", "ldrgetprocedureaddress",
        ];
        let mut counts = [0usize; 10];
        for fname in &info.funcs {
            let mut base = fname.to_ascii_lowercase();
            let bytes = base.as_bytes();
            if base.len() > 2 && (bytes[base.len() - 1] == b'a' || bytes[base.len() - 1] == b'w')
                && !bytes[base.len() - 2].is_ascii_digit() {
                base.pop();
            }
            if let Some(k) = SENSITIVE.iter().position(|&s| s == base) { counts[k] += 1; }
        }
        for k in 0..10 { f[844 + k] = (counts[k].min(8) as f64) / 8.0; }
    }

    // ── 854..862 字符串计数 8 / 912..920 字符串白名单 8 ──────────────────
    {
        let strs = printable_strings(buf);
        let total = strs.len();
        let sample: Vec<&[u8]> = if total <= 20000 {
            strs.clone()
        } else {
            let stepv = (total / 20000).max(1);
            strs.iter().copied().step_by(stepv).take(20000).collect()
        };
        let mut counters = [0.0f64; 8];
        let mut white = [0.0f64; 8];
        const WHITE_KEYS: &[&[u8]] = &[
            b"copyright", b"all rights reserved", b"version", b"company",
            b"microsoft", b".com", b"windows", b"license",
        ];
        let mut lensum = 0usize;
        for s in &sample {
            lensum += s.len();
            let low = lower_ascii(s);
            if has(&low, b"http://") || has(&low, b"https://") || has(&low, b"ftp://") { counters[0] += 1.0; }
            if has_ip(s) { counters[1] += 1.0; }
            if has(&low, b"hkey_") || has(&low, b"software\\") || has(&low, b"currentversion") { counters[2] += 1.0; }
            if has(&low, b"cmd.exe") || has(&low, b"powershell") || has(&low, b"wscript")
                || has(&low, b"rundll32") || has(&low, b"regsvr32") || has(&low, b"mshta") { counters[3] += 1.0; }
            if has(&low, b"currentversion\\run") || has(&low, b"schtasks") || has(&low, b"\\startup") { counters[4] += 1.0; }
            if has(&low, b"crypt") || has(&low, b".locked") || has(&low, b"decrypt") || has(&low, b"readme") { counters[5] += 1.0; }
            for (k, key) in WHITE_KEYS.iter().enumerate() {
                if has(&low, key) { white[k] += 1.0; }
            }
        }
        for k in 0..6 { f[854 + k] = counters[k].min(100.0) / 100.0; }
        f[854 + 6] = (total.min(20000) as f64) / 20000.0;
        f[854 + 7] = (lensum as f64 / sample.len().max(1) as f64) / 128.0;
        for k in 0..8 { f[912 + k] = white[k].min(100.0) / 100.0; }
    }

    // ── 878..892 链接器 / DOS / EP 14 ────────────────────────────────────
    {
        let e = 878;
        f[e] = f64::from(info.linker.0) / 20.0;
        f[e + 1] = f64::from(info.linker.1) / 20.0;
        f[e + 2] = if info.dos_msg { 1.0 } else { 0.0 };
        const STD_HEAD: &[u8] = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21";
        let stub = if info.e_lfanew > 0x40 { slice(data, 0x40, (info.e_lfanew.min(0x40 + 128)).saturating_sub(0x40)) } else { &[] };
        f[e + 3] = if stub.len() >= 64 && stub.starts_with(STD_HEAD) { 1.0 } else { 0.0 };
        const PROLOGUES: &[&[u8]] = &[
            b"\x55\x8b\xec", b"\x48\x89\x5c\x24", b"\x55\x48\x8b\xec", b"\x40\x53",
            b"\x48\x83\xec", b"\x48\x89\xe5",
        ];
        let epb = match info.ep_off { Some(o) => slice(data, o, 16), None => &[] };
        if !epb.is_empty() {
            for (k, p) in PROLOGUES.iter().enumerate() {
                if epb.starts_with(p) { f[e + 4 + k] = 1.0; }
            }
            let ep_sec = info.sections.iter().find(|s| {
                u64::from(info.ep) >= u64::from(s.vaddr)
                    && u64::from(info.ep) < u64::from(s.vaddr) + u64::from(s.vsize.max(1))
            });
            f[e + 10] = if ep_sec.is_some_and(|s| s.name.to_ascii_lowercase().trim_start_matches('.') == "text") { 1.0 } else { 0.0 };
            let distinct = epb.iter().collect::<HashSet<_>>().len();
            f[e + 11] = if distinct <= 3 { 1.0 } else { 0.0 };
            f[e + 12] = if (0..6).any(|k| f[e + 4 + k] != 0.0) { 1.0 } else { 0.0 };
            let ep64 = match info.ep_off { Some(o) => slice(data, o, 64), None => &[] };
            f[e + 13] = entropy(ep64).min(8.0) / 8.0;
        }
    }

    // ── 892..900 节名 Jaccard 8 ──────────────────────────────────────────
    {
        const MSVC: &[&str] = &[".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".tls", ".didat"];
        let names: HashSet<String> = info.sections.iter().map(|s| s.name.to_ascii_lowercase()).collect();
        let e = 892;
        if !names.is_empty() {
            let msvc: HashSet<String> = MSVC.iter().map(|s| s.to_string()).collect();
            let inter = names.intersection(&msvc).count();
            let union_len = names.union(&msvc).count();
            f[e] = inter as f64 / union_len.max(1) as f64;
            f[e + 1] = if names.contains(".pdata") { 1.0 } else { 0.0 };
            f[e + 2] = if (3..=8).contains(&info.sections.len()) { 1.0 } else { 0.0 };
            let mut sorted: Vec<&String> = names.iter().collect();
            sorted.sort();
            let blob: Vec<u8> = sorted.iter().flat_map(|s| s.bytes()).collect();
            f[e + 3] = entropy(&blob[..blob.len().min(4096)]).min(5.0) / 5.0;
            let first = info.sections.first().map(|s| s.name.to_ascii_lowercase().trim_start_matches('.').to_string());
            f[e + 4] = if first.as_deref() == Some("text") { 1.0 } else { 0.0 };
            f[e + 5] = if names.iter().all(|n| n.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.$-".contains(&c))) { 1.0 } else { 0.0 };
            f[e + 6] = if names.contains(".rdata") { 1.0 } else { 0.0 };
            f[e + 7] = if names.contains(".reloc") || names.contains(".rsrc") { 1.0 } else { 0.0 };
        }
    }

    // ── 900..912 导入白名单覆盖 12 ───────────────────────────────────────
    {
        const DLL_WHITELIST: &[&str] = &[
            "kernel32", "user32", "advapi32", "ole32", "oleaut32", "shell32", "comctl32",
            "gdi32", "ws2_32", "msvcrt", "vcruntime140", "ucrtbase", "ntdll", "comdlg32",
            "winmm", "version", "shlwapi", "crypt32", "userenv", "wintrust", "secur32",
            "gdiplus", "d3d9", "dxgi", "opengl32", "msvcp140", "concrt140", "wininet",
            "setupapi", "dbghelp", "psapi", "imm32", "usp10", "dwmapi", "riched20",
            "msimg32", "winhttp", "netapi32", "powrprof", "cabinet", "shcore", "xmllite",
            "dwrite", "msvfw32", "uxtheme", "win32u", "kernelbase",
        ];
        const CRT: &[&str] = &[
            "__scrt_common_main_seh", "_initterm", "_initterm_e", "_configure_narrow_argv",
            "_pei386_runtime_relocator", "__report_gsfailure",
        ];
        let dlls: Vec<String> = info.dlls.iter().map(|d| {
            let l = d.to_ascii_lowercase();
            l.strip_suffix(".dll").unwrap_or(&l).to_string()
        }).collect();
        let nd = dlls.len();
        let nf = info.funcs.len();
        let e = 900;
        if nd > 0 {
            let ndf = nd as f64;
            let hits = dlls.iter().filter(|d| DLL_WHITELIST.contains(&d.as_str()) || d.starts_with("api-ms-win")).count();
            f[e] = hits as f64 / ndf;
            f[e + 1] = if dlls.iter().any(|d| d == "kernel32") { 1.0 } else { 0.0 };
            f[e + 2] = if dlls.iter().any(|d| d == "user32") { 1.0 } else { 0.0 };
            f[e + 3] = if dlls.iter().any(|d| d == "advapi32") { 1.0 } else { 0.0 };
            f[e + 4] = if info.funcs.iter().any(|x| CRT.contains(&x.to_ascii_lowercase().as_str())) { 1.0 } else { 0.0 };
            f[e + 5] = if (20..=2000).contains(&nf) { 1.0 } else { 0.0 };
            f[e + 6] = ((info.funcs.iter().map(String::len).sum::<usize>() as f64) / (nf.max(1) as f64)) / 32.0;
            let mut blob = Vec::new();
            for x in info.funcs.iter().take(8192) { blob.extend(x.bytes()); }
            f[e + 7] = entropy(&blob[..blob.len().min(65536)]).min(8.0) / 8.0;
            f[e + 8] = ((dlls.iter().map(String::len).sum::<usize>() as f64) / ndf) / 32.0;
            f[e + 9] = dlls.iter().filter(|d| d.starts_with("api-ms-win")).count() as f64 / ndf;
            f[e + 10] = if dlls.iter().any(|d| ["msvcrt", "vcruntime140", "ucrtbase", "msvcp140"].contains(&d.as_str())) { 1.0 } else { 0.0 };
            f[e + 11] = if (2..=40).contains(&nd) { 1.0 } else { 0.0 };
        }
    }

    // ── 920..928 Debug 目录 / CodeView PDB 8 ─────────────────────────────
    {
        let e = 920;
        let (rva, size) = info.dd[6];
        if rva != 0 && size != 0 {
            if let Some(off) = rva_to_off(u64::from(rva), &info, data.len()) {
                f[e] = 1.0;
                let mut types = HashSet::new();
                let mut rsds = false;
                let mut repro = false;
                let mut pdb_path: Vec<u8> = Vec::new();
                let n = ((size / 28).min(64)) as usize;
                for k in 0..n {
                    let eo = off + k * 28;
                    if eo + 28 > data.len() { break; }
                    // 原始实现用 "<IIIIIIII"（32 字节）解 28 字节的记录，字段偏移因此
                    // 与 IMAGE_DEBUG_DIRECTORY 规范不同。**照抄它的口径**，否则逐列对不上。
                    let typ = u32le(data, eo + 16);
                    let prva = u32le(data, eo + 28);
                    types.insert(typ);
                    if typ == 2 {
                        if let Some(rd) = rva_to_off(u64::from(prva), &info, data.len()) {
                            if rd + 24 <= data.len() && slice(data, rd, 4) == &b"RSDS"[..] {
                                rsds = true;
                                let start = rd + 24;
                                let end = (start + 512).min(data.len());
                                let rel = data[start..end].iter().position(|&b| b == 0);
                                let stop = match rel {
                                    Some(p) => start + p,
                                    None => (start + 512).min(data.len()),
                                };
                                pdb_path = data[start..stop].to_vec();
                            }
                        }
                    } else if typ == 16 {
                        repro = true;
                    }
                }
                f[e + 1] = if types.contains(&2) { 1.0 } else { 0.0 };
                f[e + 2] = if rsds { 1.0 } else { 0.0 };
                f[e + 3] = if pdb_path.contains(&b'\\') { 1.0 } else { 0.0 };
                f[e + 4] = if pdb_path.is_empty() { 0.0 } else {
                    entropy(&pdb_path[..pdb_path.len().min(512)]).min(8.0) / 8.0
                };
                f[e + 5] = if repro { 1.0 } else { 0.0 };
                f[e + 6] = if pdb_path.len() >= 4
                    && pdb_path[pdb_path.len() - 4..].eq_ignore_ascii_case(b".pdb") { 1.0 } else { 0.0 };
                f[e + 7] = types.len() as f64 / 8.0;
            }
        }
    }

    // ── 928..932 时间戳交叉 4 ────────────────────────────────────────────
    {
        let ts = info.tstamp as u64;
        let year = 1970 + ts / 31_536_000;
        let e = 928;
        f[e] = if (1998..=2028).contains(&year) { 1.0 } else { 0.0 };
        if info.dd[6].0 != 0 {
            if let Some(off) = rva_to_off(u64::from(info.dd[6].0), &info, data.len()) {
                if off + 28 <= data.len() {
                    let tsdbg = u32le(data, off + 4);
                    if tsdbg != 0 {
                        let diff = (tsdbg as i64 - info.tstamp as i64).unsigned_abs();
                        f[e + 1] = if diff <= 7 * 86_400 { 1.0 } else { 0.0 };
                        f[e + 2] = if tsdbg == info.tstamp { 1.0 } else { 0.0 };
                    }
                }
            }
        }
        f[e + 3] = if info.tstamp > 0 && info.tstamp < 2_147_483_647 && year >= 2015 { 1.0 } else { 0.0 };
    }

    // ── 932..940 结构合理性 8 ────────────────────────────────────────────
    {
        let e = 932;
        let fa = info.filealign;
        let sa = info.secalign;
        f[e] = if [512u32, 1024, 2048, 4096, 8192, 16384, 32768, 65536].contains(&fa) { 1.0 } else { 0.0 };
        f[e + 1] = if sa >= fa { 1.0 } else { 0.0 };
        f[e + 2] = if [4096u32, 8192, 16384, 65536].contains(&sa) || sa == fa { 1.0 } else { 0.0 };
        let sumv: u64 = info.sections.iter().map(|s| u64::from(s.vsize)).sum();
        f[e + 3] = if sumv > 0 {
            let r = f64::from(info.sizeimage) / (sumv as f64).max(1.0);
            if (1.0..=2.5).contains(&r) { 1.0 } else { 0.0 }
        } else { 0.0 };
        let nf = data.len().max(1) as f64;
        f[e + 4] = (f64::from(info.sizecode) / nf).min(1.0);
        f[e + 5] = (f64::from(info.sizeinit) / nf).min(1.0);
        f[e + 6] = (f64::from(info.dd[2].1) / nf).min(1.0);
        f[e + 7] = if info.sizeimage != 0 && f64::from(info.sizeheaders) / f64::from(info.sizeimage) < 0.1 { 1.0 } else { 0.0 };
    }

    // ── 940..964 Authenticode 签名 24 列（见 `vec1220_sig`）────────────────
    // 与下面 964.. 的直方图共用同一次 WIN_CERTIFICATE 走查结果：两处各走一遍
    // 是「同一个表被两种口径读」的经典来源，而这个布局本来就是靠逐列对账活着的。
    let sig_blobs = {
        let (off, size) = info.dd[4];
        crate::vec1220_sig::collect_blobs(data, off, size).0
    };
    {
        let (off, size) = info.dd[4];
        let f24 = crate::vec1220_sig::feats(data, off, size, now);
        f[940..964].copy_from_slice(&f24);
    }

    // ── 964..1220 签名 blob 256 字节直方图 ───────────────────────────────
    {
        let mut joined: Vec<u8> = Vec::new();
        for (i, &(boff, blen)) in sig_blobs.iter().enumerate() {
            if i > 0 { joined.push(0); }
            joined.extend_from_slice(data.get(boff..boff + blen).unwrap_or(&[]));
        }
        joined.truncate(1_048_576);
        let total = joined.len();
        if total > 0 {
            let mut c = [0u64; 256];
            for &b in &joined { c[b as usize] += 1; }
            for k in 0..256 { f[964 + k] = c[k] as f64 / total as f64; }
        }
    }

    // 未移植块 / 恒 0 块保持 0，由 UNVERIFIABLE_RANGES / ALWAYS_ZERO_RANGES 登记。
    f.iter().map(|&v| fixed(v)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dimensions_and_determinism() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).unwrap();
        let a = extract(&pe, &bytes);
        let b = extract(&pe, &bytes);
        assert_eq!(a.len(), N_DIMS);
        assert_eq!(a, b, "同一输入两次抽取必须逐位相同");
        assert!(a.iter().all(|&v| v >= 0), "定点值不得为负");
    }

    #[test]
    fn malformed_inputs_never_panic() {
        for raw in [
            vec![],
            vec![0u8; 8],
            b"MZ".to_vec(),
            {
                let mut v = vec![0u8; 64];
                v[0] = b'M'; v[1] = b'Z';
                v[0x3C] = 0xF0;
                v
            },
            r6_pe::synthetic_pe_for_test()[..37].to_vec(),
        ] {
            // 非 PE 也要返回定长向量；没有 PeView 时用 synthetic 的占位 view。
            let bytes = r6_pe::synthetic_pe_for_test();
            let pe = PeView::parse(&bytes).unwrap();
            let v = extract(&pe, &raw);
            assert_eq!(v.len(), N_DIMS, "畸形输入也必须给 1220 维，不许少一列");
        }
    }

    #[test]
    fn unverifiable_ranges_are_within_bounds_and_disjoint() {
        coverage_marks().iter().for_each(|_| ());
    }

    /// 三个区间表必须互不重叠、都在界内，且**合起来**覆盖「没说实话的列」。
    /// 返回逐列是否被登记（供上面的测试与下面的补充断言共用）。
    fn coverage_marks() -> Vec<bool> {
        let mut marks = vec![false; N_DIMS];
        for &(a, b, why) in UNVERIFIABLE_RANGES
            .iter()
            .chain(CLOCK_DEPENDENT_RANGES.iter())
            .chain(ALWAYS_ZERO_RANGES.iter())
        {
            assert!(a < b && b <= N_DIMS, "{why}: 区间越界");
            for m in &mut marks[a..b] {
                assert!(!*m, "{why}: 区间重叠");
                *m = true;
            }
        }
        marks
    }

    #[test]
    fn the_signature_block_is_no_longer_declared_unported() {
        // 这条防的是「移植完了忘了把 GAP 撤掉」—— 那会让文档继续宣称 24 列不可用，
        // 而代码其实在算它们。反过来的错（撤了 GAP 但没实现）由 oracle 对账兜。
        assert!(
            !UNVERIFIABLE_RANGES.iter().any(|&(a, b, _)| a < 964 && b > 940),
            "940..964 已移植，不得再登记在 UNVERIFIABLE_RANGES"
        );
        let marks = coverage_marks();
        assert!(marks[964..].iter().all(|&m| !m), "964.. 的直方图必须是真值，不许登记成缺口");
        for i in 940..964 {
            if (952..954).contains(&i) {
                assert!(marks[i], "sig[{i}] 依赖参考时刻，必须被登记");
            } else {
                assert!(!marks[i], "sig[{i}] 已实现，不该再被登记成缺口");
            }
        }
    }

    #[test]
    fn the_clock_only_moves_the_two_declared_columns() {
        // 无嵌入签名的 PE：两个参考时刻必须给出**逐位相同**的向量。
        // 这条防的是"顺手让别的列也读了时钟"——那会让同一文件随日期改分，而
        // 单看任何一天的读数都发现不了。
        // （带签名样本的"只有 952/953 变"由 `examples/sig_diff.rs` 在 2,365 件真实
        //   System32 文件上逐列核对，不在这里造假夹具。）
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).expect("合成 PE 必须可解析");
        let a = extract_at(&pe, &bytes, None);
        let b = extract_at(&pe, &bytes, Some(1_795_000_000));
        let c = extract_at(&pe, &bytes, Some(2_000_000_000));
        assert_eq!(a, b, "没有签名表时，给不给时钟必须逐位相同");
        assert_eq!(b, c, "没有签名表时，时钟取值不影响任何一列");
        assert_eq!(a.len(), 1220);
    }

    #[test]
    fn the_two_clock_columns_are_zero_without_a_clock() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).expect("合成 PE 必须可解析");
        let v = extract_at(&pe, &bytes, None);
        assert_eq!(v[952], 0, "无时钟时 all_certs_currently_valid 不得假装全有效");
        assert_eq!(v[953], 0, "无时钟时 any_expired 不得假装已过期");
    }
}
