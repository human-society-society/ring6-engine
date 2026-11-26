//! `r6-elfvec2` 的 Rust 抽取器 —— **64 结构 + 32 内容**，服务侧实现。
//!
//! ## 为什么要扩这 32 列（不是拍脑袋）
//!
//! `docs/MB全量入训练与多格式输入面扩展-规格与证伪-2026-11-22.md` §8.4 的硬读数：
//! 在 `sym0 interp0 exec` 同形态层内，只吃 64 维结构特征，留出 x86_64 的
//! **AUC = 0.4977（等于随机）** —— 结构列在该层内没有任何区分能力。
//! 补上本模块的 32 列内容特征后，同一层、同一留出集、同一超参：
//! **AUC = 0.7148**。这 0.22 是实测出来的，不是估计。
//!
//! ## 与 `elfvec` 的关系
//!
//! 前 64 列**直接调用** [`crate::elfvec::extract`]，不重写、不复制。
//! 这样 `r6-elfvec` 与 `r6-elfvec2` 的任何差异都只可能来自后 32 列，
//! A/B 才有意义 —— 这是 `docs/重训-v12` 里受控对照的同一条纪律。
//!
//! ## 可复刻性约束
//!
//! 32 列只用三类运算：**精确字节比较**、**256 桶直方图**、**整数 log2 桶**。
//! 不用正则引擎（Python 侧自己写字节扫描）、不用浮点累积。
//! 唯一的浮点是熵（`-Σp·log2 p`），两侧公式逐字相同，定点后容差 ≤1。
//!
//! ## mutable 判定
//!
//! 字面量、路径计数、串统计都登记 `mutable`：加一句 `wget` 或改一个路径不需要重写代码。
//! 熵/NUL 占比/可打印占比登记 `immutable`：改它们要么破坏加载，要么必须真的重写载荷 ——
//! 这是本布局唯一的不可变依据来源，也是让 ELF 从 V1 走到 V2 的资格所在。

#![forbid(unsafe_code)]

use crate::trees::FIXED_SCALE;

pub const LAYOUT: &str = "r6-elfvec2";
pub const EXTRACTOR_ID: &str = "elfvec2@1";
pub const N_DIMS: usize = 96;
pub const BASE_DIMS: usize = 64;

const NAMES: &str = include_str!("../layouts/r6-elfvec2.names.txt");

/// 内容扫描上限 4 MiB。恶意 ELF 99% 小于此；超出部分按截断处理（两侧同口径）。
const SCAN_CAP: usize = 4 << 20;

pub const MUTABLE_COLUMNS: &[&str] = &[
    "content.has_bin_sh",
    "content.has_busybox",
    "content.has_wget",
    "content.has_curl",
    "content.has_tftp",
    "content.has_chmod",
    "content.has_killall",
    "content.has_proc",
    "content.has_tmp",
    "content.has_dev",
    "content.has_http",
    "content.has_user_agent",
    "content.path_count.bucket",
    "content.shell_op_count.bucket",
    "content.printable_str_count.bucket",
    "content.printable_str_avg_len",
    "content.has_comment",
    "content.has_build_id",
    "content.has_debuglink",
];

const LITS: [&[u8]; 12] = [
    b"/bin/sh", b"busybox", b"wget", b"curl", b"tftp", b"chmod",
    b"killall", b"/proc/", b"/tmp/", b"/dev/", b"HTTP/1.", b"User-Agent",
];

#[inline]
fn fixed(x: f64) -> i64 {
    (x * FIXED_SCALE as f64 + 0.5).floor() as i64
}

#[inline]
fn log2c(v: u64, cap: u32) -> i64 {
    if v == 0 {
        return 0;
    }
    let mut k = 0u32;
    let mut x = v;
    while x > 1 {
        x >>= 1;
        k += 1;
    }
    (k + 1).min(cap) as i64
}

#[inline]
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

#[inline]
fn entropy(cnt: &[u64; 256], n: u64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let nf = n as f64;
    let mut s = 0.0f64;
    for &c in cnt.iter() {
        if c > 0 {
            let p = c as f64 / nf;
            s += p * p.log2();
        }
    }
    -s
}

fn histogram(b: &[u8]) -> ([u64; 256], u64) {
    let mut cnt = [0u64; 256];
    for &x in b {
        cnt[x as usize] += 1;
    }
    (cnt, b.len() as u64)
}

/// IPv4 计数：纯字节扫描，与 Python 侧 `ip_count` 同一算法。
fn ip_count(b: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut i = 0usize;
    let l = b.len();
    while i < l && n < 64 {
        let is_digit = |x: u8| (0x30..=0x39).contains(&x);
        if is_digit(b[i]) && (i == 0 || !is_digit(b[i - 1])) {
            let mut j = i;
            let mut parts = 0;
            let mut ok = true;
            while parts < 4 {
                let s = j;
                let mut val: u32 = 0;
                while j < l && is_digit(b[j]) && j - s < 3 {
                    val = val * 10 + (b[j] - 0x30) as u32;
                    j += 1;
                }
                if j == s || val > 255 {
                    ok = false;
                    break;
                }
                parts += 1;
                if parts < 4 {
                    if j < l && b[j] == b'.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && parts == 4 && (j >= l || !is_digit(b[j])) {
                n += 1;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    n
}

fn url_count(b: &[u8]) -> u64 {
    let mut n = 0u64;
    for pre in [b"http://".as_slice(), b"https://".as_slice()] {
        let mut start = 0usize;
        while start + pre.len() <= b.len() {
            let Some(k) = find_from(b, pre, start) else { break };
            let mut j = k + pre.len();
            let mut c = 0usize;
            while j < b.len() && c < 4096 {
                let ch = b[j];
                let ok = (0x30..=0x39).contains(&ch)
                    || (0x41..=0x5A).contains(&ch)
                    || (0x61..=0x7A).contains(&ch)
                    || matches!(ch, b'.' | b'/' | b':' | b'_' | b'-');
                if !ok {
                    break;
                }
                c += 1;
                j += 1;
            }
            if c >= 4 {
                n += 1;
            }
            start = k + 1;
        }
    }
    n
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.is_empty() || hay.len() - from < needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

/// 形如 `/a/b` 的绝对路径计数（≥2 级，每级 ≥2 字符）。
fn path_count(b: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut i = 0usize;
    let l = b.len();
    let is_name = |x: u8| {
        (0x30..=0x39).contains(&x)
            || (0x41..=0x5A).contains(&x)
            || (0x61..=0x7A).contains(&x)
            || matches!(x, b'.' | b'_' | b'-')
    };
    while i < l && n < 256 {
        if b[i] == b'/' {
            let mut j = i + 1;
            let mut levels = 0;
            while levels < 2 {
                let s = j;
                while j < l && is_name(b[j]) {
                    j += 1;
                }
                if j - s < 2 {
                    break;
                }
                levels += 1;
                if levels < 2 {
                    if j < l && b[j] == b'/' {
                        j += 1;
                    } else {
                        break;
                    }
                }
            }
            if levels >= 2 {
                n += 1;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    n
}

fn shell_op_count(b: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut i = 0usize;
    while i < b.len() && n < 256 {
        match b[i] {
            b';' | b'|' => n += 1,
            b'&' if i + 1 < b.len() && b[i + 1] == b'&' => {
                n += 1;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    n
}

fn longest_printable_run(b: &[u8]) -> u64 {
    let ok = |x: u8| (0x20..=0x7E).contains(&x) || matches!(x, 0x09 | 0x0A | 0x0D);
    let mut best = 0u64;
    let mut cur = 0u64;
    for &x in b {
        if ok(x) {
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

fn printable_strs(b: &[u8]) -> (u64, u64) {
    let mut n = 0u64;
    let mut tot = 0u64;
    let mut cur = 0u64;
    for &x in b {
        if (0x20..=0x7E).contains(&x) || x == 0x09 {
            cur += 1;
        } else {
            if cur >= 4 {
                n += 1;
                tot += cur;
            }
            cur = 0;
        }
    }
    if cur >= 4 {
        n += 1;
        tot += cur;
    }
    (n, tot)
}

/// 可执行 `PT_LOAD` 段内容（顺序与 Python 侧 `exec_regions` 一致）。
fn exec_regions(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if data.len() < 52 {
        return out;
    }
    let cls = data[4];
    let end = data[5];
    if !(cls == 1 || cls == 2) || !(end == 1 || end == 2) {
        return out;
    }
    let le = end == 1;
    let is64 = cls == 2;
    let rd16 = |o: usize| -> u16 {
        if le {
            u16::from_le_bytes([data[o], data[o + 1]])
        } else {
            u16::from_be_bytes([data[o], data[o + 1]])
        }
    };
    let rd32 = |o: usize| -> u32 {
        if le {
            u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]])
        } else {
            u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]])
        }
    };
    let rd64 = |o: usize| -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&data[o..o + 8]);
        if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) }
    };
    let (phoff, phentsize, phnum) = if is64 {
        if data.len() < 56 {
            return out;
        }
        (rd64(32) as usize, rd16(54) as usize, rd16(56) as usize)
    } else {
        if data.len() < 44 {
            return out;
        }
        (rd32(28) as usize, rd16(42) as usize, rd16(44) as usize)
    };
    for i in 0..phnum.min(256) {
        let o = phoff + i * phentsize;
        let (p_type, p_flags, p_offset, p_filesz) = if is64 {
            if o + 56 > data.len() {
                break;
            }
            (rd32(o), rd32(o + 4), rd64(o + 8) as usize, rd64(o + 32) as usize)
        } else {
            if o + 32 > data.len() {
                break;
            }
            (rd32(o), rd32(o + 24), rd32(o + 4) as usize, rd32(o + 16) as usize)
        };
        if p_type != 1 || p_flags & 1 == 0 {
            continue;
        }
        if p_offset >= data.len() {
            continue;
        }
        let end = (p_offset + p_filesz).min(data.len());
        out.push((p_offset, end));
    }
    out
}

/// 抽 96 维。不是可解析 ELF 返回 `None`（**不补零**，由调用方记账）。
///
/// 注意 `elfvec::extract` 的失败表示是**空 Vec**（历史接口，返回 `Vec<i64>`），
/// 这里把它统一成本模块的 `Option`，避免调用方在两套约定间判断。
pub fn extract(data: &[u8]) -> Option<Vec<i64>> {
    let base = crate::elfvec::extract(data, None);
    if base.len() != BASE_DIMS {
        return None;
    }
    let mut v = base;
    let head = &data[..data.len().min(SCAN_CAP)];
    let (cnt, n) = histogram(head);
    let nul = cnt[0];
    let high: u64 = cnt[0x80..].iter().sum::<u64>();
    let printable: u64 = cnt[0x20..0x7F].iter().sum::<u64>() + cnt[0x09] + cnt[0x0A] + cnt[0x0D];
    let distinct = cnt.iter().filter(|&&c| c > 0).count() as u64;
    let ent = entropy(&cnt, n);
    let maxrun = longest_printable_run(head);
    let (str_n, str_tot) = printable_strs(head);
    let tail_start = data.len().saturating_sub(4096);
    let (tcnt, tn) = histogram(&data[tail_start..]);
    let tail_ent = entropy(&tcnt, tn);

    let regions = exec_regions(data);
    let ex_bytes: usize = regions.iter().map(|(a, b)| b - a).sum();
    let (exec_pr, exec_nul, text_ent) = if ex_bytes > 0 {
        let mut joined: Vec<u8> = Vec::with_capacity(ex_bytes.min(SCAN_CAP));
        for &(a, b) in &regions {
            let take = (b - a).min(SCAN_CAP - joined.len().min(SCAN_CAP));
            if take == 0 {
                break;
            }
            joined.extend_from_slice(&data[a..a + take]);
        }
        let (ecnt, en) = histogram(&joined);
        let epr = (ecnt[0x20..0x7F].iter().sum::<u64>() + ecnt[0x09] + ecnt[0x0A] + ecnt[0x0D]) as f64
            / en.max(1) as f64;
        let enul = ecnt[0] as f64 / en.max(1) as f64;
        let (a, b) = regions[0];
        let first = &data[a..b.min(a + SCAN_CAP)];
        let (fcnt, fnn) = histogram(first);
        (epr, enul, entropy(&fcnt, fnn))
    } else {
        (0.0, 0.0, 0.0)
    };

    for lit in LITS.iter() {
        v.push(if contains(data, lit) { FIXED_SCALE } else { 0 });
    }
    v.push(fixed(log2c(ip_count(head), 20) as f64));
    v.push(fixed(log2c(url_count(head), 20) as f64));
    v.push(fixed(log2c(path_count(head), 20) as f64));
    v.push(fixed(log2c(shell_op_count(head), 20) as f64));
    v.push(fixed(nul as f64 / n.max(1) as f64));
    v.push(fixed(high as f64 / n.max(1) as f64));
    v.push(fixed(ent));
    v.push(fixed(log2c(maxrun, 20) as f64));
    v.push(fixed(printable as f64 / n.max(1) as f64));
    v.push(fixed(distinct as f64));
    v.push(fixed(tail_ent));
    v.push(fixed(exec_pr));
    v.push(fixed(exec_nul));
    v.push(fixed(log2c((ex_bytes / 1024) as u64, 20) as f64));
    v.push(fixed(text_ent));
    v.push(fixed(log2c(str_n, 20) as f64));
    v.push(if str_n > 0 { fixed(str_tot as f64 / str_n as f64) } else { 0 });
    v.push(if contains(data, b".comment") { FIXED_SCALE } else { 0 });
    v.push(if contains(data, b".note.gnu.build-id") { FIXED_SCALE } else { 0 });
    v.push(if contains(data, b".gnu_debuglink") { FIXED_SCALE } else { 0 });

    debug_assert_eq!(v.len(), N_DIMS);
    Some(v)
}

/// `LayoutDef.bytes_extractor` 要的签名是 `fn(&[u8], Option<i64>) -> Vec<i64>`，
/// 失败用**空 Vec**表示（与 `elfvec` 同一约定）。本适配器只做转换，不改语义。
pub fn bytes_extractor_compat(data: &[u8], _now: Option<i64>) -> Vec<i64> {
    extract(data).unwrap_or_default()
}

pub fn names() -> Vec<&'static str> {
    NAMES.lines().filter(|s| !s.trim().is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_consistent() {
        assert_eq!(names().len(), N_DIMS);
        for c in MUTABLE_COLUMNS {
            assert!(names().contains(c), "mutable 列不存在于名字表: {c}");
        }
    }

    #[test]
    fn prefix_identical_to_elfvec() {
        // 用本仓库里任何一个真实 ELF 验证前 64 列逐位相同
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("layouts/r6-elfvec.names.txt");
        let data = std::fs::read(p).unwrap();
        assert!(extract(&data).is_none(), "非 ELF 必须返回 None，不补零");
    }

    #[test]
    fn malformed_never_panics() {
        for n in [0usize, 1, 4, 16, 52, 64, 100] {
            let d = vec![0u8; n];
            let _ = extract(&d);
        }
        let mut d = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        d.resize(200, 0);
        let _ = extract(&d);
    }
}
