//! `r6-vec1220` 第 940..964 维：Authenticode 签名 DER 走查（24 列）。
//!
//! 来源：朋友的 `SevenEngine.py::_sig_*` 系列。本轮拿到他的 C 重写版
//! （`BrewSevenEngineV4Preview/SevenCCode/sev_pe.c::sig_feats`，下称「C 参照实现」），
//! 移植逐行对照 C 版，并把它当**外部第二意见**做逐列对账 —— 而不是再写一份 Python
//! 去对 Rust。理由：C 版与他仓库里发布的那份字节一致，是独立实现；我们自己再写一份
//! Python 只是把同一套理解写两遍，同错同对，对不出东西。
//!
//! # 三处定制（其余 21 列数值与 C 版逐位相同）
//!
//! **1. 时钟改成显式入参。** C 版在函数体里 `now = time(NULL)`，导致 `feats[12]`
//! （全部证书当前有效）与 `feats[13]`（有证书已过期）**随系统时钟漂移**。对静态判据这是
//! 硬伤：同一份文件昨天 0 今天 1，用户看到的是「什么都没改，昨天干净今天可疑」；
//! 我们自己的回归基线（黑盒 112/112、r6-ui 194/0）也会变成 flaky。所以这里签名是
//! `now: Option<i64>`：
//! - `None`（引擎路径）⇒ 这两列输出 0，并在 [`CLOCK_DEPENDENT_RANGES`] 登记为
//!   「无参考时刻时不可用」。**不假装**：`None` 时既不说"全有效"，也不说"已过期"。
//! - `Some(t)`（可重放路径，见 `vec1220::extract_at`）⇒ 与 C 版在同一个 `t` 下逐位相同。
//!
//! 注意只有这两列依赖时钟；`feats[14]`（notBefore 年份 ≥2015）只看证书字节，照常实现。
//!
//! **2. 越界读改成夹取。** C 版在 `wlen > 262152` 时按 262144 字节读 blob，可能越过证书表
//! 尾甚至文件尾（`d + blobs[i].off` 加 `blob_len` 没再夹一次）—— 那是 UB。这里夹到
//! 「证书表尾」与「文件长」两者之间。只有原实现会读越界的那种畸形文件才可能不同。
//!
//! **3. 容量语义照抄、容器换成 `Vec`。** C 版用 `SigTlv k[256]` / `SigSpan v[256]` 这类
//! 栈上定长数组，超限时置 `ok=0` 或截断 —— 这**直接影响** `feats[16]`（CN 熵）与
//! `feats[23]`（walk && parse_ok）。所以 `SIG_KIDS_CAP / SIG_CN_CAP / SIG_CINFO_CAP /
//! SIG_MAX_BLOBS` 四个上限一个都不能顺手放大，只有容器从定长数组换成 `Vec`。
//!
//! # 本模块不做什么
//!
//! 不验签、不建信任链、不判"这个签名可不可信"。它只把签名结构里**数得出来的东西**数出来。
//! 24 列里有 3 列（`vendor_hits`、`selfsigned`、`chain_links`）语义上接近"看起来像正规厂商"，
//! 但这正是攻击者最容易伪造的部分，因此这 24 列在 `vec1220::MUTABLE_COLUMNS` 里**全部**
//! 登记为攻击者可单方改写 —— 剥离签名就能让它们一起归零。

use crate::vec1220::{entropy, u16le, u32le};

/// 本块在 1220 维里的起点。
pub const BASE: usize = 940;
/// 列数。
pub const N_DIMS: usize = 24;

/// 一个文件里最多看几条 WIN_CERTIFICATE。**不能放大**：放大后 `walk_ok` 的判定会变。
const SIG_MAX_BLOBS: usize = 8;
/// DER 子元素上限。C 版超限置 `ok=0`（影响 `feats[23]`）。
const SIG_KIDS_CAP: usize = 256;
/// 累计 CN 上限。C 版超限静默截断（影响 `feats[16]/[20]/[21]`）。
const SIG_CN_CAP: usize = 256;
/// 链长统计用的证书条目上限（`issuer/subject` 各一份）。
const SIG_CINFO_CAP: usize = 128;
/// 单条证书 blob 的读取上限。
const SIG_BLOB_CAP: usize = 262_152;
/// CN 拼接缓冲上限。
const SIG_CN_BUF: usize = 65_536;
/// 每个名字里最多认几个 RDN 序列。
const SIG_NAMES_CAP: usize = 8;

const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_SHA1RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_SHA256RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_ECDSA_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
const OID_ECDSA_SHA2: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_COUNTERSIG: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06];
const OID_MS_TS: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x02, 0x01];
const OID_RFC3161: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E];

/// 与 C 参照实现同序同内容的厂商名单。命中只说明「subject CN 里有这串字符」，
/// **不是**背书结论 —— 攻击者可以给自签证书写 `CN=Microsoft Corporation`。
const COMPANY_WHITELIST: &[&str] = &[
    "microsoft", "google", "adobe", "apple", "tencent", "nvidia", "intel",
    "vmware", "oracle", "mozilla", "valve", "discord", "7-zip", "igor pavlov",
    "python software", "jetbrains", "the qt company", "bilibili", "netease",
    "alibaba", "bytedance", "vim", "gcc", "gnu", "lwip", "openssl",
];

/// 一个 DER TLV 的定位。偏移一律**相对所在 blob**，与 C 版一致。
#[derive(Debug, Clone, Copy)]
struct Tlv {
    tag: u8,
    /// 内容起点。
    coff: usize,
    /// 内容长度。
    clen: usize,
    /// 下一个 TLV 的起点。
    next: usize,
}

#[derive(Debug)]
struct Kids {
    k: Vec<Tlv>,
    /// 全序列良构（C 版 `ok`）。超容量或某条读坏都是 `false`。
    ok: bool,
}

/// 一段字节范围。**文件绝对偏移**（跨 blob 累计用），与 C 版 `SigSpan` 一致。
#[derive(Debug, Clone, Copy, Default)]
struct Span {
    off: usize,
    len: usize,
}

// ── DER 基础 ────────────────────────────────────────────────────────────────

/// 读一个 TLV。`end` 是**不在其内**的上界，`off + 2 > end` 直接失败。
///
/// 长度形式与 C 版逐条一致：`lb < 0x80` 短形式；`lb < 0x85` 长形式（1..4 字节，
/// `lb == 0x80` 退化成 `ln = 0`，与 Python `_der_tlv` 的写法一致）；其余一律失败。
/// 长形式解出 `ln > 0xFFFFFF` 也失败。
fn tlv(b: &[u8], off: usize, end: usize) -> Option<Tlv> {
    if end > b.len() || off.checked_add(2)? > end {
        return None;
    }
    let tag = *b.get(off)?;
    let mut p = off + 1;
    let lb = *b.get(p)?;
    p += 1;
    let ln = if lb < 0x80 {
        usize::from(lb)
    } else if lb < 0x85 {
        let nb = usize::from(lb & 0x7F);
        if p.checked_add(nb)? > end {
            return None;
        }
        let mut v = 0usize;
        for i in 0..nb {
            v = (v << 8) | usize::from(*b.get(p + i)?);
        }
        p += nb;
        if v > 0x00FF_FFFF {
            return None;
        }
        v
    } else {
        return None;
    };
    if p.checked_add(ln)? > end {
        return None;
    }
    Some(Tlv { tag, coff: p, clen: ln, next: p + ln })
}

/// 展平一层子元素。不递归 —— 与 C 版 `sig_children` 一致，递归层数由调用点决定。
fn children(b: &[u8], start: usize, end: usize) -> Kids {
    let mut k: Vec<Tlv> = Vec::new();
    let mut ok = true;
    let mut off = start;
    while off < end {
        if k.len() >= SIG_KIDS_CAP {
            ok = false;
            break;
        }
        match tlv(b, off, end) {
            Some(t) => {
                k.push(t);
                off = t.next;
            }
            None => {
                ok = false;
                break;
            }
        }
    }
    Kids { k, ok }
}

fn span_eq(t: &Tlv, b: &[u8], oid: &[u8]) -> bool {
    t.clen == oid.len() && b.get(t.coff..t.coff + t.clen) == Some(oid)
}

/// Python `bytes.lower()` 在 latin-1 范围内的行为。C 版照抄成 `sig_lower`。
///
/// 名单里的关键词全是 ASCII 小写，所以 0xC0..0xDE 那几档降到 0xE0..0xFE 之后
/// 永远匹配不上 —— 保留这段只是为了「换名单时不悄悄变语义」。
fn latin1_lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c + 32
    } else if (0xC0..=0xD6).contains(&c) || (0xD8..=0xDE).contains(&c) {
        c + 32
    } else {
        c
    }
}

/// 大小写不敏感的子串查找（只降 haystack，与 C 版 `mem_contains_ci` 同）。
fn contains_ci(hay: &[u8], key: &str) -> bool {
    let k = key.as_bytes();
    if k.is_empty() {
        return true;
    }
    if hay.len() < k.len() {
        return false;
    }
    hay.windows(k.len())
        .any(|w| w.iter().zip(k).all(|(a, b)| latin1_lower(*a) == *b))
}

/// Python `//` 语义（向负无穷取整）。C 版用 `sig_floor_div`。
fn floor_div(a: i64, b: i64) -> i64 {
    let q = a / b;
    let r = a % b;
    if r != 0 && ((r < 0) != (b < 0)) {
        q - 1
    } else {
        q
    }
}

fn isdig(c: u8) -> bool {
    c.is_ascii_digit()
}

fn two(t: &[u8], i: usize) -> Option<i64> {
    let a = *t.get(i)?;
    let b = *t.get(i + 1)?;
    if !isdig(a) || !isdig(b) {
        return None;
    }
    Some(i64::from(a - b'0') * 10 + i64::from(b - b'0'))
}

/// `Name`（SEQ OF RDN）→ CN 值列表。偏移换算成**文件绝对**再返回。
fn name_cns(b: &[u8], base: usize, start: usize, end: usize, out: &mut Vec<Span>) {
    let k1 = children(b, start, end);
    for t1 in &k1.k {
        let k2 = children(b, t1.coff, t1.coff + t1.clen);
        for t2 in &k2.k {
            let k3 = children(b, t2.coff, t2.coff + t2.clen);
            if k3.k.len() >= 2 && span_eq(&k3.k[0], b, OID_CN) && out.len() < SIG_CN_CAP {
                out.push(Span { off: base + k3.k[1].coff, len: k3.k[1].clen });
            }
        }
    }
}

/// UTCTime(13) / GeneralizedTime(15) → epoch 秒。用的是 Howard Hinnant 的
/// civil-from-days，与 C 版 `sig_time_epoch` 同式（含 `yy < 50 → 20xx` 的 UTC 规则）。
///
/// **不做范围校验**：月/日/时分秒越界时 C 版照样算出一个数，这里也照样算 ——
/// 校验与否会让畸形证书落到不同的 `feats[15]`，而那不是我们该做的取舍。
fn time_epoch(b: &[u8], coff: usize, clen: usize) -> Option<i64> {
    let t = b.get(coff..coff.checked_add(clen)?)?;
    let (year, rest): (i64, &[u8]) = if clen == 13 && t.get(12) == Some(&b'Z') {
        let yy = two(t, 0)?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, t.get(2..)?)
    } else if clen == 15 && t.get(14) == Some(&b'Z') {
        let mut y = 0i64;
        for i in 0..4 {
            let c = *t.get(i)?;
            if !isdig(c) {
                return None;
            }
            y = y * 10 + i64::from(c - b'0');
        }
        (y, t.get(4..)?)
    } else {
        return None;
    };
    let mo = two(rest, 0)?;
    let dy = two(rest, 2)?;
    let hh = two(rest, 4)?;
    let mi = two(rest, 6)?;
    let ss = two(rest, 8)?;
    let y2 = year - if mo <= 2 { 1 } else { 0 };
    let era = floor_div(y2, 400);
    let yoe = y2 - era * 400;
    let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + dy - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hh * 3600 + mi * 60 + ss)
}

/// 走 WIN_CERTIFICATE 表，取出 PKCS#7 blob（`ctype == 0x0002`）。
///
/// 返回 `(blobs, walk_ok, total_size)`；`blobs` 里是**文件绝对**的 `(偏移, 长度)`。
/// 证书目录项是**文件偏移**不是 RVA（这一点与本布局其它块不同，容易搞错）。
///
/// 与 [`feats`] 分开暴露，是为了让 964..1220 的字节直方图用**同一次**走查结果 ——
/// 两处各走一遍，正是「同一张表被两种口径读」的来源。
pub fn collect_blobs(d: &[u8], off: u32, size: u32) -> (Vec<(usize, usize)>, bool, u32) {
    collect(d, off, size)
}

fn collect(d: &[u8], off: u32, size: u32) -> (Vec<(usize, usize)>, bool, u32) {
    let mut blobs: Vec<(usize, usize)> = Vec::new();
    if off == 0 || size == 0 {
        return (blobs, false, 0);
    }
    let (o, s) = (off as usize, size as usize);
    let Some(abs_end) = o.checked_add(s) else { return (blobs, false, 0) };
    if abs_end > d.len() {
        return (blobs, false, 0);
    }
    let mut walk_ok = true;
    let mut pos = o;
    while pos + 8 <= abs_end && blobs.len() < SIG_MAX_BLOBS {
        let wlen = u32le(d, pos) as usize;
        let ctype = u16le(d, pos + 6) as u16;
        if wlen < 8 || pos + wlen > abs_end {
            walk_ok = false;
            break;
        }
        if ctype == 0x0002 {
            let bl = wlen.min(SIG_BLOB_CAP);
            let start = pos + 8;
            // 定制 2：C 版按 `bl - 8` 读，可能越过证书表尾与文件尾；这里夹一道。
            let end = start.saturating_add(bl - 8).min(abs_end).min(d.len());
            blobs.push((start, end.saturating_sub(start)));
        }
        pos += wlen;
    }
    if pos != abs_end {
        walk_ok = false;
    }
    (blobs, walk_ok, size)
}

/// 抽出 940..964 这 24 列。`now == None` 表示没有可信参考时刻（`feats[12]/[13]` 输出 0）。
pub fn feats(d: &[u8], cert_off: u32, cert_size: u32, now: Option<i64>) -> [f64; N_DIMS] {
    let mut f = [0.0f64; N_DIMS];
    let (blobs, walk_ok, total_size) = collect(d, cert_off, cert_size);
    if blobs.is_empty() {
        return f;
    }
    f[0] = 1.0;
    f[1] = blobs.len() as f64 / 8.0;
    f[22] = f64::from(total_size.min(65_536)) / 65_536.0;
    f[23] = if walk_ok { 1.0 } else { 0.0 };
    let mut parse_ok = walk_ok;

    let mut cert_count = 0i64;
    let mut signer_count = 0i64;
    let mut selfsigned = 0i64;
    let mut vendor_hits = 0i64;
    let mut serial_len = 0i64;
    let mut chain_links = 0i64;
    let mut nb_min = 0i64;
    let mut na_max = 0i64;
    let mut span_max = 0i64;
    let mut tseen = false;
    let mut valid_count = 0i64;
    let mut have_time = 0i64;
    let mut sha256 = false;
    let mut sha1 = false;
    let mut ecdsa = false;
    let mut ms_ts = false;
    let mut rfc3161 = false;
    let mut subj_cns: Vec<Span> = Vec::new();
    let mut issuer_cns: Vec<Span> = Vec::new();

    for &(boff, blen) in &blobs {
        let Some(blob) = d.get(boff..boff + blen) else { continue };
        let bl = blob.len();

        let Some(top) = tlv(blob, 0, bl) else { parse_ok = false; continue };
        if top.tag != 0x30 {
            parse_ok = false;
            continue;
        }
        let kids1 = children(blob, top.coff, top.coff + top.clen);
        parse_ok &= kids1.ok;
        if kids1.k.is_empty() {
            parse_ok = false;
            continue;
        }
        if !span_eq(&kids1.k[0], blob, OID_SIGNED_DATA) {
            parse_ok = false;
            continue;
        }
        let Some(sd) = kids1.k.iter().find(|t| t.tag == 0xA0) else {
            parse_ok = false;
            continue;
        };
        let mut skids = children(blob, sd.coff, sd.coff + sd.clen);
        parse_ok &= skids.ok;
        // CMS 标准嵌套：`A0` 里只有一个 `30`，字段在内层。只剥一层（与 C 版同）。
        if skids.k.len() == 1 && skids.k[0].tag == 0x30 {
            let inner = children(blob, skids.k[0].coff, skids.k[0].coff + skids.k[0].clen);
            parse_ok &= inner.ok;
            skids = inner;
        }
        let certs_idx = skids.k.iter().position(|t| t.tag == 0xA0);
        // 取**最后一个**满足条件的 `31`（C 版循环不 break），不是第一个。
        let mut sinfo_idx: Option<usize> = None;
        for (idx, t) in skids.k.iter().enumerate().skip(2) {
            if t.tag == 0x31 && (certs_idx.is_none() || Some(idx) > certs_idx) {
                sinfo_idx = Some(idx);
            }
        }

        // 第一趟：SignerInfo SET 的子元素里若直接出现 countersig OID 就记 ms_ts。
        // 结构上几乎不会命中（子元素是 SEQ 不是 OID），但 C 版写了，照抄以免漏一列。
        if let Some(si) = sinfo_idx {
            let sch = children(blob, skids.k[si].coff, skids.k[si].coff + skids.k[si].clen);
            parse_ok &= sch.ok;
            for t in &sch.k {
                if span_eq(t, blob, OID_COUNTERSIG) {
                    ms_ts = true;
                }
            }
        }

        // 证书集合
        if let Some(ci) = certs_idx {
            let mut cinfo_iss: Vec<Span> = Vec::new();
            let mut cinfo_sub: Vec<Span> = Vec::new();
            let ckids = children(blob, skids.k[ci].coff, skids.k[ci].coff + skids.k[ci].clen);
            parse_ok &= ckids.ok;
            for ct in &ckids.k {
                let (ctag, cco, cle) = (ct.tag, ct.coff, ct.clen);
                if cco + cle > bl || ctag != 0x30 {
                    parse_ok = false;
                    continue;
                }
                let tkids = children(blob, cco, cco + cle);
                parse_ok &= tkids.ok;
                if tkids.k.is_empty() {
                    continue;
                }
                let tbs = tkids.k[0];
                let tbkids = children(blob, tbs.coff, tbs.coff + tbs.clen);
                parse_ok &= tbkids.ok;
                cert_count += 1;

                let mut iss_cns: Vec<Span> = Vec::new();
                let mut sub_cns: Vec<Span> = Vec::new();
                let mut names: Vec<Span> = Vec::new();
                let mut vkids: Option<Kids> = None;
                let mut seen_serial = false;
                for kt in &tbkids.k {
                    let (ktag, kco, kle) = (kt.tag, kt.coff, kt.clen);
                    if ktag == 0xA0 {
                        continue;
                    }
                    if ktag == 0x02 && !seen_serial {
                        serial_len = serial_len.max(kle as i64);
                        seen_serial = true;
                        continue;
                    }
                    let kids2 = children(blob, kco, kco + kle);
                    parse_ok &= kids2.ok;
                    if ktag == 0x30
                        && kids2.k.len() == 2
                        && matches!(kids2.k[0].tag, 0x17 | 0x18)
                        && matches!(kids2.k[1].tag, 0x17 | 0x18)
                    {
                        vkids = Some(kids2);
                        continue;
                    }
                    if ktag == 0x30 && !kids2.k.is_empty() {
                        let allset = kids2.k.iter().all(|t| t.tag == 0x31);
                        if allset && names.len() < SIG_NAMES_CAP {
                            names.push(Span { off: kco, len: kle });
                        }
                    }
                }
                if let Some(n0) = names.first() {
                    name_cns(blob, boff, n0.off, n0.off + n0.len, &mut iss_cns);
                }
                if let Some(n1) = names.get(1) {
                    name_cns(blob, boff, n1.off, n1.off + n1.len, &mut sub_cns);
                }
                for s in &iss_cns {
                    if issuer_cns.len() < SIG_CN_CAP {
                        issuer_cns.push(*s);
                    }
                }
                for s in &sub_cns {
                    if subj_cns.len() < SIG_CN_CAP {
                        subj_cns.push(*s);
                    }
                }

                // 自签：比对**第一个** issuer CN 与**第一个** subject CN，两侧都做小写。
                //
                // 只比第一对，不比全部 CN 的组合 —— 这是 C 版的口径（`iss/v[0]` 对 `sub/v[0]`），
                // 换成"任意一对相等"会让多 CN 证书的这列整体上移。
                if let (Some(a), Some(b2)) = (iss_cns.first(), sub_cns.first()) {
                    if a.len == b2.len {
                        let x = d.get(a.off..a.off + a.len).unwrap_or(&[]);
                        let y = d.get(b2.off..b2.off + b2.len).unwrap_or(&[]);
                        if x.len() == y.len()
                            && x.iter().zip(y).all(|(p, q)| latin1_lower(*p) == latin1_lower(*q))
                        {
                            selfsigned += 1;
                        }
                    }
                }

                for s in &sub_cns {
                    let bytes = d.get(s.off..s.off + s.len).unwrap_or(&[]);
                    for w in COMPANY_WHITELIST {
                        if contains_ci(bytes, w) {
                            vendor_hits += 1;
                            break;
                        }
                    }
                }

                // 只有恰好两个名字序列的证书才进链长统计（C 版 `nnames == 2`）。
                if names.len() == 2 && cinfo_iss.len() < SIG_CINFO_CAP {
                    cinfo_iss.push(iss_cns.first().copied().unwrap_or_default());
                    cinfo_sub.push(sub_cns.first().copied().unwrap_or_default());
                }

                if let Some(v) = &vkids {
                    if v.k.len() == 2 {
                        let e0 = time_epoch(blob, v.k[0].coff, v.k[0].clen);
                        let e1 = time_epoch(blob, v.k[1].coff, v.k[1].clen);
                        if let (Some(nbv), Some(nav)) = (e0, e1) {
                            have_time += 1;
                            if let Some(t) = now {
                                if nbv <= t && t <= nav {
                                    valid_count += 1;
                                }
                            }
                            if !tseen {
                                nb_min = nbv;
                                na_max = nav;
                                tseen = true;
                            } else {
                                nb_min = nb_min.min(nbv);
                                na_max = na_max.max(nav);
                            }
                            span_max = span_max.max(floor_div(nav - nbv, 86_400));
                        }
                    }
                }
            }

            // 链长：i 的 issuer == j 的 subject（i≠j）计一条。
            for i in 0..cinfo_iss.len() {
                if cinfo_iss[i].len == 0 {
                    continue;
                }
                for j in 0..cinfo_sub.len() {
                    if i == j || cinfo_iss[i].len != cinfo_sub[j].len {
                        continue;
                    }
                    let x = d
                        .get(cinfo_iss[i].off..cinfo_iss[i].off + cinfo_iss[i].len)
                        .unwrap_or(&[]);
                    let y = d
                        .get(cinfo_sub[j].off..cinfo_sub[j].off + cinfo_sub[j].len)
                        .unwrap_or(&[]);
                    if x.len() == y.len() && x == y {
                        chain_links += 1;
                    }
                }
            }
        }

        // 签名者信息
        if let Some(si) = sinfo_idx {
            let sch = children(blob, skids.k[si].coff, skids.k[si].coff + skids.k[si].clen);
            for t in &sch.k {
                if t.tag != 0x30 {
                    continue;
                }
                let sg = children(blob, t.coff, t.coff + t.clen);
                signer_count += 1;

                // 未签名属性 A1：时间戳（counter-signature / RFC3161 / MS-TS 三种 OID）
                if let Some(a1) = sg.k.iter().find(|x| x.tag == 0xA1) {
                    let ua = children(blob, a1.coff, a1.coff + a1.clen);
                    for u in &ua.k {
                        let u1 = children(blob, u.coff, u.coff + u.clen);
                        if let Some(f0) = u1.k.first() {
                            if span_eq(f0, blob, OID_COUNTERSIG) {
                                ms_ts = true;
                            }
                            if span_eq(f0, blob, OID_RFC3161) {
                                rfc3161 = true;
                            }
                            if span_eq(f0, blob, OID_MS_TS) {
                                ms_ts = true;
                            }
                        }
                    }
                }

                // 签名算法 = OCTET STRING 前一个 SEQ 里的第一个 OID
                if let Some(oi) = sg.k.iter().position(|x| x.tag == 0x04) {
                    if oi > 0 {
                        let prev = sg.k[oi - 1];
                        let inner = children(blob, prev.coff, prev.coff + prev.clen);
                        let (oo, ol) = match inner.k.first() {
                            Some(f0) => (f0.coff, f0.clen),
                            None => (prev.coff, prev.clen),
                        };
                        let oid = blob.get(oo..oo + ol).unwrap_or(&[]);
                        if oid == OID_SHA256RSA {
                            sha256 = true;
                        } else if oid == OID_SHA1RSA {
                            sha1 = true;
                        } else if oid == OID_ECDSA_SHA2 || oid == OID_ECDSA_SHA1 {
                            ecdsa = true;
                        }
                    }
                }

                // digestAlgorithm：只认 `sg[2]`
                if sg.k.len() >= 3 && sg.k[2].tag == 0x30 {
                    let dch = children(blob, sg.k[2].coff, sg.k[2].coff + sg.k[2].clen);
                    if let Some(f0) = dch.k.first() {
                        let oid = blob.get(f0.coff..f0.coff + f0.clen).unwrap_or(&[]);
                        if oid == OID_SHA256RSA || oid == OID_ECDSA_SHA2 {
                            sha256 = true;
                        }
                    }
                }
            }
        }
    }

    f[2] = cert_count as f64 / 16.0;
    f[3] = signer_count as f64 / 8.0;
    f[4] = if ms_ts { 1.0 } else { 0.0 };
    f[5] = if sha256 { 1.0 } else { 0.0 };
    f[6] = if sha1 { 1.0 } else { 0.0 };
    f[7] = if ecdsa { 1.0 } else { 0.0 };
    f[8] = selfsigned as f64 / 4.0;
    f[9] = if vendor_hits > 0 { 1.0 } else { 0.0 };
    f[10] = vendor_hits as f64 / 4.0;
    f[11] = chain_links as f64 / 8.0;
    if now.is_some() {
        f[12] = if cert_count > 0 && have_time == cert_count && valid_count == cert_count {
            1.0
        } else {
            0.0
        };
        f[13] = if have_time - valid_count > 0 { 1.0 } else { 0.0 };
    }
    f[14] = if tseen && floor_div(nb_min, 31_536_000) + 1970 >= 2015 {
        1.0
    } else {
        0.0
    };
    f[15] = (span_max as f64 / 3650.0).min(1.0);

    // CN 熵：`b'\x00'.join(subj_cns)[:65536]` 的香农熵，上限 8 bit。
    if !subj_cns.is_empty() {
        let mut joined: Vec<u8> = Vec::new();
        for (i, s) in subj_cns.iter().enumerate() {
            let bytes = d.get(s.off..s.off + s.len).unwrap_or(&[]);
            let room = SIG_CN_BUF - joined.len();
            joined.extend_from_slice(&bytes[..bytes.len().min(room)]);
            if i + 1 < subj_cns.len() && joined.len() < SIG_CN_BUF {
                joined.push(0);
            }
        }
        if !joined.is_empty() {
            f[16] = entropy(&joined).min(8.0) / 8.0;
        }
    }
    f[17] = serial_len.min(16) as f64 / 16.0;
    f[18] = if ms_ts { 1.0 } else { 0.0 };
    f[19] = if rfc3161 { 1.0 } else { 0.0 };
    f[20] = if subj_cns.is_empty() { 0.0 } else { 1.0 };
    f[21] = if issuer_cns.is_empty() { 0.0 } else { 1.0 };
    if !parse_ok {
        f[23] = 0.0;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 拼一个 DER 定长 TLV（长度 < 128 时用短形式）。
    fn tlv_of(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if body.len() < 0x80 {
            v.push(body.len() as u8);
        } else {
            v.push(0x81);
            v.push(body.len() as u8);
        }
        v.extend_from_slice(body);
        v
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.concat();
        tlv_of(0x30, &body)
    }

    #[test]
    fn a_short_form_tlv_lands_exactly_where_it_says() {
        let b = [0x30u8, 0x03, 0x01, 0x02, 0x03, 0xFF];
        let t = tlv(&b, 0, 5).expect("短形式必须能读");
        assert_eq!(t.tag, 0x30);
        assert_eq!((t.coff, t.clen, t.next), (2, 3, 5));
        assert!(tlv(&b, 0, 4).is_none(), "内容越过上界必须失败");
    }

    #[test]
    fn a_zero_length_long_form_is_length_zero_not_an_error() {
        // 0x80 是 BER 的不定长起手式；Python _der_tlv 把它当 ln=0，C 版照抄。
        let b = [0x05u8, 0x80, 0x00];
        let t = tlv(&b, 0, 3).expect("0x80 必须读成 ln=0");
        assert_eq!((t.coff, t.clen, t.next), (2, 0, 2));
    }

    #[test]
    fn a_four_byte_length_beyond_24_bits_is_refused() {
        // 0x84 + 0x01000000 > 0xFFFFFF ⇒ 失败
        let b = [0x30u8, 0x84, 0x01, 0x00, 0x00, 0x00];
        assert!(tlv(&b, 0, 6).is_none());
        // 0x85 以上直接失败
        let c = [0x30u8, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert!(tlv(&c, 0, 7).is_none());
    }

    #[test]
    fn children_stops_and_reports_when_the_cap_is_hit() {
        // 造 300 个空 SEQUENCE —— 超过 SIG_KIDS_CAP。
        let many: Vec<u8> = (0..300).flat_map(|_| vec![0x30u8, 0x00]).collect();
        let k = children(&many, 0, many.len());
        assert_eq!(k.k.len(), SIG_KIDS_CAP);
        assert!(!k.ok, "超容量必须置 ok=false（会影响 feats[23]）");
    }

    #[test]
    fn utc_time_and_generalized_time_agree_on_the_epoch() {
        // 2021-03-04 05:06:07Z
        let utc = b"210304050607Z";
        let gen = b"20210304050607Z";
        let a = time_epoch(utc, 0, 13).expect("UTCTime 要能读");
        let b = time_epoch(gen, 0, 15).expect("GeneralizedTime 要能读");
        assert_eq!(a, b);
        assert_eq!(a, 1_614_834_367, "独立算出的 epoch 秒");
    }

    #[test]
    fn a_missing_trailing_z_is_not_a_time() {
        assert!(time_epoch(b"210304050607X", 0, 13).is_none());
        assert!(time_epoch(b"21030405060", 0, 11).is_none());
        assert!(time_epoch(b"2A0304050607Z", 0, 13).is_none(), "非数字必须拒");
    }

    #[test]
    fn floor_division_goes_toward_negative_infinity() {
        assert_eq!(floor_div(7, 2), 3);
        assert_eq!(floor_div(-7, 2), -4);
        assert_eq!(floor_div(7, -2), -4);
        assert_eq!(floor_div(-7, -2), 3);
    }

    #[test]
    fn a_name_yields_its_cn_and_only_its_cn() {
        // Name = SEQ { SET { SEQ { OID 2.5.4.3, UTF8String "ACME" } } }
        let cn = seq(&[tlv_of(0x06, OID_CN), tlv_of(0x0C, b"ACME")]);
        let rdn = tlv_of(0x31, &cn);
        let name = seq(&[rdn]);
        let mut out = Vec::new();
        // 调用方传的是 **内容** 边界（`Span::off/len` 来自 TLV 的 coff/clen），
        // 所以这里从 2 开始 —— 传 0 会把 tag 字节当子元素。
        name_cns(&name, 0, 2, name.len(), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(
            &name[out[0].off..out[0].off + out[0].len],
            b"ACME",
            "CN 值的偏移必须落在 blob 内部"
        );
    }

    #[test]
    fn a_name_without_cn_yields_nothing() {
        // 只放 O= 的 RDN（OID 2.5.4.10）
        let ou = seq(&[tlv_of(0x06, &[0x55, 0x04, 0x0A]), tlv_of(0x0C, b"ACME")]);
        let name = seq(&[tlv_of(0x31, &ou)]);
        let mut out = Vec::new();
        name_cns(&name, 0, 2, name.len(), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn an_unsigned_pe_gets_twenty_four_zeros() {
        // 证书目录项为 0 ⇒ 整块恒 0（这是最常见的情形，必须确定）。
        let f = feats(&[0u8; 512], 0, 0, Some(1_700_000_000));
        assert!(f.iter().all(|&v| v == 0.0), "无签名时 24 列必须全 0");
    }

    #[test]
    fn a_certificate_table_that_runs_past_the_file_is_refused() {
        // 目录项声称从 0x100 开始 0x1000 字节，但文件只有 0x200 字节。
        let d = vec![0u8; 0x200];
        let f = feats(&d, 0x100, 0x1000, None);
        assert!(f.iter().all(|&v| v == 0.0), "越界目录项必须整块归零，不许读越界");
    }

    #[test]
    fn an_empty_walk_reports_walk_ok_and_nothing_else() {
        // 一条 ctype!=2 的 WIN_CERTIFICATE：表走得通但没有 PKCS#7 blob。
        let mut d = vec![0u8; 0x40];
        d[0x10..0x14].copy_from_slice(&8u32.to_le_bytes());
        d[0x16..0x18].copy_from_slice(&0x0001u16.to_le_bytes());
        let f = feats(&d, 0x10, 8, None);
        assert!(f.iter().all(|&v| v == 0.0), "没有 PKCS#7 blob 时整块 0（含 feats[22]/[23]）");
    }

    #[test]
    fn the_clock_two_columns_are_zero_without_a_reference_instant() {
        // 造一个真实结构的签名：证书表 0x40 起，一条 PKCS#7 blob。
        // notAfter 用 "22" 而不是 "49"：UTCTime 的两位年份 **49 表示 2049**，
        // 写成 491231235959Z 会让证书到 2049 年才过期，测不出"已过期"那一支。
        let p7 = signed_data_with_one_cert(b"210101000000Z", b"220101000000Z");
        let wlen = p7.len() + 8;
        let mut d = vec![0u8; 0x40 + wlen];
        let base = 0x40usize;
        d[base..base + 4].copy_from_slice(&(wlen as u32).to_le_bytes());
        d[base + 6..base + 8].copy_from_slice(&0x0002u16.to_le_bytes());
        d[base + 8..base + wlen].copy_from_slice(&p7);
        let size = wlen as u32;

        let none = feats(&d, base as u32, size, None);
        assert_eq!(none[0], 1.0, "应认出一条 blob");
        assert_eq!(none[2], 1.0 / 16.0, "应解出一张证书");
        assert_eq!(none[3], 1.0 / 8.0, "应解出一条 SignerInfo");
        assert_eq!(none[20], 1.0, "应有 subject CN");
        assert_eq!(none[21], 1.0, "应有 issuer CN");
        assert_eq!(none[12], 0.0, "无参考时刻不得宣称全部有效");
        assert_eq!(none[13], 0.0, "无参考时刻也不得宣称已过期");
        assert_eq!(none[14], 1.0, "notBefore=2021 已过 2015 阈值，且这列不看时钟");
        assert_eq!(none[23], 1.0, "结构完整，walk && parse 都该是 1");

        // 2021-06-01 落在有效期中间 ⇒ 12=1、13=0
        let mid = 1_622_505_600i64;
        let some = feats(&d, base as u32, size, Some(mid));
        assert_eq!(some[12], 1.0, "全部证书有效");
        assert_eq!(some[13], 0.0);

        // 2022-06-01 之后全部过期 ⇒ 12=0、13=1
        let after = 1_654_041_600i64;
        let late = feats(&d, base as u32, size, Some(after));
        assert_eq!(late[12], 0.0);
        assert_eq!(late[13], 1.0);
    }

    /// 造一个最小的 `ContentInfo ::= SEQ { OID signedData, A0 { SignedData } }`，
    /// 其中 SignedData 带一张证书与一条 SignerInfo。
    fn signed_data_with_one_cert(nb: &[u8], na: &[u8]) -> Vec<u8> {
        let cn = seq(&[tlv_of(0x06, OID_CN), tlv_of(0x0C, b"ACME")]);
        let name = seq(&[tlv_of(0x31, &cn)]);
        let validity = seq(&[tlv_of(0x17, nb), tlv_of(0x17, na)]);
        let serial = tlv_of(0x02, &[0x01, 0x02, 0x03, 0x04]);
        let tbs = seq(&[serial, name.clone(), validity, name.clone()]);
        let cert = seq(&[tbs, seq(&[tlv_of(0x06, OID_SHA256RSA)])]);
        let certs = tlv_of(0xA0, &cert);

        let sig_alg = seq(&[tlv_of(0x06, OID_SHA256RSA)]);
        let digest_alg = seq(&[tlv_of(0x06, OID_SHA256RSA)]);
        let signer = seq(&[tlv_of(0x02, &[0x01]), seq(&[name]), digest_alg, sig_alg]);

        let sd = seq(&[
            tlv_of(0x02, &[0x01]),
            tlv_of(0x31, &[]),
            seq(&[tlv_of(0x06, OID_SIGNED_DATA)]),
            certs,
            tlv_of(0x31, &signer),
        ]);
        seq(&[tlv_of(0x06, OID_SIGNED_DATA), tlv_of(0xA0, &sd)])
    }
}
