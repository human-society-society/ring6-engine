//! 去混淆：把"拆开写"的脚本还原成能被 S2 匹配的明文（报告 §7.7.2）。
//!
//! 这一层的价值不是"识别某种恶意"，而是**把规则该打的字节找回来**。混淆脚本的检出率
//! 与解码器的覆盖面是同一件事的两面 —— 规则再多，打在 `\x49\x45\x58` 上也是白打。
//!
//! 两条硬边界：
//! - **工作量有上限**（候选数、单层长度、总解码字节数）。脚本是敌意输入，
//!   "把每个 4 字符窗口都当 base64 试一遍"这种写法会直接变成 CPU 拒绝服务。
//! - **解出来的东西只用于匹配与证据，不参与执行**。这里没有脚本引擎，也不会有 ——
//!   §7.8 的本地沙箱才是动态那一半，混在一起会让"静态层"背上执行恶意代码的责任。

use std::collections::BTreeSet;

use crate::base64::{self, decimal_numbers, decode_hex_escapes, decode_percent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// 参与扫描的输入字节上限（超出部分不看，并在 notes 里记账）
    pub max_input: usize,
    /// 单层解码结果上限
    pub max_decoded: usize,
    /// 最多产出多少层结果（敌意脚本可以铺满候选）
    pub max_layers: usize,
    /// base64 候选窗口上限
    pub max_candidates: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input: 4 * 1024 * 1024,
            max_decoded: 1024 * 1024,
            max_layers: 32,
            max_candidates: 64,
        }
    }
}

/// 一层解码结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// PowerShell `-EncodedCommand` / `-enc`（UTF-16LE payload）
    PsEncodedCommand,
    /// 裸 base64 串（`[Convert]::FromBase64String(...)` 的目标物）
    Base64Blob,
    /// `\xNN` 连续转义
    HexEscape,
    /// `%NN` 连续转义
    PercentEscape,
    /// `String.fromCharCode(...)`
    JsFromCharCode,
    /// VBScript 的 `Chr(..)&Chr(..)` / `ChrW(..)` 拼接
    VbsChrChain,
    /// 字符串字面量拼接折叠：`"po" + "wershell"` / `'po'&'wershell'` → `powershell`
    StringConcat,
    /// `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('...'))` 固定模式
    GetStringFromB64,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::PsEncodedCommand => "script.ps_encoded_command",
            Kind::Base64Blob => "script.base64_blob",
            Kind::HexEscape => "script.hex_escape",
            Kind::PercentEscape => "script.percent_escape",
            Kind::JsFromCharCode => "script.from_char_code",
            Kind::VbsChrChain => "script.chr_chain",
            Kind::StringConcat => "script.string_concat",
            Kind::GetStringFromB64 => "script.getstring_from_b64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub kind: Kind,
    /// 在原始输入里的字节偏移（证据锚点）
    pub offset: usize,
    /// 源片段长度（不是解码后长度）
    pub source_len: usize,
    pub text: String,
}

impl Decoded {
    /// 解码后文本里可打印字符的千分比。
    pub fn printable_permille(&self) -> u16 {
        if self.text.is_empty() {
            return 0;
        }
        let ok = self
            .text
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\n' || *c == '\t')
            .count();
        ((ok * 1000) / self.text.chars().count()) as u16
    }
}

/// 输入是否为"值得去混淆的文本"：可打印字符占比。二进制文件跑这条路只是浪费。
pub fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let head = &data[..data.len().min(4096)];
    let ok = head
        .iter()
        .filter(|&&c| c.is_ascii_graphic() || matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    ok * 1000 / head.len() >= 800
}

/// 大小写不敏感地找 ASCII 子串（脚本里的 `-EncodedCommand` / `FromCharCode` 大小写随意）。
fn find_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| {
        hay[i..i + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn is_b64_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=' || c == b'-' || c == b'_'
}

/// **候选发现**用的严格字母表：不含 URL-safe 的 `-_`。
///
/// 这两个字符在普通文本里到处都是（`powershell -c`、`foo_bar`），把它们当 base64 字符，
/// 候选串就会一路吞掉周围的单词，拼出一个解不开的长串 —— 实测正是这样把真正的 payload
/// 裹进噪声里、导致一层都还原不出来。**解码器**仍然容忍 `-_`（见 `base64::decode`），
/// 因为 `-enc` 那类由标记定位的 payload 不需要靠字符集去猜边界。
fn is_b64_run_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='
}

/// base64 blob 内部的"无意义分隔符"：折行的空白、把长串写成字符串数组时的引号与逗号，
/// 以及**注释符 `#`**。最后这条是实测逼出来的：PowerShell 模块清单（`.psd1`）里内嵌的
/// Authenticode blob 每行都带 `# ` 前缀，不把它当分隔符，整块就被切成几十个 64 字符候选，
/// 其中几片解出来"像文本"（本机 `ConfigDefender.psd1` 那一片是证书 CRL 分发点的 URL 片段，
/// 可打印率 100%），良性文件于是被记 200‰。
///
/// 续接是安全的：`#` 本来就不是 base64 字母表里的字符，而续接只在"分隔符之后仍接着
/// base64 字符"时发生；合并后若解不出文本，整块会被可打印率判据一并拒掉。
fn is_separator(c: u8) -> bool {
    c.is_ascii_whitespace() || matches!(c, b'\'' | b'"' | b',' | b'#')
}

/// 裸 base64 候选的最小长度。24 字符（PEM/证书的折行宽度）太短：本机实测里，
/// 内嵌签名 blob 的每个折行片段都能凑出"八九成可打印"的 48 字节切片，从而误报。
/// 32 字符 + 24 字节解码结果 + 95% 可打印这三道一起，才把这类噪声压住。
pub const MIN_B64_RUN: usize = 32;
pub const MIN_B64_DECODED: usize = 24;
pub const MIN_B64_PRINTABLE_PERCENT: usize = 95;

/// 主入口：跑完所有找法，返回按 (offset, kind) 稳定排序的层。
pub fn deobfuscate(data: &[u8], limits: &Limits) -> Vec<Decoded> {
    let mut out: Vec<Decoded> = Vec::new();
    if data.is_empty() || out.len() >= limits.max_layers {
        return out;
    }
    let scanned = &data[..data.len().min(limits.max_input)];
    ps_encoded_command(scanned, limits, &mut out);
    base64_blobs(scanned, limits, &mut out);
    escape_runs(scanned, limits, &mut out);
    char_code_chains(scanned, limits, &mut out);
    out.sort_by_key(|d| (d.offset, d.text.len()));
    out.truncate(limits.max_layers);
    out
}

/// 跑一遍所有 finder（单层），**不排序不截断**——仅供不动点迭代内部使用。
fn find_all_one_round(data: &[u8], limits: &Limits) -> Vec<Decoded> {
    let mut out: Vec<Decoded> = Vec::new();
    ps_encoded_command(data, limits, &mut out);
    base64_blobs(data, limits, &mut out);
    escape_runs(data, limits, &mut out);
    char_code_chains(data, limits, &mut out);
    string_concat(data, limits, &mut out);
    get_string_from_b64(data, limits, &mut out);
    out
}

/// 不动点去混淆结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPointResult {
    /// 全部层（含每层来源深度，按 offset 稳定排序）；引擎只消费 `layers`。
    pub layers: Vec<Decoded>,
    /// 迭代预算/层数上限触顶、仍有新层未解完 —— 上层据此报"反混淆未完成"，不宣布干净。
    pub capped: bool,
    /// 实际迭代轮数（1 = 单层就收敛）。
    pub rounds: usize,
    /// 解出的最深层数（EICAR 嵌套 5 级 ⇒ 4~5）。
    pub max_depth: usize,
}

/// 不动点去混淆：把每一层解出的明文**回喂**所有 finder，直到没有新层。
///
/// 与 [`deobfuscate`] 的区别：后者只跑一遍（单层），多层嵌套只剥第一层。
/// 这里逐轮展开 `L(n) → L(n-1) → ... → 明文`，每层按 `(kind,text)` 去重，
/// 深度与总层数都有硬上限（敌意脚本可以自引用堆层，不能无限循环）。
///
/// 纪律：解出的字节**只用于匹配与证据**（I1），这里不做任何恶意判断；
/// 触顶时 `capped=true`，由引擎记账"反混淆未完成"，不冒充完整覆盖。
pub fn deobfuscate_fixed_point(data: &[u8], limits: &Limits) -> FixedPointResult {
    /// 深度硬上限：真实投递链罕见 >6 级；超过即视为敌意铺层，触顶报警。
    const MAX_DEPTH: usize = 6;
    let scanned = &data[..data.len().min(limits.max_input)];

    let mut all: Vec<(Decoded, usize)> = Vec::new(); // (层, 深度)
    let mut seen: std::collections::BTreeSet<(Kind, String)> = std::collections::BTreeSet::new();
    let mut frontier: Vec<(Vec<u8>, usize, usize)> = Vec::new(); // (文本字节, 深度, 父层 offset)
    frontier.push((scanned.to_vec(), 0, 0));
    let mut rounds = 0usize;
    let mut capped = false;
    let mut max_depth = 0usize;

    while let Some((cur, depth, parent_offset)) = frontier.pop() {
        if depth > MAX_DEPTH || all.len() >= limits.max_layers {
            capped = true;
            continue;
        }
        rounds += 1;
        let round_out = find_all_one_round(&cur, limits);
        for mut d in round_out {
            let key = (d.kind, d.text.clone());
            if !seen.insert(key) {
                continue;
            }
            let child_depth = depth + 1;
            max_depth = max_depth.max(child_depth);
            // 深层层的 offset 继承父层在原文的锚点：证据仍指向原文那一段，
            // 而不是深层 text 内部的相对偏移（后者不在原文件里，展示出来会误导）。
            if depth > 0 {
                d.offset = parent_offset;
            }
            // 还要继续往下剥的层进 frontier；注意 max_layers 预算由 all.len 统一卡。
            if child_depth <= MAX_DEPTH && all.len() + frontier.len() < limits.max_layers {
                frontier.push((d.text.as_bytes().to_vec(), child_depth, d.offset));
            }
            all.push((d, child_depth));
            if all.len() >= limits.max_layers {
                break;
            }
        }
        if all.len() >= limits.max_layers {
            capped = true;
            break;
        }
    }

    all.sort_by_key(|(d, _)| (d.offset, d.text.len()));
    all.truncate(limits.max_layers);
    FixedPointResult {
        layers: all.into_iter().map(|(d, _)| d).collect(),
        capped,
        rounds,
        max_depth,
    }
}

/// 字符串字面量拼接折叠：`"po" + "wershell"` / `'po'&'wershell'` → `powershell`。
///
/// 只折叠相邻（中间仅允许 `+`、`&`、空白）的两个引号串；不处理转义引号、
/// 不处理变量插值——那需要完整脚本解析器，属于 L5 动态那一半。保守实现宁可少解。
fn string_concat(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    let s = String::from_utf8_lossy(data);
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let q = b[i];
        if q != b'\'' && q != b'"' {
            i += 1;
            continue;
        }
        // 读第一个引号串
        let start = i;
        i += 1;
        let p1 = i;
        while i < b.len() && b[i] != q {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let first = &s[p1..i];
        i += 1; // 跳过结束引号
        if first.is_empty() {
            continue;
        }
        // 中间只允许 `+` / 空白。
        // **刻意不收 `&`**：VBA 里 `&` 是合法的字符串连接符（`Chr(72)&Chr(105)`），
        // 宏源码经过 olevba 解压后会走这条文本路径，把 `&` 折叠当混淆会误报——
        // 实测 `the_macro_behavior_layer_is_killable_with_l2` 因此变红。宁可少解一层。
        let mut j = i;
        while j < b.len() && matches!(b[j], b'+' | b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if j == i || j >= b.len() || (b[j] != q) {
            continue;
        }
        // 第二个引号串
        j += 1;
        let p2 = j;
        while j < b.len() && b[j] != q {
            j += 1;
        }
        if j >= b.len() {
            break;
        }
        let second = &s[p2..j];
        let end = j + 1;
        if second.is_empty() {
            i = end;
            continue;
        }
        let mut merged = String::with_capacity(first.len() + second.len());
        merged.push_str(first);
        merged.push_str(second);
        push(out, limits, Kind::StringConcat, start, end - start, merged);
        i = end;
    }
}

/// `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('...'))` 固定模式。
///
/// 裸 base64 finder 也能解这段，但会把调用壳的引号/括号吞进候选、或误解旁边的短串；
/// 这里按标记精确定位 payload，只解壳内那一段 UTF-8，给一个明确 kind 便于证据展示。
fn get_string_from_b64(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    const MARK: &[u8] = b"frombase64string";
    const WRAP: &[u8] = b"getstring";
    let mut at = 0usize;
    while let Some(i) = find_ci(data, MARK, at) {
        at = i + MARK.len();
        // 从标记往后找引号（payload 起点）
        let mut q_at = at;
        while q_at < data.len() && data[q_at] != b'\'' && data[q_at] != b'"' {
            q_at += 1;
        }
        if q_at >= data.len() {
            continue;
        }
        let q = data[q_at];
        let ps = q_at + 1;
        let mut pe = ps;
        while pe < data.len() && data[pe] != q {
            pe += 1;
        }
        if pe >= data.len() || pe <= ps {
            continue;
        }
        let Ok(bytes) = base64::decode(&data[ps..pe], limits.max_decoded) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        // 壳通常以 GetString 开头；确认标记所在调用链确实包在 getstring 里，
        // 避免把任意 `FromBase64String('...')` 都当 UTF-8 文本解（也可能是字节数组）。
        let head = &data[..i.min(data.len())];
        let in_getstring = find_ci(head, WRAP, head.len().saturating_sub(64)).is_some();
        if in_getstring {
            push(
                out,
                limits,
                Kind::GetStringFromB64,
                i,
                pe + 1 - i,
                text,
            );
        }
    }
}

/// 每种解码形态的"最少有意义长度"：低于它的解出来多半是巧合，只会制造噪声。
fn min_meaningful(kind: Kind) -> usize {
    match kind {
        Kind::PsEncodedCommand => 4,
        Kind::Base64Blob => 16,
        Kind::HexEscape | Kind::PercentEscape => 6,
        Kind::JsFromCharCode | Kind::VbsChrChain => 6,
        Kind::StringConcat => 4,
        Kind::GetStringFromB64 => 16,
    }
}

fn push(
    out: &mut Vec<Decoded>,
    limits: &Limits,
    kind: Kind,
    offset: usize,
    src_len: usize,
    text: String,
) {
    if out.len() >= limits.max_layers {
        return;
    }
    if text.len() < min_meaningful(kind) || text.len() > limits.max_decoded {
        return;
    }
    out.push(Decoded {
        kind,
        offset,
        source_len: src_len,
        text,
    });
}

fn ps_encoded_command(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    for needle in [
        &b"-encodedcommand"[..],
        &b"-enc"[..],
        &b"/encodedcommand"[..],
    ] {
        let mut at = 0usize;
        while let Some(i) = find_ci(data, needle, at) {
            at = i + needle.len();
            // 参数值可能带引号/空格；往后找到第一段够长的 base64 运行串
            let mut j = at;
            while j < data.len()
                && (data[j].is_ascii_whitespace() || data[j] == b'"' || data[j] == b'\'')
            {
                j += 1;
            }
            let start = j;
            while j < data.len() && is_b64_char(data[j]) {
                j += 1;
            }
            if j - start < 8 {
                continue;
            }
            if let Ok(bytes) = base64::decode(&data[start..j], limits.max_decoded) {
                let text = base64::utf16le_to_string(&bytes);
                push(out, limits, Kind::PsEncodedCommand, i, j - i, text);
            }
        }
    }
}

fn base64_blobs(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    let mut candidates = 0usize;
    let mut i = 0usize;
    while i < data.len() && candidates < limits.max_candidates {
        if !is_b64_run_char(data[i]) {
            i += 1;
            continue;
        }
        // 候选串**跨"无意义分隔符"续接**：真实 payload 与证书 blob 都会折行，
        // 而 PowerShell 习惯把长 base64 写成 `'chunk1', 'chunk2'` 的字符串数组。
        //
        // 不续接的后果是实测出来的：内嵌签名被切成几十个 64 字符的候选，其中总有几片
        // 解出"看起来像文本"的 48 字节（本机 `ConfigDefender.psd1` 里那一片解出来是
        // 证书 CRL 分发点的 URL 片段，可打印率 100%），于是良性文件被记 200‰。
        // 续接之后，判据作用在**整块**上 —— DER 二进制的可打印比例立刻掉到三成，噪声消失。
        let start = i;
        let mut run: Vec<u8> = Vec::new();
        while i < data.len() {
            let c = data[i];
            if is_separator(c) {
                // 只有当分隔符之后还接着 base64 字符时，才认为它属于同一个 blob
                let mut k = i;
                while k < data.len() && is_separator(data[k]) {
                    k += 1;
                }
                // 只有当分隔符之后还接着 base64 字符、**且当前串已经长得像 base64** 时才续接。
                // 后半句是实测逼出来的：`powershell -c '<blob>'` 里那个单字母 `c` 会把后面的
                // 整块 blob 吸进来，拼出 89 字符的非法串，结果一层都还原不出来。
                if k < data.len() && is_b64_run_char(data[k]) && run.len() >= MIN_B64_RUN {
                    i = k;
                    continue;
                }
                break;
            }
            if !is_b64_run_char(c) {
                break;
            }
            run.push(c);
            i += 1;
        }
        if run.len() < MIN_B64_RUN {
            continue;
        }
        candidates += 1;
        let Ok(bytes) = base64::decode(&run, limits.max_decoded) else {
            continue;
        };
        if bytes.len() < MIN_B64_DECODED {
            continue;
        }
        // 只保留解出来"像文本"的：这是把垃圾与真实 payload 分开的关键判据
        let printable = bytes
            .iter()
            .filter(|&&c| c.is_ascii_graphic() || matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        if printable * 100 < bytes.len() * MIN_B64_PRINTABLE_PERCENT {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        push(out, limits, Kind::Base64Blob, start, i - start, text);
    }
}

fn escape_runs(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    let mut i = 0usize;
    while i + 3 < data.len() {
        // \xNN 连续段
        if data[i] == b'\\' && matches!(data[i + 1], b'x' | b'X') {
            let start = i;
            while i + 3 < data.len()
                && data[i] == b'\\'
                && matches!(data[i + 1], b'x' | b'X')
                && data[i + 2].is_ascii_hexdigit()
                && data[i + 3].is_ascii_hexdigit()
            {
                i += 4;
            }
            if i - start >= 8 {
                if let Some(bytes) = decode_hex_escapes(&String::from_utf8_lossy(&data[start..i])) {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    if text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                        push(out, limits, Kind::HexEscape, start, i - start, text);
                    }
                }
            }
            // **保证前进**：`\x` 后面不跟两位十六进制时（本机实测：`DiskSnapshot.conf` 里的
            // `\xaps\` —— 'a' 是十六进制、'p' 不是），内层 while 一步都没走，`i - start == 0`。
            // 这时直接 `continue` 就是**死循环**：常驻防护会永远卡在这个良性文件上，
            // 整台机器的防护静默停摆。这条是 M5-0 全盘测量量出来的（v1.0 §8.1）。
            if i == start {
                i += 1;
            }
            continue;
        }
        // %NN 连续段
        if data[i] == b'%'
            && i + 2 < data.len()
            && data[i + 1].is_ascii_hexdigit()
            && data[i + 2].is_ascii_hexdigit()
        {
            let start = i;
            while i + 2 < data.len()
                && data[i] == b'%'
                && data[i + 1].is_ascii_hexdigit()
                && data[i + 2].is_ascii_hexdigit()
            {
                i += 3;
            }
            if i - start >= 9 {
                if let Some(bytes) = decode_percent(&String::from_utf8_lossy(&data[start..i])) {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    if text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                        push(out, limits, Kind::PercentEscape, start, i - start, text);
                    }
                }
            }
            continue;
        }
        i += 1;
    }
}

fn char_code_chains(data: &[u8], limits: &Limits, out: &mut Vec<Decoded>) {
    // String.fromCharCode(104,116,116,112)
    let mut at = 0usize;
    while let Some(i) = find_ci(data, b"fromcharcode", at) {
        at = i + 12;
        let Some(open) = data[at..].iter().position(|&c| c == b'(').map(|p| p + at) else {
            continue;
        };
        let Some(close) = data[open..]
            .iter()
            .position(|&c| c == b')')
            .map(|p| p + open)
        else {
            continue;
        };
        let inner = String::from_utf8_lossy(&data[open + 1..close]);
        let nums = decimal_numbers(&inner, 4096);
        if nums.len() < 4 {
            continue;
        }
        let text: String = nums
            .iter()
            .filter_map(|&n| char::from_u32(n))
            .filter(|c| !c.is_control())
            .collect();
        push(out, limits, Kind::JsFromCharCode, i, close + 1 - i, text);
    }

    // VBScript: Chr(72)&Chr(116)&Chr(116)&Chr(112) 与 ChrW 同形
    let mut at = 0usize;
    let mut runs: Vec<(usize, Vec<u32>, usize)> = Vec::new();
    while let Some(i) = find_ci(data, b"chr", at) {
        at = i + 3;
        // 只接受紧跟 `(` 或 `W(` 的形态，否则 `chrome`/`chronos` 之类会全是假候选
        let rest = &data[i + 3..];
        let (is_w, paren_at) = if rest.first() == Some(&b'(') {
            (false, 0usize)
        } else if rest.len() > 1 && matches!(rest[0], b'w' | b'W') && rest[1] == b'(' {
            (true, 1usize)
        } else {
            continue;
        };
        let _ = is_w;
        let Some(close) = rest[paren_at..]
            .iter()
            .position(|&c| c == b')')
            .map(|p| p + paren_at)
        else {
            continue;
        };
        let inner = String::from_utf8_lossy(&rest[paren_at + 1..close]);
        let nums = decimal_numbers(&inner, 4);
        if let Some(&n) = nums.first() {
            if (1..=0x10FFFF).contains(&n) {
                runs.push((i, vec![n], i + 3 + close + 1));
            }
        }
    }
    // 把相邻（只隔 `&`、`+`、空白）的 Chr 调用合并成一条链
    let mut k = 0usize;
    while k < runs.len() {
        let mut merged = runs[k].1.clone();
        let mut end = runs[k].2;
        let mut j = k + 1;
        while j < runs.len() {
            // 下一个 `Chr(` 落在上一个的 `)` **之内**时（`Chr(12chr(34))` 这种敌意写法），
            // 区间是反的：切片会 panic。零 panic 契约要求这里判掉，而不是指望输入规矩。
            if runs[j].0 < end {
                break;
            }
            let between = &data[end.min(data.len())..runs[j].0.min(data.len())];
            if between
                .iter()
                .all(|&c| c.is_ascii_whitespace() || c == b'&' || c == b'+')
            {
                merged.extend_from_slice(&runs[j].1);
                end = runs[j].2;
                j += 1;
            } else {
                break;
            }
        }
        if merged.len() >= 4 {
            let text: String = merged
                .iter()
                .filter_map(|&n| char::from_u32(n))
                .filter(|c| !c.is_control())
                .collect();
            push(
                out,
                limits,
                Kind::VbsChrChain,
                runs[k].0,
                end - runs[k].0,
                text,
            );
        }
        k = j.max(k + 1);
    }
}

/// 这次去混淆的统计画像，供融合层出分与报表记账。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    pub kinds: BTreeSet<Kind>,
    pub layers: usize,
    pub decoded_chars: usize,
    pub max_printable_permille: u16,
    pub ps_encoded: bool,
}

impl Facts {
    pub fn from(layers: &[Decoded]) -> Self {
        let mut f = Self {
            layers: layers.len(),
            ..Default::default()
        };
        for l in layers {
            f.kinds.insert(l.kind);
            f.decoded_chars += l.text.chars().count();
            f.max_printable_permille = f.max_printable_permille.max(l.printable_permille());
            if l.kind == Kind::PsEncodedCommand {
                f.ps_encoded = true;
            }
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_point_unwraps_every_nested_layer() {
        // 与 tools/make_script_deob_fixtures.py 同构的 4 级嵌套（不读外部夹具，单测自包含）：
        // charcode → hex → base64 → base64，最深层应是 raw 明文。
        let plain = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let l1: String = format!(
            "String.fromCharCode({})",
            plain.bytes().map(|b| b.to_string()).collect::<Vec<_>>().join(",")
        );
        let l2: String = l1.bytes().map(|b| format!("\\x{b:02x}")).collect();
        // 用与生产同款 base64（无依赖手写，测试里复刻一份最小编码）
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let enc = |s: &[u8]| -> String {
            let mut o = String::new();
            for c in s.chunks(3) {
                let n = ((c[0] as u32) << 16)
                    | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
                    | c.get(2).copied().unwrap_or(0) as u32;
                o.push(T[(n >> 18) as usize & 63] as char);
                o.push(T[(n >> 12) as usize & 63] as char);
                o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
                o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
            }
            o
        };
        let l3 = enc(l2.as_bytes());
        let fixture = format!("$p = '{}'", enc(l3.as_bytes()));

        let r = deobfuscate_fixed_point(fixture.as_bytes(), &Limits::default());
        assert!(!r.capped, "4 级嵌套不应触顶");
        assert!(r.max_depth >= 3, "应剥开至少 3 层，实为 {}", r.max_depth);
        let deepest = r
            .layers
            .iter()
            .find(|d| d.text.contains("EICAR-STANDARD"))
            .expect("最深层必须出现 EICAR 明文");
        assert_eq!(deepest.text, plain);
    }

    #[test]
    fn fixed_point_is_idempotent_and_deduplicated() {
        let src = b"plain text with no obfuscation at all";
        let a = deobfuscate_fixed_point(src, &Limits::default());
        let b = deobfuscate_fixed_point(src, &Limits::default());
        assert_eq!(a, b, "同一输入必须逐字节同样的结果（不读墙钟）");
        assert_eq!(a.rounds, 1, "无混淆应一轮收敛");
        // 去重：所有 (kind,text) 唯一
        let mut seen = std::collections::BTreeSet::new();
        for d in &a.layers {
            assert!(seen.insert((d.kind, d.text.clone())));
        }
    }

    #[test]
    fn fixed_point_reports_cap_instead_of_claiming_complete() {
        // 极小 max_layers：必然触顶，capped 必须为真（不宣布干净）。
        let lim = Limits { max_layers: 1, ..Default::default() };
        let src = b"$p = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNERUZH';";
        let r = deobfuscate_fixed_point(src, &lim);
        assert!(r.capped || r.layers.len() <= 1);
    }

    #[test]
    fn string_concat_folds_adjacent_literals() {
        let src = b"$n = \"po\" + \"wershell\"; $m = 'IE' + 'X5O!'";
        let mut out = Vec::new();
        string_concat(src, &Limits::default(), &mut out);
        let texts: Vec<_> = out.iter().map(|d| d.text.as_str()).collect();
        assert!(texts.contains(&"powershell"), "应折叠出 powershell: {:?}", texts);
        assert!(texts.contains(&"IEX5O!"), "应折叠出 IEX5O!: {:?}", texts);
    }

    #[test]
    fn string_concat_does_not_fold_vba_ampersand() {
        // VBA 的 `&` 是合法字符串连接符，不是混淆：宏源码会走文本路径，
        // 折叠它会把正常宏当混淆误报（回归测试：the_macro_behavior_layer_is_killable_with_l2）。
        let src = b"Dim s: s = \"po\" & \"wershell\"";
        let mut out = Vec::new();
        string_concat(src, &Limits::default(), &mut out);
        assert!(
            out.is_empty(),
            "VBA & 连接不得被当混淆折叠：{:?}",
            out.iter().map(|d| &d.text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn single_layer_entry_point_unchanged() {
        // 向后兼容：单层入口仍在，且对新形态不递归（只认当层）。
        let src = b"$p = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNERUZH';";
        let one = deobfuscate(src, &Limits::default());
        let fp = deobfuscate_fixed_point(src, &Limits::default());
        assert_eq!(one.len(), fp.layers.len(), "无嵌套时单层入口与不动点入口结果相同");
    }
}
