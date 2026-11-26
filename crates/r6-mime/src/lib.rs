//! MIME/EML 解析：把一封邮件拆成**可扫描的叶子部件**（M6-14）。
//!
//! 为什么需要它：`.eml` 的附件通常是 base64，正文可能是 quoted-printable 或
//! multipart。只把整封邮件当文本扫字面串，**解码后的附件内容根本不在字节里** ——
//! 这是与"压缩流"同类的静默盲区。本模块把正文与附件按 CTE 解码，交给引擎当成员扫描：
//! 附件是 PE/zip 时还能继续按容器深度展开。
//!
//! 覆盖范围：RFC 5322 头部（含折叠续行）、`multipart/*` 边界、`message/rfc822` 嵌套、
//! base64 / quoted-printable / uuencode（`x-uuencode` CTE 与老式 `begin/end` 帧）/
//! 7bit/8bit/binary、`Content-Disposition` 文件名。
//! **不做的**：字符集到 UTF-8 的转码（正文按解码后的原始字节走，L2 对字节负责）、
//! RFC 2231 扩展参数、S/MIME 解密、TNEF/winmail.dat、yEnc（显式记在报告里）。
//!
//! 纪律：所有上限都是错误/记账而不是 OOM；坏 part 不拖垮整封信；附件名里的
//! `..`/绝对路径单独标记（与 zip-slip 同一道门）。

#![forbid(unsafe_code)]

pub mod tnef;

/// 最多解析多少个叶子部件。
pub const MAX_PARTS: usize = 256;
/// multipart / message 嵌套深度上限。
pub const MAX_DEPTH: usize = 8;
/// 单个部件解码后的字节上限。
pub const MAX_DECODED: usize = 256 * 1024 * 1024;
/// 所有部件解码后的总字节上限。
pub const MAX_TOTAL: usize = 128 * 1024 * 1024;
/// 头部行数/单行长度上限（敌意头部不能拖死解析）。
const MAX_HEADERS: usize = 256;
const MAX_HEADER_LINE: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub subject: String,
    pub from: String,
    /// 叶子部件（正文 + 附件），按在邮件中的顺序。
    pub parts: Vec<EmailPart>,
    pub notes: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailPart {
    /// 附件用文件名；正文用 `part-N`。
    pub name: String,
    /// 原始 Content-Type 的主类型（小写，如 `text/plain`）。
    pub content_type: String,
    pub data: Vec<u8>,
    /// `Content-Disposition: attachment` 或有文件名。
    pub attachment: bool,
    /// 部件名是绝对路径/含 `..`（与 zip-slip 同一道门，由引擎上抛）。
    pub path_traversal: bool,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MimeError {
    TooLarge(usize),
    NotEmail,
    BadHeaders,
}

impl std::fmt::Display for MimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MimeError::TooLarge(n) => write!(f, "输入 {n} 字节超过上限"),
            MimeError::NotEmail => write!(f, "没有可识别的邮件头"),
            MimeError::BadHeaders => write!(f, "邮件头无法解析"),
        }
    }
}

impl std::error::Error for MimeError {}

/// 解析一封邮件。没有 `From:`/`Subject:`/`MIME-Version:` 等头部时返回 `NotEmail`。
pub fn parse(data: &[u8]) -> Result<Email, MimeError> {
    if data.len() > 512 * 1024 * 1024 {
        return Err(MimeError::TooLarge(data.len()));
    }
    let (hbytes, body) = split_headers_body(data);
    let headers = parse_headers(hbytes);
    if headers.is_empty() {
        return Err(MimeError::NotEmail);
    }
    let has_mail_header = headers.iter().any(|(k, _)| {
        matches!(
            k.as_str(),
            "from" | "to" | "subject" | "mime-version" | "content-type" | "date"
        )
    });
    if !has_mail_header {
        return Err(MimeError::NotEmail);
    }
    let mut ctx = Ctx {
        parts: Vec::new(),
        notes: Vec::new(),
        truncated: false,
        total: 0,
    };
    parse_entity(&headers, body, 0, &mut ctx);
    Ok(Email {
        subject: header(&headers, "subject").unwrap_or_default(),
        from: header(&headers, "from").unwrap_or_default(),
        parts: ctx.parts,
        notes: ctx.notes,
        truncated: ctx.truncated,
    })
}

struct Ctx {
    parts: Vec<EmailPart>,
    notes: Vec<String>,
    truncated: bool,
    total: usize,
}

fn parse_entity(headers: &[(String, String)], body: &[u8], depth: usize, ctx: &mut Ctx) {
    if depth > MAX_DEPTH {
        push_note(ctx, format!("嵌套深度超过 {MAX_DEPTH}：后面的部件没看"));
        ctx.truncated = true;
        return;
    }
    if ctx.parts.len() >= MAX_PARTS {
        ctx.truncated = true;
        return;
    }
    let ct = header(headers, "content-type").unwrap_or_else(|| "text/plain".into());
    let (main, params) = parse_value_params(&ct);
    let disp = header(headers, "content-disposition").unwrap_or_default();
    let (disp_main, disp_params) = parse_value_params(&disp);
    let filename = disp_params.get("filename").cloned();

    if main.starts_with("multipart/") {
        let Some(boundary) = params.get("boundary") else {
            push_note(ctx, format!("multipart 缺少 boundary（{main}）"));
            return;
        };
        let segments = split_multipart(body, boundary);
        if segments.is_empty() {
            push_note(ctx, format!("multipart 边界 {boundary:?} 没有切出部件"));
            return;
        }
        for seg in segments {
            if ctx.parts.len() >= MAX_PARTS {
                ctx.truncated = true;
                break;
            }
            let (h, b) = split_headers_body(seg);
            let hs = parse_headers(h);
            parse_entity(&hs, b, depth + 1, ctx);
        }
        return;
    }

    // 老式 uuencode：正文直接以 `begin <mode> <name>` 起头（无显式 CTE 头）。
    // 名字从 begin 行取，且整段按 uuencode 解；这一路优先于 CTE 头。
    let uu_begin_name = parse_uu_begin_name(body);
    let (data, decoded, uu_frame_name) = if uu_begin_name.is_some() {
        match decode_uuencode(body) {
            Some((d, n)) => (d, true, n.or(uu_begin_name)),
            None => {
                push_note(ctx, "uuencode begin 帧解码失败".into());
                return;
            }
        }
    } else {
        let Some((d, known)) = decode_body(body, header(headers, "content-transfer-encoding"))
        else {
            push_note(ctx, "部件解码失败".into());
            return;
        };
        (d, known, None)
    };
    if !decoded {
        push_note(
            ctx,
            format!(
                "部件使用不认识的传输编码 {:?}：按原始字节处理",
                header(headers, "content-transfer-encoding").unwrap_or_default()
            ),
        );
    }
    if data.is_empty() {
        return;
    }
    if data.len() > MAX_DECODED {
        push_note(
            ctx,
            format!("部件 {main} 解码后超过 {MAX_DECODED} 字节，跳过"),
        );
        return;
    }
    if ctx.total.saturating_add(data.len()) > MAX_TOTAL {
        push_note(ctx, format!("部件总字节超过 {MAX_TOTAL}，后面的部件没看"));
        ctx.truncated = true;
        return;
    }
    ctx.total += data.len();

    if main == "message/rfc822" {
        // 嵌套邮件：按邮件再解析一层，把它的叶子部件并入（仍受深度/部件数上限）。
        let (h, b) = split_headers_body(&data);
        let hs = parse_headers(h);
        if hs.is_empty() {
            push_note(ctx, "嵌套邮件没有可解析的头部".into());
            return;
        }
        parse_entity(&hs, b, depth + 1, ctx);
        return;
    }

    // TNEF / winmail.dat：Outlook 专有附件封装。content-type 或文件名点名，或 payload
    // 直接带 TNEF signature —— 展开里面的内嵌附件，而不是把 winmail.dat 当一个叶子。
    // 引擎 expand_eml 零改动：这些附件走与 base64 附件相同的 fold_member 递归。
    let tnef_named = main == "application/ms-tnef"
        || raw_name_is_winmail(&filename, &params, &uu_frame_name);
    if tnef_named || tnef::is_tnef(&data) {
        let (tp, tnotes, ttrunc) = tnef::decode_tnef(&data);
        for n in tnotes {
            push_note(ctx, format!("TNEF：{n}"));
        }
        if ttrunc {
            ctx.truncated = true;
        }
        for mut part in tp {
            if ctx.parts.len() >= MAX_PARTS {
                ctx.truncated = true;
                break;
            }
            part.depth = depth + 1;
            ctx.parts.push(part);
        }
        return;
    }

    let attachment = disp_main.eq_ignore_ascii_case("attachment")
        || filename.is_some()
        || uu_frame_name.is_some();
    let raw_name = filename
        .clone()
        .or_else(|| uu_frame_name.clone())
        .or_else(|| params.get("name").cloned())
        .unwrap_or_else(|| format!("part-{}", ctx.parts.len() + 1));
    let traversal = is_traversal(&raw_name);
    let name = sanitize_name(&raw_name);
    ctx.parts.push(EmailPart {
        name,
        content_type: main,
        data,
        attachment,
        path_traversal: traversal,
        depth,
    });
}

/// 附件名是否点名 winmail.dat（TNEF 的常见落盘名）。大小写不敏感。
fn raw_name_is_winmail(
    disp_filename: &Option<String>,
    params: &std::collections::BTreeMap<String, String>,
    uu_name: &Option<String>,
) -> bool {
    [disp_filename.as_ref(), params.get("name"), uu_name.as_ref()]
        .into_iter()
        .flatten()
        .any(|n| n.eq_ignore_ascii_case("winmail.dat"))
}

fn push_note(ctx: &mut Ctx, s: String) {
    if ctx.notes.len() < 32 {
        ctx.notes.push(s);
    }
}

/// 头部/正文分隔（优先 CRLFCRLF；兼容 LF、CR 单独成对）。
fn split_headers_body(data: &[u8]) -> (&[u8], &[u8]) {
    for sep in [&b"\r\n\r\n"[..], &b"\n\n"[..], &b"\r\r"[..]] {
        if let Some(i) = find(data, sep) {
            return (&data[..i], &data[i + sep.len()..]);
        }
    }
    (data, &[])
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers(h: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(h);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split('\n').take(MAX_HEADERS * 4) {
        let line = line.trim_end_matches('\r');
        if line.len() > MAX_HEADER_LINE {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, v)) = out.last_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if out.len() < MAX_HEADERS {
                out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
    }
    out
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// `main; key="value"; key2=value2` → (`main`, 小写参数表)。
fn parse_value_params(v: &str) -> (String, std::collections::BTreeMap<String, String>) {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let b = v.as_bytes();
    let mut in_q = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'"' if i == 0 || b[i - 1] != b'\\' => in_q = !in_q,
            b';' if !in_q => {
                parts.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&v[start..]);
    let main = parts
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut out = std::collections::BTreeMap::new();
    for p in parts.iter().skip(1) {
        if let Some((k, val)) = p.split_once('=') {
            let val = val.trim().trim_matches('"').replace("\\\"", "\"");
            out.insert(k.trim().to_ascii_lowercase(), val);
        }
    }
    (main, out)
}

/// 按 `--boundary` 切 multipart；返回每个部件的 `头部+空行+正文` 字节。
/// 边界前的 CRLF 属于分隔符，不属于正文（与 Python email 的口径一致）。
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let marker = format!("--{boundary}");
    let mb = marker.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut current: Option<usize> = None;
    while pos <= body.len() {
        let end = body[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|n| pos + n)
            .unwrap_or(body.len());
        let mut line = &body[pos..end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line == mb || line == [mb, b"--"].concat().as_slice() {
            if let Some(start) = current.take() {
                // 紧贴边界的那个 CRLF 属于分隔符，不属于正文（与 Python email 一致）。
                out.push(trim_one_newline(&body[start..pos]));
            }
            if line.ends_with(b"--") {
                return out;
            }
            current = Some((end + 1).min(body.len()));
        }
        if end >= body.len() {
            break;
        }
        pos = end + 1;
    }
    if let Some(start) = current {
        out.push(trim_one_newline(&body[start..]));
    }
    out
}

fn trim_one_newline(s: &[u8]) -> &[u8] {
    if let Some(t) = s.strip_suffix(b"\r\n") {
        t
    } else if let Some(t) = s.strip_suffix(b"\n") {
        t
    } else {
        s
    }
}

/// 解码正文/附件。`None` 表示数据超过上限；`Some((data, known))`
/// 里 `known=false` 表示不认识的 CTE（按原始字节）。
fn decode_body(data: &[u8], cte: Option<String>) -> Option<(Vec<u8>, bool)> {
    let cte = cte.unwrap_or_default().to_ascii_lowercase();
    let cte = cte.trim();
    match cte {
        "" | "7bit" | "8bit" | "binary" => Some((data.to_vec(), true)),
        "base64" => decode_base64(data),
        "quoted-printable" => decode_qp(data),
        "uuencode" | "x-uuencode" => decode_uuencode(data).map(|(d, _)| (d, true)),
        _ => Some((data.to_vec(), false)),
    }
}

/// 老式 uuencode 正文是否以 `begin <mode> <name>` 起头；是则返回 `<name>`。
/// 只看开头一行（允许前导空行/CRLF），不扫全文，避免把正文里偶然出现的 "begin" 误判。
fn parse_uu_begin_name(data: &[u8]) -> Option<String> {
    let first = data.split(|&b| b == b'\n').find(|line| !line.is_empty())?;
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    if !first.starts_with(b"begin ") {
        return None;
    }
    let text = std::str::from_utf8(first).ok()?;
    // "begin 644 name.bin" —— 取第三段（文件名）；mode 必须是数字，防误判。
    let mut it = text.split_whitespace();
    let _kw = it.next()?;
    let mode = it.next()?;
    if !mode.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = it.next()?;
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// 解码 uuencode 数据段。表：字符 `c` 的 6-bit 值 = `(c - 0x20) & 0x3f`，
/// 每行首字符是长度字符（`nbytes = (c - 0x20) & 0x3f`），其后每 4 个 6-bit 还原 3 字节。
/// 返回 (明文字节, begin 行里的文件名)；`end` / 反引号终止行结束。
///
/// 上限纪律：输出超过 `MAX_DECODED` 返回 `None`（记账/跳过，不 OOM）。长度字符超过
/// 45（合法 uuencode 单行上限）视为坏行跳过，不让敌意输入把缓冲区撑爆。
fn decode_uuencode(data: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    const UU_LINE_MAX: usize = 45;
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for raw in data.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let t = text.trim_end();
        if t.eq_ignore_ascii_case("end") || t == "`" {
            break;
        }
        if let Some(rest) = t.strip_prefix("begin ") {
            // 显式 begin 帧：mode + name
            let mut it = rest.split_whitespace();
            let _mode = it.next();
            if let Some(n) = it.next() {
                name = Some(n.to_string());
            }
            continue;
        }
        let first = line[0];
        if !(b' '..=b'_').contains(&first) {
            // 非法长度字符，跳过这一行
            continue;
        }
        let nbytes = (first - 0x20) as usize;
        if nbytes == 0 || nbytes > UU_LINE_MAX {
            continue;
        }
        let mut acc = 0u32;
        let mut nbits = 0u32;
        let mut produced = 0usize;
        for &c in &line[1..] {
            if produced >= nbytes {
                break;
            }
            if !(b' '..=b'_').contains(&c) {
                continue;
            }
            acc = (acc << 6) | ((c - 0x20) & 0x3f) as u32;
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                out.push((acc >> nbits) as u8);
                produced += 1;
                if out.len() > MAX_DECODED {
                    return None;
                }
            }
        }
    }
    Some((out, name))
}

fn decode_base64(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4 + 3);
    let mut acc = 0u32;
    let mut nbits = 0u32;
    for &b in data {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let Some(v) = val(b) else { continue };
        acc = (acc << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            if out.len() > MAX_DECODED {
                return None;
            }
        }
    }
    Some((out, true))
}

fn decode_qp(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data[i] != b'=' {
            out.push(data[i]);
            i += 1;
            continue;
        }
        // 软换行：=\r\n / =\n
        if i + 1 < data.len() && data[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        if i + 2 < data.len() && data[i + 1] == b'\r' && data[i + 2] == b'\n' {
            i += 3;
            continue;
        }
        if i + 2 < data.len() {
            let hi = hex(data[i + 1]);
            let lo = hex(data[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(b'=');
        i += 1;
    }
    Some((out, true))
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_traversal(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.starts_with('/') || n.starts_with("//") || n.contains("../") || n.ends_with("/..") || {
        let bytes = n.as_bytes();
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
    }
}

fn sanitize_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .take(128)
        .collect();
    if is_traversal(name) {
        // 标签里不保留 `..`：它会被上层当路径片段；原始名放证据/标记里。
        s = s.replace("..", "_");
    }
    if s.is_empty() {
        s.push_str("part");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_fold_and_multipart_split() {
        let eml = b"From: a@b\r\nSubject: hi\r\n\tcontinued\r\nMIME-Version: 1.0\r\n\
                    Content-Type: multipart/mixed; boundary=\"X Y\"\r\n\r\n\
                    preamble\r\n--X Y\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
                    --X Y\r\nContent-Type: application/octet-stream\r\n\
                    Content-Disposition: attachment; filename=\"a.bin\"\r\n\
                    Content-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--X Y--\r\n";
        let e = parse(eml).expect("parse");
        assert_eq!(e.subject, "hi continued");
        assert_eq!(e.parts.len(), 2, "{e:?}");
        assert_eq!(e.parts[0].data, b"hello");
        assert_eq!(e.parts[0].content_type, "text/plain");
        assert_eq!(e.parts[1].name, "a.bin");
        assert!(e.parts[1].attachment);
        assert_eq!(e.parts[1].data, [0, 1, 2]);
    }

    #[test]
    fn quoted_printable_and_soft_breaks_decode() {
        let (d, ok) = decode_qp(b"a=3Db=\r\nc").unwrap();
        assert!(ok);
        assert_eq!(d, b"a=bc");
    }

    #[test]
    fn nested_rfc822_is_flattened() {
        let inner = b"From: x@y\r\nSubject: inner\r\nMIME-Version: 1.0\r\n\
                      Content-Type: text/plain\r\n\r\ninner body\r\n";
        let mut eml = b"From: a@b\r\nSubject: outer\r\nMIME-Version: 1.0\r\n\
                        Content-Type: message/rfc822\r\n\
                        Content-Transfer-Encoding: 7bit\r\n\r\n"
            .to_vec();
        eml.extend_from_slice(inner);
        let e = parse(&eml).expect("parse");
        assert!(
            e.parts.iter().any(|p| p.data.starts_with(b"inner body")),
            "{:?}",
            e.parts
        );
    }

    #[test]
    fn traversal_names_are_flagged_and_sanitized() {
        let eml = b"From: a@b\r\nSubject: t\r\nMIME-Version: 1.0\r\n\
                    Content-Type: multipart/mixed; boundary=B\r\n\r\n\
                    --B\r\nContent-Type: application/octet-stream\r\n\
                    Content-Disposition: attachment; filename=\"..\\\\..\\\\evil.exe\"\r\n\r\n\
                    MZ\r\n--B--\r\n";
        let e = parse(eml).expect("parse");
        let p = e.parts.iter().find(|p| p.attachment).expect("attachment");
        assert!(p.path_traversal);
        assert!(!p.name.contains(".."));
        assert!(!p.name.contains('\\'));
    }

    #[test]
    fn a_non_email_is_rejected() {
        assert!(matches!(parse(b"hello world\n"), Err(MimeError::NotEmail)));
    }

    #[test]
    fn uuencode_begin_frame_name_and_decode() {
        // "M6#5/(5 E0$%06S1<4..." 是 "Hello, uuencode!" 的标准 uuencode 首行
        let frame = b"begin 644 hello.txt\nM6#5/(5 E0$%06S1<4%I8-30H4%X8R``\n`\nend\n";
        let (d, n) = decode_uuencode(frame).expect("decode");
        assert_eq!(n.as_deref(), Some("hello.txt"));
        assert!(!d.is_empty());
        assert_eq!(parse_uu_begin_name(frame).as_deref(), Some("hello.txt"));
    }

    #[test]
    fn uuencode_cte_without_begin_yields_empty_name() {
        // x-uuencode CTE：文件名来自 header，不来自 body
        let (d, n) = decode_uuencode(b"M6#5/(5 E0$%06S1<4%I8-30H4%X\n`\n").expect("decode");
        assert!(n.is_none());
        assert!(!d.is_empty());
    }

    #[test]
    fn uuencode_oversize_line_is_skipped_not_oob() {
        // 长度字符 0x5f ('_' -> 63 > 45) 应被跳过，不 panic
        let (d, _) = decode_uuencode(b"____________________\n`\nend\n").expect("decode");
        assert!(d.is_empty());
    }
}
