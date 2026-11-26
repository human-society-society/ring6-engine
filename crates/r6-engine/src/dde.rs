//! DDE（Dynamic Data Exchange）公式/字段：Office 文档里**不经过宏**就能起进程的一条链（M6-11）。
//!
//! 三种真实形态，三种包法：
//! - OOXML 电子表格：`xl/externalLinks/externalLink*.xml` 的
//!   `<ddeLink ddeService="cmd" ddeTopic="/c calc.exe">`；工作表公式里也可能直接写
//!   `=cmd|' /C calc'!A0`；
//! - OOXML Word：`<w:instrText>DDEAUTO c:\windows\system32\cmd.exe "/k calc.exe"</w:instrText>`；
//! - XLSB：`xl/externalLinks/externalLink*.bin` 里的 BIFF12 记录，服务名/主题是相邻的两个
//!   XLWideString（UTF-16LE），没有 `ddeLink` 标签可读。
//!
//! **判定纪律**：DDE 链接本身不是罪（合法的表间链接也存在）。这里只给两层信号：
//! - `office.dde_link` 100‰：出现了 DDE 链接/字段；
//! - `office.dde_exec` 300‰：服务端是 `cmd/powershell/mshta/...`，或主题是 `/c`/`/k`，
//!   或是 `DDEAUTO`（自动执行）。
//!
//! 合计封顶 **400 < 500**（Indicative）—— 单靠 DDE 只能到询问档，阻断仍要规则/哈希/锚点。
//! 受 L2 开关管（I1）。
//!
//! 外部对账：本机 oletools 的 `dde-test.xlsm/.xlsb/.docm`，`msodde` 的解出值是
//! `cmd /c calc.exe` 与 `DDEAUTO c:\windows\system32\cmd.exe "/k calc.exe"`。
//! 旧式 `.doc`/`.xls` 的 DDE 字段**未解析**（只在报告里明说，不假装覆盖）。

// `as_chunks::<N>()`（clippy 1.99 的建议）对不整除的长度会 panic；这里读的是敌意文档字节。
#![allow(clippy::chunks_exact_to_as_chunks)]

use std::collections::BTreeSet;

/// 一次最多保留多少条 DDE 命中（敌意文档可以写很多个字段）。
pub const MAX_DDE_HITS: usize = 16;
/// 单条服务名/主题的长度上限（证据只留可读部分）。
const MAX_FIELD: usize = 256;
pub const W_DDE_LINK: u16 = 100;
pub const W_DDE_EXEC: u16 = 300;
/// 与宏行为同一条纪律：单层贡献封顶 < 阻断门槛。
pub const MAX_DDE_SCORE: u16 = 400;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DdeHit {
    /// 服务端（`cmd`、`powershell`、`excel`…）。
    pub service: String,
    /// 主题（`/c calc.exe`、`sheet1`…）。
    pub topic: String,
    /// 来自哪个部件（证据里点名）。
    pub where_: String,
    /// `DDEAUTO`/自动执行字段。
    pub auto: bool,
}

impl DdeHit {
    pub fn exec(&self) -> bool {
        self.auto || is_command_service(&self.service) || is_exec_topic(&self.topic)
    }
}

/// 服务端是不是命令解释器/常用的“落地执行”程序（取路径的文件名、去 `.exe`）。
pub fn is_command_service(service: &str) -> bool {
    let s = service.trim().trim_matches('"').to_ascii_lowercase();
    let base = s.rsplit(['\\', '/']).next().unwrap_or(&s);
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    matches!(
        stem,
        "cmd"
            | "powershell"
            | "pwsh"
            | "mshta"
            | "rundll32"
            | "regsvr32"
            | "wscript"
            | "cscript"
            | "certutil"
            | "bitsadmin"
            | "explorer"
            | "msiexec"
            | "forfiles"
    )
}

fn is_exec_topic(topic: &str) -> bool {
    let t = topic.trim().to_ascii_lowercase();
    t.starts_with("/c") || t.starts_with("/k")
}

/// 对一批命中给出分数与证据码。去重、截断，不在这里碰判决。
pub fn assess(hits: &[DdeHit]) -> (u16, Vec<&'static str>, String) {
    let mut uniq = BTreeSet::new();
    for h in hits.iter().take(MAX_DDE_HITS) {
        uniq.insert((h.service.clone(), h.topic.clone(), h.where_.clone(), h.auto));
    }
    let mut exec = false;
    let mut shown: Vec<String> = Vec::new();
    for (s, t, w, a) in &uniq {
        let hit = DdeHit {
            service: s.clone(),
            topic: t.clone(),
            where_: w.clone(),
            auto: *a,
        };
        exec |= hit.exec();
        if shown.len() < 3 {
            shown.push(format!("{} {}（{}）", s, t, w));
        }
    }
    let mut score = W_DDE_LINK;
    let mut codes = vec!["office.dde_link"];
    if exec {
        score = score.saturating_add(W_DDE_EXEC).min(MAX_DDE_SCORE);
        codes.push("office.dde_exec");
    }
    (score, codes, shown.join("；"))
}

/// OOXML 电子表格的外部链接部件：`<ddeLink ddeService="..." ddeTopic="...">`。
pub fn from_xlsx_external_link(xml: &[u8], where_: &str) -> Vec<DdeHit> {
    let text = String::from_utf8_lossy(xml);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("<ddeLink") {
        let start = pos + rel;
        let Some(end_rel) = text[start..].find('>') else {
            break;
        };
        let tag = &text[start..start + end_rel];
        let service = attr(tag, "ddeService").unwrap_or_default();
        let topic = attr(tag, "ddeTopic").unwrap_or_default();
        if !service.is_empty() || !topic.is_empty() {
            out.push(hit(service, topic, where_, false));
        }
        pos = start + end_rel + 1;
    }
    out
}

/// OOXML 工作表公式：`<f>cmd|' /C calc'!A0</f>`（没有外部链接部件时也会出现）。
pub fn from_xlsx_formulas(xml: &[u8], where_: &str) -> Vec<DdeHit> {
    let text = String::from_utf8_lossy(xml);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("<f") {
        let start = pos + rel;
        let Some(gt) = text[start..].find('>') else {
            break;
        };
        if text[start..start + gt].trim_end().ends_with("/>") {
            pos = start + gt + 1;
            continue;
        }
        let body = start + gt + 1;
        let Some(end_rel) = text[body..].find("</f>") else {
            break;
        };
        let raw = unescape_xml(text[body..body + end_rel].trim());
        if let Some(h) = parse_formula(&raw, where_) {
            out.push(h);
        }
        pos = body + end_rel + 4;
    }
    out
}

/// Word 的字段指令：`<w:instrText>DDEAUTO ...</w:instrText>`（正文/页眉/页脚都扫）。
pub fn from_word_instr(xml: &[u8], where_: &str) -> Vec<DdeHit> {
    let text = String::from_utf8_lossy(xml);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("<w:instrText") {
        let start = pos + rel;
        let Some(gt) = text[start..].find('>') else {
            break;
        };
        let body = start + gt + 1;
        let Some(end_rel) = text[body..].find("</w:instrText>") else {
            break;
        };
        let instr = unescape_xml(text[body..body + end_rel].trim());
        if let Some(h) = parse_field_instr(&instr, where_) {
            out.push(h);
        }
        pos = body + end_rel + "</w:instrText>".len();
    }
    out
}

/// XLSB 外部链接部件：相邻的两个 XLWideString。没有记录类型可依赖，
/// 但“服务名紧挨主题”在真实样本里就是这种形状；只收命令解释器或 `/c`/`/k` 主题，
/// 避免把普通字符串对误当 DDE。
pub fn from_xlsb_external_link(bin: &[u8], where_: &str) -> Vec<DdeHit> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= bin.len() {
        let Some((s1, next)) = read_wide(bin, i) else {
            i += 1;
            continue;
        };
        let Some((s2, _)) = read_wide(bin, next) else {
            i += 1;
            continue;
        };
        if is_command_service(&s1) || is_exec_topic(&s2) {
            out.push(hit(s1, s2, where_, false));
        }
        i += 1;
    }
    dedupe(out)
}

/// 解析一条公式文本（`EXEC` 风格的 DDE 或 `DDE("service","topic")`）。
pub fn parse_formula(raw: &str, where_: &str) -> Option<DdeHit> {
    let f = raw.trim().trim_start_matches('=').trim();
    let lower = f.to_ascii_lowercase();
    for (prefix, auto) in [("ddeauto(", true), ("dde(", false)] {
        if lower.starts_with(prefix) {
            let inner = f[prefix.len()..].trim_end_matches(')').trim();
            let args = split_args(inner);
            if args.len() >= 2 {
                return Some(hit(args[0].clone(), args[1].clone(), where_, auto));
            }
            return None;
        }
    }
    // `cmd|' /C calc'!A0`
    let (service, rest) = f.split_once('|')?;
    let service = service.trim().trim_matches(['\'', '"']).trim();
    if service.is_empty() {
        return None;
    }
    let rest = rest.trim();
    let topic = if let Some(stripped) = rest.strip_prefix('\'') {
        stripped.split('\'').next().unwrap_or("").trim()
    } else if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("").trim()
    } else {
        rest.split(['!', '\'']).next().unwrap_or("").trim()
    };
    Some(hit(service.to_string(), topic.to_string(), where_, false))
}

/// 解析 Word 字段指令（`DDEAUTO c:\...\cmd.exe "/k calc.exe"`）。
pub fn parse_field_instr(instr: &str, where_: &str) -> Option<DdeHit> {
    let s = instr.trim();
    let lower = s.to_ascii_lowercase();
    let (rest, auto) = if let Some(r) = lower.strip_prefix("ddeauto") {
        (&s[s.len() - r.len()..], true)
    } else {
        let r = lower.strip_prefix("dde")?;
        (&s[s.len() - r.len()..], false)
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    let (service, topic) = if let Some(stripped) = rest.strip_prefix('"') {
        match stripped.split_once('"') {
            Some((s, t)) => (s.trim(), t.trim()),
            None => (stripped.trim(), ""),
        }
    } else {
        match rest.split_once(char::is_whitespace) {
            Some((s, t)) => (s.trim(), t.trim()),
            None => (rest, ""),
        }
    };
    let service = service.trim_matches('"').trim();
    let topic = topic.trim_matches('"').trim();
    if service.is_empty() && topic.is_empty() {
        None
    } else {
        Some(hit(service.to_string(), topic.to_string(), where_, auto))
    }
}

fn hit(service: String, topic: String, where_: &str, auto: bool) -> DdeHit {
    DdeHit {
        service: clip(&service),
        topic: clip(&topic),
        where_: where_.to_string(),
        auto,
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_FIELD).collect()
}

fn dedupe(hits: Vec<DdeHit>) -> Vec<DdeHit> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for h in hits {
        if seen.insert((h.service.clone(), h.topic.clone(), h.where_.clone(), h.auto)) {
            out.push(h);
        }
    }
    out
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let start = tag.find(&key)? + key.len();
    let end = tag[start..].find('"')? + start;
    Some(unescape_xml(&tag[start..end]))
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == ',' || c == ';' => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            None => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// 读一个 XLSB XLWideString（u32 长度 + UTF-16LE），返回字符串与下一个偏移。
fn read_wide(d: &[u8], at: usize) -> Option<(String, usize)> {
    let len = u32::from_le_bytes([
        *d.get(at)?,
        *d.get(at + 1)?,
        *d.get(at + 2)?,
        *d.get(at + 3)?,
    ]) as usize;
    if len == 0 || len > MAX_FIELD {
        return None;
    }
    let start = at.checked_add(4)?;
    let end = start.checked_add(len.checked_mul(2)?)?;
    let raw = d.get(start..end)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some((String::from_utf16_lossy(&units), end))
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..end];
        let rep = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(c) = rep {
            out.push(c);
        } else {
            out.push_str(&tail[..=end]);
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xlsx_external_link_and_command_topic_are_exec() {
        let xml =
            br#"<externalLink><ddeLink ddeService="cmd" ddeTopic="/c calc.exe"/></externalLink>"#;
        let hits = from_xlsx_external_link(xml, "externalLink1.xml");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].exec());
        assert_eq!(assess(&hits).0, MAX_DDE_SCORE);
    }

    #[test]
    fn a_benign_dde_service_is_only_a_link() {
        let xml = br#"<ddeLink ddeService="excel" ddeTopic="sheet1"/>"#;
        let hits = from_xlsx_external_link(xml, "externalLink1.xml");
        assert!(!hits[0].exec());
        assert_eq!(assess(&hits).0, W_DDE_LINK);
    }

    #[test]
    fn worksheet_formula_dde_is_parsed() {
        let xml = br#"<c r="A1"><f>cmd|' /C calc'!A0</f></c>"#;
        let hits = from_xlsx_formulas(xml, "sheet1.xml");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].service, "cmd");
        assert_eq!(hits[0].topic, "/C calc");
        assert!(hits[0].exec());
    }

    #[test]
    fn word_ddeauto_field_is_auto_and_exec() {
        let xml =
            br#"<w:instrText>DDEAUTO c:\windows\system32\cmd.exe "/k calc.exe"</w:instrText>"#;
        let hits = from_word_instr(xml, "document.xml");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].auto && hits[0].exec());
        assert_eq!(hits[0].service, "c:\\windows\\system32\\cmd.exe");
        assert_eq!(hits[0].topic, "/k calc.exe");
    }

    #[test]
    fn word_macrobutton_is_not_dde() {
        let xml = br#"<w:instrText>MACROBUTTON Abbrechen feldname</w:instrText>"#;
        assert!(from_word_instr(xml, "document.xml").is_empty());
    }

    #[test]
    fn xlsb_adjacent_wide_strings_are_found() {
        let mut b = vec![0x00, 0x00];
        for s in ["cmd", "/c calc.exe"] {
            let u: Vec<u16> = s.encode_utf16().collect();
            b.extend_from_slice(&(u.len() as u32).to_le_bytes());
            for x in u {
                b.extend_from_slice(&x.to_le_bytes());
            }
        }
        let hits = from_xlsb_external_link(&b, "externalLink1.bin");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].exec());
    }
}
