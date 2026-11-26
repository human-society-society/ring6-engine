//! 宏**行为**分析：从 VBA 源码里读出"它会不会自己跑、跑起来会做什么"（M6-5）。
//!
//! 为什么需要它：字面串与规则只能匹配**已知形态**；而"AutoOpen + Shell + 下载"这种组合
//! 是宏恶意的主体形态，却不一定命中任何家族的特征串。这一层把它拆成四类信号：
//!
//! | 面 | 信号 | 为什么算 |
//! |---|---|---|
//! | 触发 | `macro.autoexec` | 文档一打开/关闭就自动执行（AutoOpen/Workbook_Open/Document_Open…） |
//! | 执行 | `macro.exec` | 起进程/执行命令（Shell/WScript.Shell/ShellExecute…） |
//! | 投递 | `macro.delivery` | 从网络取内容或写文件（URLDownloadToFile/MSXML2.XMLHTTP/ADODB.Stream…） |
//! | 混淆 | `macro.obfuscation` | 拼接/反转/编码（StrReverse/Chr(/Base64…） |
//! | 组合 | `macro.autoexec_payload` | 触发面 **且**（执行面 或 投递面）—— 这是"会自己跑且会动手"的形态 |
//!
//! **判决纪律**：这些信号只出 `Indicative`，且总分封顶 [`MAX_MACRO_SCORE`]（400‰ < 阻断门槛 500‰）。
//! 也就是说：**宏行为本身永远不能把文件推进阻断档**（那要精确级的内容依据：规则/哈希），
//! 但它可以把"会自己跑且会动手"的文档推到**询问档**（≥300‰），让人决定。这与 §7.10.1 一致。
//!
//! **为什么不是裸子串匹配**：注释里写一句 `' 不要用 Shell` 就会让裸匹配永远命中；
//! 而删掉字符串又会把 `CreateObject("WScript.Shell")` 的要点删掉（类名就在字符串里）。
//! 所以这里有一个**很小的词法层**：去掉注释（`'` 到行尾、行首 `Rem`）、保留字符串
//! （处理 `""` 转义）、识别 `_` 续行；匹配时对标识符要求词边界。
//!
//! **权重的性质**：这是**判据性权重**（按"这个信号有多能说明意图"排的相对大小），
//! 不是任何语料上拟合出来的数。没有语料可标定（§19-Q8），所以不假装精确；
//! 唯一被钉死的硬约束是 `MAX_MACRO_SCORE < 阻断门槛`。

/// 宏行为信号的总分上限。**必须小于阻断门槛（500‰）**：宏行为不得单独定案。
pub const MAX_MACRO_SCORE: u16 = 400;
/// 低于询问档（300‰）时不打扰用户 —— 但这里不强制，交给融合层按总分决定。
pub const W_AUTOEXEC: u16 = 100;
pub const W_EXEC: u16 = 100;
pub const W_DELIVERY: u16 = 80;
pub const W_OBFUSCATION: u16 = 60;
pub const W_URL: u16 = 60;
/// 触发面 +（执行面 或 投递面）的组合分：单独一个词不算意图，组合才算。
pub const W_AUTOEXEC_PAYLOAD: u16 = 150;

/// 一个信号：稳定的代码、固定权重、命中的关键字（证据里要能读出"凭什么"）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub code: &'static str,
    pub weight: u16,
    /// 命中的关键字（去重、按发现顺序），给证据用。
    pub hits: Vec<String>,
}

impl Signal {
    fn new(code: &'static str, weight: u16, hits: Vec<String>) -> Self {
        Self { code, weight, hits }
    }
}

/// 触发面关键字（整词、大小写不敏感）。
const AUTOEXEC: &[&str] = &[
    "AutoOpen",
    "Auto_Open",
    "AutoExec",
    "Auto_Exec",
    "AutoClose",
    "Auto_Close",
    "AutoNew",
    "Auto_New",
    "Workbook_Open",
    "Workbook_Activate",
    "Workbook_BeforeClose",
    "Document_Open",
    "Document_New",
    "Document_Close",
    "Document_BeforeClose",
];
/// 执行面：起进程或执行命令（裸标识符，只在 `bare` 视图里匹配）。
const EXEC: &[&str] = &[
    "Shell",
    "ShellExecute",
    "WinExec",
    "CreateProcessA",
    "CreateProcessW",
    "CallByName",
];
/// 执行面：**带点的类名**，要点在字符串里（`CreateObject("WScript.Shell")`）。
const EXEC_DOTTED: &[&str] = &["WScript.Shell", "Shell.Application"];
/// 投递面：从网络取内容，或把内容写进文件。
const DELIVERY: &[&str] = &[
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "URLDownloadToFile",
    "SaveToFile",
];
/// 投递面：带点的类名（在字符串里）。
const DELIVERY_DOTTED: &[&str] = &[
    "MSXML2.XMLHTTP",
    "MSXML2.ServerXMLHTTP",
    "WinHttp.WinHttpRequest",
    "InternetOpenUrl",
    "ADODB.Stream",
];
/// 混淆面。`Replace(`/`Split(` **不收**：它们在良性代码里太常见，收进来只会制造噪声。
/// `Chr(` 单独约 8 次以上才算（逐字符拼串是经典混淆形态；偶尔一个 `Chr(13)` 是排版）。
const OBFUSCATION: &[&str] = &["StrReverse", "Base64"];
const CHR_MIN: usize = 8;

/// 词法结果的两个视图。
///
/// **为什么要两个**：`Shell` 写在字符串里（`MsgBox "never call Shell"`）不是调用；
/// 而 `CreateObject("WScript.Shell")` 的要点**正好在字符串里**。一个视图满足不了两边。
/// - `bare`：注释与字符串都去掉（字符串换成空格，避免两侧 token 粘连）→ 匹配裸标识符；
/// - `with_strings`：只去注释、保留字符串 → 匹配带点的类名/API 与 URL。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lexed {
    pub bare: String,
    pub with_strings: String,
}

/// 轻量词法：去掉注释（`'` 到行尾、行首 `Rem`）、合并续行，并给出上面两个视图。
pub fn code_only(src: &str) -> Lexed {
    let mut bare = String::with_capacity(src.len());
    let mut with_strings = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    // 记录上一个非空白字符，用于识别 `Rem` 的整词与行首判断
    let mut at_line_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            with_strings.push(b as char);
            if b == b'"' {
                // `""` 是字符串内的转义引号：连着两个引号不结束字符串
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    with_strings.push('"');
                    i += 2;
                    continue;
                }
                in_string = false;
                bare.push(' '); // 字符串整体在 bare 视图里是一个空格
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                at_line_start = false;
                with_strings.push('"');
                i += 1;
            }
            b'\'' => {
                // 注释到行尾
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'\n' | b'\r' => {
                at_line_start = true;
                bare.push('\n');
                with_strings.push('\n');
                i += 1;
            }
            b'_' => {
                // 续行：`_` 后（允许空白）紧跟换行 ⇒ 两行拼接
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'\n' || bytes[j] == b'\r') {
                    i = j; // 丢掉 `_` 与换行
                    continue;
                }
                at_line_start = false;
                bare.push('_');
                with_strings.push('_');
                i += 1;
            }
            b' ' | b'\t' => {
                bare.push(' ');
                with_strings.push(' ');
                i += 1;
            }
            _ => {
                // 行首 `Rem`（整词）也是注释
                if at_line_start
                    && (b == b'R' || b == b'r')
                    && bytes[i..].len() >= 3
                    && bytes[i + 1].eq_ignore_ascii_case(&b'e')
                    && bytes[i + 2].eq_ignore_ascii_case(&b'm')
                    && (i + 3 >= bytes.len()
                        || bytes[i + 3].is_ascii_whitespace()
                        || bytes[i + 3] == b'\'')
                {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                at_line_start = false;
                bare.push(b as char);
                with_strings.push(b as char);
                i += 1;
            }
        }
    }
    Lexed { bare, with_strings }
}

/// 词边界匹配（大小写不敏感）。`Chr(` 这类带标点的模式走 `contains` 另有其路。
fn find_word(hay: &str, needle: &str) -> bool {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    while i + n.len() <= h.len() {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            let left_ok = i == 0 || !is_word(h[i - 1]);
            let right_ok = i + n.len() == h.len() || !is_word(h[i + n.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn hits_for(hay: &str, words: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    for w in words {
        // `Chr(` 这类带标点的模式用 `contains`：词边界对 '(' 不适用
        let found = if w.ends_with('(') || w.contains('.') {
            hay.to_ascii_lowercase().contains(&w.to_ascii_lowercase())
        } else {
            find_word(hay, w)
        };
        if found && !hits.iter().any(|h: &String| h.eq_ignore_ascii_case(w)) {
            hits.push((*w).to_string());
        }
    }
    hits
}

/// 数一个不带词边界的模式出现次数（`chr(` 这类）。
fn count_pattern(hay: &str, pat: &str) -> usize {
    hay.to_ascii_lowercase().matches(pat).count()
}

/// 从一段宏源码里提取信号。空源码 → 空结果。
pub fn analyze(source: &str) -> Vec<Signal> {
    let lex = code_only(source);
    let mut out = Vec::new();
    let autoexec = hits_for(&lex.bare, AUTOEXEC);
    let mut exec = hits_for(&lex.bare, EXEC);
    for d in hits_for(&lex.with_strings, EXEC_DOTTED) {
        if !exec.iter().any(|h| h.eq_ignore_ascii_case(&d)) {
            exec.push(d);
        }
    }
    let mut delivery = hits_for(&lex.bare, DELIVERY);
    for d in hits_for(&lex.with_strings, DELIVERY_DOTTED) {
        if !delivery.iter().any(|h| h.eq_ignore_ascii_case(&d)) {
            delivery.push(d);
        }
    }
    let mut obf = hits_for(&lex.bare, OBFUSCATION);
    let chrs = count_pattern(&lex.bare, "chr(");
    if chrs >= CHR_MIN {
        obf.push(format!("Chr(...)×{chrs}"));
    }
    let urls: Vec<String> = extract_urls(&lex.with_strings);
    if !autoexec.is_empty() {
        out.push(Signal::new("macro.autoexec", W_AUTOEXEC, autoexec.clone()));
    }
    if !exec.is_empty() {
        out.push(Signal::new("macro.exec", W_EXEC, exec.clone()));
    }
    if !delivery.is_empty() {
        out.push(Signal::new("macro.delivery", W_DELIVERY, delivery.clone()));
    }
    if !obf.is_empty() {
        out.push(Signal::new("macro.obfuscation", W_OBFUSCATION, obf));
    }
    if !urls.is_empty() {
        let mut hits: Vec<String> = urls;
        hits.truncate(3); // 证据只留前几条，避免超长
        out.push(Signal::new("macro.url", W_URL, hits));
    }
    // 组合：会自己跑 **且** 会动手（执行或投递）。单独一个"Shell"不算意图 ——
    // 有些合法脚本也会调 Shell；但"打开文档就 Shell"是另一回事。
    if !autoexec.is_empty() && (!exec.is_empty() || !delivery.is_empty()) {
        let mut hits = Vec::new();
        hits.push(format!("触发：{}", autoexec.join("/")));
        if !exec.is_empty() {
            hits.push(format!("执行：{}", exec.join("/")));
        }
        if !delivery.is_empty() {
            hits.push(format!("投递：{}", delivery.join("/")));
        }
        out.push(Signal::new(
            "macro.autoexec_payload",
            W_AUTOEXEC_PAYLOAD,
            hits,
        ));
    }
    out
}

/// Excel 4.0 宏表（XLM）的行为分析（M6-10）。
///
/// 与 VBA 的分析器**分开**：XLM 的“函数名”是公式令牌里的 16 位索引，不是源码里的
/// 标识符；伪源码由 `r6_vba::xlm` 还原。信号表收的是 XLM 的宏函数名
/// （`EXEC`/`CALL`/`REGISTER`/`EXECUTE`/`SEND.KEYS`/`FOPEN`…），权重与封顶
/// 与 VBA 完全同源：**只出 Indicative、合计 ≤ 400 < 500**。
pub fn analyze_xlm(source: &str, auto_open: bool, auto_close: bool) -> Vec<Signal> {
    let lex = code_only(source);
    let mut autoexec: Vec<String> = Vec::new();
    if auto_open {
        autoexec.push("Auto_Open".to_string());
    }
    if auto_close {
        autoexec.push("Auto_Close".to_string());
    }
    // 用户把宏表命名为 Auto_Open/Auto_Close 也是触发面（defined name 可能缺失）。
    for w in ["Auto_Open", "Auto_Close"] {
        if !autoexec.iter().any(|h| h.eq_ignore_ascii_case(w)) && find_word(&lex.bare, w) {
            autoexec.push((*w).to_string());
        }
    }
    let exec = hits_for(&lex.bare, XLM_EXEC);
    let delivery = hits_for(&lex.bare, XLM_DELIVERY);
    let mut obf = hits_for(&lex.bare, XLM_OBF);
    let chars = count_pattern(&lex.bare, "char(");
    if chars >= XLM_CHAR_MIN {
        obf.push(format!("CHAR(...)×{chars}"));
    }
    let urls = extract_urls(&lex.with_strings);
    let mut out = Vec::new();
    if !autoexec.is_empty() {
        out.push(Signal::new("macro.autoexec", W_AUTOEXEC, autoexec.clone()));
    }
    if !exec.is_empty() {
        out.push(Signal::new("macro.exec", W_EXEC, exec.clone()));
    }
    if !delivery.is_empty() {
        out.push(Signal::new("macro.delivery", W_DELIVERY, delivery.clone()));
    }
    if !obf.is_empty() {
        out.push(Signal::new("macro.obfuscation", W_OBFUSCATION, obf));
    }
    if !urls.is_empty() {
        let mut hits = urls;
        hits.truncate(3);
        out.push(Signal::new("macro.url", W_URL, hits));
    }
    if !autoexec.is_empty() && (!exec.is_empty() || !delivery.is_empty()) {
        let mut hits = vec![format!("触发：{}", autoexec.join("/"))];
        if !exec.is_empty() {
            hits.push(format!("执行：{}", exec.join("/")));
        }
        if !delivery.is_empty() {
            hits.push(format!("投递：{}", delivery.join("/")));
        }
        out.push(Signal::new(
            "macro.autoexec_payload",
            W_AUTOEXEC_PAYLOAD,
            hits,
        ));
    }
    out
}

/// XLM 执行面：起进程、注册/调用 DLL、执行其它宏、发按键。
const XLM_EXEC: &[&str] = &[
    "EXEC",
    "CALL",
    "REGISTER",
    "EXECUTE",
    "SEND.KEYS",
    "CALL.REGISTER",
];
/// XLM 投递面：打开/写文件（宏常见“落盘再执行”链路）。
const XLM_DELIVERY: &[&str] = &["FOPEN", "FWRITE", "FREAD", "SAVE.AS"];
/// XLM 混淆面：用公式把字符串拼出来（FORMULA.FILL/REPLACE）。
const XLM_OBF: &[&str] = &["FORMULA.FILL", "FORMULA.REPLACE"];
const XLM_CHAR_MIN: usize = 8;

/// 总分（封顶 [`MAX_MACRO_SCORE`]）。
pub fn total(signals: &[Signal]) -> u16 {
    let mut sum = 0u16;
    for s in signals {
        sum = sum.saturating_add(s.weight);
    }
    sum.min(MAX_MACRO_SCORE)
}

/// 从代码里抽 URL（字符串里也是有效证据：宏要从哪儿取东西）。
fn extract_urls(code: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let lower = code.to_ascii_lowercase();
    for scheme in ["http://", "https://", "ftp://"] {
        let mut from = 0usize;
        while let Some(p) = lower[from..].find(scheme) {
            let start = from + p;
            // URL 结束于空白、引号或右括号
            let end = code[start..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')')
                .map(|e| start + e)
                .unwrap_or(code.len());
            let u = &code[start..end];
            if u.len() > scheme.len() && !out.iter().any(|x| x == u) {
                out.push(u.to_string());
            }
            from = end.max(start + scheme.len());
            if from >= lower.len() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_msgbox_macro_has_no_signals() {
        let src = "Attribute VB_Name = \"Module1\"\nSub Hi()\n  MsgBox \"hello\"\nEnd Sub\n";
        let s = analyze(src);
        assert!(s.is_empty(), "{s:?}");
        assert_eq!(total(&s), 0);
    }

    #[test]
    fn autoexec_plus_shell_is_the_payload_shape() {
        let src = "Sub Document_Open()\n  Shell \"cmd.exe /c calc\"\nEnd Sub\n";
        let s = analyze(src);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"macro.autoexec"), "{codes:?}");
        assert!(codes.contains(&"macro.exec"), "{codes:?}");
        assert!(codes.contains(&"macro.autoexec_payload"), "{codes:?}");
        assert_eq!(total(&s), W_AUTOEXEC + W_EXEC + W_AUTOEXEC_PAYLOAD);
        assert!(total(&s) > 300, "组合该到询问档：{}", total(&s));
        assert!(total(&s) <= MAX_MACRO_SCORE);
    }

    #[test]
    fn shell_alone_is_weak() {
        // 只有在子过程里调 Shell、没有自动触发面：不算"会自己跑"
        let src = "Sub DoThing()\n  Shell \"notepad\"\nEnd Sub\n";
        let s = analyze(src);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert_eq!(codes, vec!["macro.exec"], "{codes:?}");
        assert!(total(&s) < 300, "{}", total(&s));
    }

    #[test]
    fn a_comment_mentioning_shell_does_not_count() {
        let src =
            "Sub Hi()\n  ' never call Shell here\n  Rem Shell is banned\n  MsgBox \"x\"\nEnd Sub\n";
        let s = analyze(src);
        assert!(s.is_empty(), "注释不该产生信号：{s:?}");
    }

    #[test]
    fn strings_are_kept_so_class_names_are_visible() {
        // `CreateObject("WScript.Shell")` 的要点就在字符串里 —— 删字符串会把它删掉
        let src = "Sub AutoOpen()\n  Set w = CreateObject(\"WScript.Shell\")\nEnd Sub\n";
        let s = analyze(src);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"macro.exec"), "{codes:?}");
        assert!(codes.contains(&"macro.autoexec_payload"), "{codes:?}");
    }

    #[test]
    fn a_quoted_quote_does_not_end_the_string() {
        // `""` 是字符串内的转义引号；后面继续是字符串内容，不能把 `'` 当注释
        let src = "Sub Hi()\n  s = \"a\"\" ' Shell \" \n  MsgBox s\nEnd Sub\n";
        let s = analyze(src);
        assert!(s.iter().all(|x| x.code != "macro.exec"), "{s:?}");
    }

    #[test]
    fn downloads_and_urls_are_delivery() {
        let src = "Sub Workbook_Open()\n  u = \"https://example.invalid/a.exe\"\n  \
                   CreateObject(\"MSXML2.XMLHTTP\")\nEnd Sub\n";
        let s = analyze(src);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"macro.delivery"), "{codes:?}");
        assert!(codes.contains(&"macro.url"), "{codes:?}");
        assert!(codes.contains(&"macro.autoexec_payload"), "{codes:?}");
        let url = s.iter().find(|x| x.code == "macro.url").unwrap();
        assert_eq!(url.hits, vec!["https://example.invalid/a.exe"]);
    }

    #[test]
    fn xlm_auto_open_plus_exec_is_the_payload_shape() {
        let src = "XLM macro sheet \"Macro1\" hidden=1 cells=2\n\
                   A1: =EXEC(\"cmd.exe /c calc.exe\")\n\
                   A2: =HALT()\n";
        let s = analyze_xlm(src, true, false);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"macro.autoexec"), "{codes:?}");
        assert!(codes.contains(&"macro.exec"), "{codes:?}");
        assert!(codes.contains(&"macro.autoexec_payload"), "{codes:?}");
        assert_eq!(total(&s), W_AUTOEXEC + W_EXEC + W_AUTOEXEC_PAYLOAD);
        assert!(total(&s) >= 300, "组合该到询问档：{}", total(&s));
    }

    #[test]
    fn xlm_alert_and_halt_alone_stay_below_the_prompt_gate() {
        // oletools 的良性样本就长这样：有宏表、有 Auto_Open，但没有执行/投递面。
        let src = "XLM macro sheet \"Macro1\" hidden=0 cells=2\n\
                   A1: =ALERT(\"This is a sample Excel 4 macro\")\n\
                   A2: =HALT()\n";
        let s = analyze_xlm(src, true, false);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert_eq!(codes, vec!["macro.autoexec"], "{codes:?}");
        assert_eq!(total(&s), W_AUTOEXEC);
        assert!(total(&s) < 300);
    }

    #[test]
    fn xlm_register_call_and_formula_fill_are_recognized() {
        let src = "A1: =REGISTER(\"user32\",\"MessageBoxA\",...)\n\
                   A2: =CALL(\"MessageBoxA\",...)\n\
                   A3: =FORMULA.FILL(\"=CHAR(65)&CHAR(66)\",B1)\n";
        let s = analyze_xlm(src, false, false);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"macro.exec"), "{codes:?}");
        assert!(codes.contains(&"macro.obfuscation"), "{codes:?}");
        assert!(total(&s) < 300, "没有触发面就不该到询问档：{}", total(&s));
    }

    #[test]
    fn total_is_capped_below_the_block_gate() {
        let src = "Sub AutoOpen()\n Shell \"a\"\n CreateObject(\"ADODB.Stream\")\n \
                   s = StrReverse(\"x\") & Chr(65)\n u = \"http://a.b/c\"\nEnd Sub\n";
        let s = analyze(&src.replace("' ", ""));
        let t = total(&s);
        assert_eq!(t, MAX_MACRO_SCORE, "封顶必须是 {MAX_MACRO_SCORE}，实得 {t}");
        assert!(t < 500, "宏行为不得单独到阻断档");
    }

    #[test]
    fn line_continuations_are_joined() {
        // `_` 续行把一行的关键字拼回来（这里把 `Shell` 拆到两行）
        let src = "Sub AutoOpen()\n  Sh _\n  ell \"x\"\nEnd Sub\n";
        let s = analyze(src);
        // 拆开的关键字不该命中（词法只合并续行，不会把单词拼回去 —— 这是**刻意**的保守）
        assert!(s.iter().all(|x| x.code != "macro.exec"), "{s:?}");
    }
}
