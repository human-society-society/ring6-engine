//! 仓库里**唯一**的 JSON 值类型：有界读取 + 确定性写出。
//!
//! 为什么自己写：引第三方序列化库要先过许可与供应链门（§19-Q7），而这一层两侧加起来不到
//! 600 行，输入却完全来自外部（代理响应、下发内容、账本文件）—— 把"能吃下什么"钉在自己手里更安全。
//!
//! 读取侧三条硬约束（响应是敌意可达面：代理被劫持 / MITM / 恶意热点）：
//! - **深度、字符串长度、元素数都有上限**：递归下降不设上限就是栈溢出；
//! - **未知字段忽略，已知字段类型不对就报错**：前者是向前兼容，后者是"不把含糊当结论"；
//! - **解析失败绝不等于"良性"**（§8.3）：调用方拿到 `Err` 只能 fail-open，不能降级成放行。
//!
//! 写出侧只有一条：同一棵树必须永远写出同一串字节（键序来自插入序，不来自哈希表）——
//! 账本的行哈希覆盖的就是这串字节（§6.4），能写出两种表示就等于没有链。
//! 转义必须自己测：日志里的转义 bug 会直接污染取证产物（§6.6）。

use std::fmt;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn str(v: impl Into<String>) -> Self {
        Self::Str(v.into())
    }

    pub fn int(v: i64) -> Self {
        Self::Int(v)
    }

    pub fn obj(pairs: Vec<(&str, JsonValue)>) -> Self {
        Self::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    pub fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Self::Real(f) => {
                // 浮点只用于统计量，判决分数一律是定点整数（见 verdict::Score）
                if f.is_finite() {
                    let _ = write!(out, "{f}");
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_escaped(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Object(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
}

fn write_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// 转义任意字符串（含首尾引号）。
pub fn escape(s: &str) -> String {
    let mut out = String::new();
    write_escaped(s, &mut out);
    out
}

// ———————————————————— 读取（有界递归下降）————————————————————
pub const MAX_DEPTH: usize = 32;
pub const MAX_STRING_LEN: usize = 8192;
pub const MAX_ARRAY_ELEMS: usize = 1024;
pub const MAX_OBJECT_MEMBERS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    Eof,
    Trailing,
    UnexpectedChar(char),
    BadEscape(char),
    BadUnicode,
    TooDeep,
    StringTooLong { max: usize },
    TooManyElements { max: usize },
    MissingField(&'static str),
    WrongType(&'static str),
    NotAnObject,
    Empty,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use JsonError::*;
        match self {
            Eof => f.write_str("输入提前结束"),
            Trailing => f.write_str("值之后还有多余内容"),
            UnexpectedChar(c) => write!(f, "意外的字符 {c:?}"),
            BadEscape(c) => write!(f, "非法转义 \\{c}"),
            BadUnicode => f.write_str("非法的 \\u 码点"),
            TooDeep => write!(f, "嵌套超过 {MAX_DEPTH} 层"),
            StringTooLong { max } => write!(f, "字符串超过 {max} 字节"),
            TooManyElements { max } => write!(f, "元素数超过 {max}"),
            MissingField(k) => write!(f, "缺少必需字段 {k}"),
            WrongType(k) => write!(f, "字段 {k} 类型不符"),
            NotAnObject => f.write_str("顶层不是对象"),
            Empty => f.write_str("空输入"),
        }
    }
}

impl std::error::Error for JsonError {}

impl JsonValue {
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// 取必需字段。缺失即错误 —— 协议字段不能靠"猜不到就算没有"。
    pub fn require(&self, key: &'static str) -> Result<&JsonValue, JsonError> {
        self.get(key).ok_or(JsonError::MissingField(key))
    }

    pub fn as_str(&self) -> Result<&str, JsonError> {
        match self {
            JsonValue::Str(s) => Ok(s.as_str()),
            _ => Err(JsonError::WrongType("string")),
        }
    }

    pub fn as_i64(&self) -> Result<i64, JsonError> {
        match self {
            JsonValue::Int(i) => Ok(*i),
            // 协议里 42 与 42.0 都可能出现（CPython 按写出的样子写）。整数值就取用；
            // 真带小数部分的不猜 —— 含糊不当结论。
            JsonValue::Real(f) if *f == (*f as i64) as f64 => Ok(*f as i64),
            _ => Err(JsonError::WrongType("number")),
        }
    }

    /// 布尔**只能是真的布尔**。`"is_current": 1` 或 `"true"` 一律报错，不"宽松当真"：
    /// 这个字段在界面上决定哪一行画 ▶，把类型猜错就是替系统宣布了一次"当前是它"。
    pub fn as_bool(&self) -> Result<bool, JsonError> {
        match self {
            JsonValue::Bool(b) => Ok(*b),
            _ => Err(JsonError::WrongType("bool")),
        }
    }

    pub fn as_arr(&self) -> Result<&[JsonValue], JsonError> {
        match self {
            JsonValue::Array(v) => Ok(v.as_slice()),
            _ => Err(JsonError::WrongType("array")),
        }
    }

    /// 可选字符串：缺失或类型不对都当作 `None`（用于"允许不存在"的字段）。
    pub fn opt_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str().ok())
    }
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.i += 1;
            Ok(())
        } else {
            Err(JsonError::UnexpectedChar(
                self.peek().map_or('\0', |b| b as char),
            ))
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), JsonError> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(JsonError::UnexpectedChar(
                self.peek().map_or('\0', |b| b as char),
            ))
        }
    }

    fn value(&mut self) -> Result<JsonValue, JsonError> {
        if self.depth > MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        let c = self.peek().ok_or(JsonError::Eof)?;
        match c {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(JsonValue::Str(self.string()?)),
            b't' => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'n' => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::UnexpectedChar(c as char)),
        }
    }

    fn object(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        self.eat(b'{')?;
        let mut members: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(members));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.eat(b':')?;
            self.skip_ws();
            let val = self.value()?;
            members.push((key, val));
            if members.len() > MAX_OBJECT_MEMBERS {
                return Err(JsonError::TooManyElements {
                    max: MAX_OBJECT_MEMBERS,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(members));
                }
                _ => return Err(JsonError::Eof),
            }
        }
    }

    fn array(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        self.eat(b'[')?;
        let mut out: Vec<JsonValue> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(out));
        }
        loop {
            self.skip_ws();
            out.push(self.value()?);
            if out.len() > MAX_ARRAY_ELEMS {
                return Err(JsonError::TooManyElements {
                    max: MAX_ARRAY_ELEMS,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(out));
                }
                _ => return Err(JsonError::Eof),
            }
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.eat(b'"')?;
        // 按字节累积再一次性 UTF-8 解码：把每个字节 `as char` 会把多字节字符拆坏，
        // 而 tags/signature 是可能带非 ASCII 的。
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let c = self.peek().ok_or(JsonError::Eof)?;
            self.i += 1;
            match c {
                b'"' => {
                    return String::from_utf8(buf).map_err(|_| JsonError::BadUnicode);
                }
                b'\\' => {
                    let e = self.peek().ok_or(JsonError::Eof)?;
                    self.i += 1;
                    match e {
                        b'"' => buf.push(b'"'),
                        b'\\' => buf.push(b'\\'),
                        b'/' => buf.push(b'/'),
                        b'b' => buf.push(0x08),
                        b'f' => buf.push(0x0C),
                        b'n' => buf.push(b'\n'),
                        b'r' => buf.push(b'\r'),
                        b't' => buf.push(b'\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&cp) {
                                // 代理对：必须紧跟 `\uXXXX` 形式的低代理
                                if self.peek() == Some(b'\\') {
                                    self.i += 1;
                                    if self.peek() != Some(b'u') {
                                        return Err(JsonError::BadUnicode);
                                    }
                                    self.i += 1;
                                    let next = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&next) {
                                        return Err(JsonError::BadUnicode);
                                    }
                                    let combined =
                                        0x10000 + ((cp - 0xD800) << 10) + (next - 0xDC00);
                                    char::from_u32(combined).ok_or(JsonError::BadUnicode)?
                                } else {
                                    return Err(JsonError::BadUnicode);
                                }
                            } else {
                                char::from_u32(cp).ok_or(JsonError::BadUnicode)?
                            };
                            let mut tmp = [0u8; 4];
                            buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        }
                        other => return Err(JsonError::BadEscape(other as char)),
                    }
                }
                _ => {
                    buf.push(c);
                    if buf.len() > MAX_STRING_LEN {
                        return Err(JsonError::StringTooLong {
                            max: MAX_STRING_LEN,
                        });
                    }
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.peek().ok_or(JsonError::Eof)?;
            self.i += 1;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(JsonError::BadUnicode),
            };
            v = v * 16 + d as u32;
        }
        Ok(v)
    }

    fn number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| JsonError::Eof)?;
        // 整数落 i64：判决、配额、序号全是定点整数，绕道 f64 只是白丢精度可见性。
        if !text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
            if let Ok(i) = text.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
        }
        text.parse::<f64>()
            .map(JsonValue::Real)
            .map_err(|_| JsonError::UnexpectedChar(text.chars().next().unwrap_or('\0')))
    }
}

/// 解析一个完整 JSON 值（拒绝尾随内容 —— 那通常是被截断或被拼接的信号）。
pub fn parse(input: &str) -> Result<JsonValue, JsonError> {
    // 容忍 UTF-8 BOM：Windows 上文本文件常被记事本/PowerShell 写成带 BOM 的，
    // 直接喂给解析器会在第 0 字节报「意外的字符」（真实机器上撞到过：策略文件
    // 显示「不是合法 JSON：意外的字符」，其实是 BOM，不是内容坏）。
    // 只剥开头这一个 BOM，不碰正文里的 U+FEFF（那是内容，不该被悄悄吃掉）。
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.is_empty() {
        return Err(JsonError::Empty);
    }
    let mut p = P::new(input);
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.i != p.b.len() {
        return Err(JsonError::Trailing);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_output_is_valid_json_shape() {
        let v = JsonValue::obj(vec![
            ("seq", JsonValue::int(7)),
            ("tier", JsonValue::str("V3")),
            ("evidence", JsonValue::Array(vec![JsonValue::int(1)])),
            ("reversible", JsonValue::Bool(true)),
        ]);
        assert_eq!(
            v.render(),
            r#"{"seq":7,"tier":"V3","evidence":[1],"reversible":true}"#
        );
    }

    #[test]
    fn escapes_quotes_backslash_and_control() {
        assert_eq!(escape("a\"b"), "\"a\\\"b\"");
        assert_eq!(escape("C:\\kit"), "\"C:\\\\kit\"");
        assert_eq!(escape("l\nf"), "\"l\\nf\"");
        assert_eq!(escape("\u{1}"), "\"\\u0001\"");
    }

    #[test]
    fn non_finite_real_becomes_null() {
        assert_eq!(JsonValue::Real(f64::NAN).render(), "null");
        assert_eq!(JsonValue::Real(1.5).render(), "1.5");
        assert_eq!(JsonValue::Null.render(), "null");
    }

    #[test]
    fn utf8_passes_through() {
        assert_eq!(escape("恶意样本"), "\"恶意样本\"");
    }

    #[test]
    fn parses_the_shapes_the_protocol_actually_uses() {
        let v = parse(r#"{"a":"b","n":42,"t":true,"z":null,"arr":[1,2,3]}"#).unwrap();
        assert_eq!(v.get("a").unwrap().as_str().unwrap(), "b");
        assert_eq!(v.get("n").unwrap().as_i64().unwrap(), 42);
        assert_eq!(v.get("t").unwrap(), &JsonValue::Bool(true));
        assert_eq!(v.get("z").unwrap(), &JsonValue::Null);
        assert_eq!(v.get("arr").unwrap().as_arr().unwrap().len(), 3);
        // 未知字段忽略，必需字段缺失报错
        assert!(v.get("nope").is_none());
        assert!(v.require("nope").is_err());
    }

    #[test]
    fn depth_and_size_limits_are_enforced() {
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 5), "]".repeat(MAX_DEPTH + 5));
        assert_eq!(parse(&deep).err(), Some(JsonError::TooDeep));
        // 恰好在上限内的嵌套必须能解 —— 上限存在不是为了把所有输入都拒掉
        let ok = format!("{}{}", "[".repeat(4), "]".repeat(4));
        assert!(parse(&ok).is_ok());

        let long = format!("\"{}\"", "x".repeat(MAX_STRING_LEN + 10));
        assert_eq!(
            parse(&long).err(),
            Some(JsonError::StringTooLong {
                max: MAX_STRING_LEN
            })
        );

        let many = format!("[{}]", vec!["1"; MAX_ARRAY_ELEMS + 1].join(","));
        assert!(matches!(
            parse(&many).err(),
            Some(JsonError::TooManyElements { .. })
        ));
    }

    #[test]
    fn rejects_trailing_content_and_garbage() {
        assert_eq!(parse("{} {}").err(), Some(JsonError::Trailing));
        assert_eq!(parse("").err(), Some(JsonError::Empty));
        assert_eq!(parse("  ").err(), Some(JsonError::Eof));
        assert_eq!(
            parse("{\"a\":}")
                .err()
                .map(|e| matches!(e, JsonError::UnexpectedChar(_))),
            Some(true)
        );
        // 少一个右括号不能算成功
        assert!(parse("[1,2").is_err());
        assert!(parse("{\"a\":\"b\"").is_err());
    }

    #[test]
    fn escapes_decode_to_the_same_text_python_writes() {
        let v = parse(r#"{"s":"A\"B\\C/D\u0041\u00e9\u4e2d"}"#).unwrap();
        assert_eq!(
            v.get("s").unwrap().as_str().unwrap(),
            "A\"B\\C/D\u{41}\u{e9}中"
        );
        // 代理对
        let emo = parse("\"\\ud83d\\ude00\"").unwrap();
        assert_eq!(emo.as_str().unwrap(), "\u{1f600}");
        // 落单的高代理必须报错，而不是悄悄替换成别的东西
        assert_eq!(parse("\"\\ud83d\"").err(), Some(JsonError::BadUnicode));
        assert_eq!(parse("\"\\q\"").err(), Some(JsonError::BadEscape('q')));
    }

    #[test]
    fn raw_multibyte_utf8_is_preserved_byte_for_byte() {
        let text = "中文标签\u{a0}NBSP";
        let input = format!("\"{text}\"");
        assert_eq!(parse(&input).unwrap().as_str().unwrap(), text);
    }

    /// 敌意输入的等价物：随机字节喂进去，只要求不 panic。
    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x0BAD_F00D_1234_5678u64;
        for round in 0..4000 {
            let mut s = String::new();
            let n = 1 + (round % 23);
            for _ in 0..n {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let alphabet: &[u8] = b"{}[]\",:\\u0f- \n";
                s.push(alphabet[(state >> 33) as usize % alphabet.len()] as char);
            }
            let _ = parse(&s);
        }
    }
}
