//! Base64 与它周边那几个解码原语（报告 §7.7.2 的"解码混淆"前置）。
//!
//! 为什么自研：这一层没有第三方依赖的位置（§13.1），而它的输出会直接喂给 S2 规则匹配 ——
//! 解错了不是"少一条命中"，是"规则打在错的字节上"，那种错在评测里表现为随机漏检。
//! 所以正确性由 CPython `base64`/`codecs` 生成的 fixture 认定（`tests/oracle_b64.rs`）。
//!
//! 三条纪律：
//! - **输出有上限**：`-EncodedCommand` 的 payload 可以是几 MB，解码器不许变成内存放大器。
//! - **非法字符即失败**，不做"跳过坏字符继续"的宽容解码。宽容解码会把垃圾解成"看起来像文本"
//!   的东西，进而让规则命中幻觉 —— 那比漏检更难查。
//! - **不猜编码**：UTF-16LE 与 UTF-8 的分野由调用方（PowerShell 语义）决定，这里只提供两种解码。

#![allow(clippy::cast_possible_truncation)]
// 位运算里 u32→u8 是刻意的截断
// 同 r6-hash/md5.rs：`as_chunks::<N>()` 在不整除长度上 panic，而解码器的输入永远是不可信字节流。
#![allow(clippy::chunks_exact_to_as_chunks)]

/// 标准表 + URL-safe 变体（`-_` 当作 `+/`）。混用不常见但见过，两者都收；
/// **其他字符一律拒绝** —— 宽容解码会把垃圾解成"看起来像文本"的东西，进而让规则命中幻觉。
fn sextet(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// 是否空白（换行折断是 base64 的常规写法）。
fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum B64Error {
    /// 出现字母表之外的字符
    BadChar(u8),
    /// 长度不是 4 的倍数（去掉空白后）
    BadLength {
        len: usize,
    },
    /// 尾部 padding 与实际位数矛盾（例如 `AB=D`）
    BadPadding,
    Empty,
    TooLarge {
        max: usize,
    },
}

impl std::fmt::Display for B64Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use B64Error::*;
        match self {
            BadChar(c) => write!(f, "非法字符 {c:#04x}"),
            BadLength { len } => write!(f, "去空白后长度 {len} 不是 4 的倍数"),
            BadPadding => f.write_str("padding 与位数矛盾"),
            Empty => f.write_str("空输入"),
            TooLarge { max } => write!(f, "解码结果超过上限 {max} 字节"),
        }
    }
}

impl std::error::Error for B64Error {}

/// 严格解码。`max_out` 是硬上限（超限即错误，不是截断）。
pub fn decode(input: &[u8], max_out: usize) -> Result<Vec<u8>, B64Error> {
    let mut clean: Vec<u8> = Vec::with_capacity(input.len());
    for &c in input {
        if is_ws(c) {
            continue;
        }
        if sextet(c).is_none() && c != b'=' {
            return Err(B64Error::BadChar(c));
        }
        clean.push(c);
    }
    if clean.is_empty() {
        return Err(B64Error::Empty);
    }
    let pad = clean.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return Err(B64Error::BadPadding);
    }
    let body = &clean[..clean.len() - pad];
    // '=' 只允许出现在尾部。中段出现时报 padding 错而不是"非法字符"——
    // 后者会让排查的人以为是字母表问题，其实是结构问题。
    if body.contains(&b'=') {
        return Err(B64Error::BadPadding);
    }
    let rem = body.len() % 4;
    if rem == 1 {
        // 6n 位无法凑成整字节：结构性非法，不是"少一位"
        return Err(B64Error::BadLength { len: clean.len() });
    }
    // 有 padding 时，padding 位数必须与数据位数严格配套（`AAAA=` 是"多余填充"，`Zg=` 是
    // "填充不足"）。**没有 padding 则宽容**：混淆样本经常省掉 `=`，拒绝它们等于放过一整类投递。
    if pad > 0 && pad != 4 - rem {
        return Err(B64Error::BadPadding);
    }
    let out_len = body.len() * 3 / 4;
    if out_len > max_out {
        return Err(B64Error::TooLarge { max: max_out });
    }
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in body {
        let Some(v) = sextet(c) else {
            return Err(B64Error::BadChar(c));
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// PowerShell `-EncodedCommand` 的 payload 是 UTF-16LE 文本。
pub fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// UTF-16BE（少见，但 JScript/VBScript 的某些投递形态会用到）
pub fn utf16be_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// 解 `\xNN`（JavaScript、PowerShell 反引号形式、C 风格）为字节。
///
/// 只处理**连续**的转义串：`"\x68\x74\x74\x70"` → `http`。混合文本（`\x68ello`）
/// 只取开头的连续段，因为那才是把字符串"拆开写"的真实形态。
pub fn decode_hex_escapes(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < b.len() && b[i] == b'\\' && (b[i + 1] == b'x' || b[i + 1] == b'X') {
        let hi = (b[i + 2] as char).to_digit(16)?;
        let lo = (b[i + 3] as char).to_digit(16)?;
        out.push(((hi * 16 + lo) & 0xff) as u8);
        i += 4;
    }
    (!out.is_empty()).then_some(out)
}

/// 解 `%NN`（URL 编码）为字节。同样只取连续段。
pub fn decode_percent(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 < b.len() && b[i] == b'%' {
        let hi = (b[i + 1] as char).to_digit(16)?;
        let lo = (b[i + 2] as char).to_digit(16)?;
        out.push(((hi * 16 + lo) & 0xff) as u8);
        i += 3;
    }
    (!out.is_empty()).then_some(out)
}

/// 从一段文本里抓出所有十进制整数（`,` 或空白分隔）。用于 `String.fromCharCode(...)`
/// 与 `Chr(72)&Chr(116)` 这类拼接。上限 `max` 防止敌意输入把整数列表撑成内存放大。
pub fn decimal_numbers(text: &str, max: usize) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur: u64 = 0;
    let mut any = false;
    for &c in text.as_bytes() {
        if c.is_ascii_digit() {
            cur = cur.saturating_mul(10).saturating_add((c - b'0') as u64);
            any = true;
        } else {
            if any {
                out.push(cur.min(u16::MAX as u64) as u32);
                if out.len() >= max {
                    return out;
                }
            }
            cur = 0;
            any = false;
        }
    }
    if any && out.len() < max {
        out.push(cur.min(u16::MAX as u64) as u32);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_vectors_round_trip() {
        // RFC 4648 的官方测试向量，逐条对（这是格式的最小完备集）
        let cases: &[(&str, &[u8])] = &[
            ("", b""),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
            ("Zm9vYmE=", b"fooba"),
            ("Zm9vYmFy", b"foobar"),
        ];
        for (enc, want) in cases {
            if enc.is_empty() {
                assert_eq!(decode(b"", 1024), Err(B64Error::Empty));
                continue;
            }
            assert_eq!(decode(enc.as_bytes(), 1024).unwrap(), *want, "{enc}");
            // 不带 padding 也必须能解（混淆样本经常省掉 =）
            let unpadded = enc.trim_end_matches('=');
            assert_eq!(
                decode(unpadded.as_bytes(), 1024).unwrap(),
                *want,
                "{unpadded}"
            );
        }
    }

    #[test]
    fn rejects_structural_violations_instead_of_guessing() {
        assert_eq!(decode(b"A", 64).err(), Some(B64Error::BadLength { len: 1 }));
        assert_eq!(decode(b"A=B=", 64).err(), Some(B64Error::BadPadding));
        assert_eq!(decode(b"AAAA=", 64).err(), Some(B64Error::BadPadding));
        assert_eq!(decode(b"ab!d", 64).err(), Some(B64Error::BadChar(b'!')));
        assert_eq!(decode(b"AB==", 64).unwrap(), vec![0x00]);
        // 上限是错误，不是截断
        let big = "QUJD".repeat(400);
        assert!(matches!(
            decode(big.as_bytes(), 16),
            Err(B64Error::TooLarge { .. })
        ));
    }

    /// 边界表由 CPython `base64.b64decode(..., validate=True)` 认定（2026-10 实测），
    /// 不是我照着 RFC 想出来的：`validate=True` 下 Python 对每条给出的结论见注释。
    #[test]
    fn edge_cases_match_cpython_validate_true() {
        // Python: ERR "Excess padding not allowed"
        assert!(decode(b"AAAA=", 64).is_err());
        // Python: ERR "Discontinuous padding not allowed"
        assert!(decode(b"A=B=", 64).is_err());
        // Python: ERR "Leading padding not allowed"
        assert!(decode(b"====", 64).is_err());
        // Python: ERR "number of data characters (1) cannot be 1 more than a multiple of 4"
        assert!(decode(b"A===", 64).is_err());
        // Python: OK b'\x00'
        assert_eq!(decode(b"AB==", 64).unwrap(), vec![0x00]);
        // Python: OK b'\x00\x00\x00'
        assert_eq!(decode(b"AAAA", 64).unwrap(), vec![0, 0, 0]);
        // Python: OK b'\x00\x00'
        assert_eq!(decode(b"AAA=", 64).unwrap(), vec![0, 0]);
        // Python: ERR "Incorrect padding" —— 但我们**刻意比 Python 宽容**：
        // 混淆样本经常省掉 `=`，按 Python 的严格度拒绝等于放过一整类投递。
        // 这条差异是有意的，写在这里是为了让它不会被人当成 bug "修好"。
        assert_eq!(decode(b"Zg", 64).unwrap(), b"f".to_vec());
        assert_eq!(decode(b"Zg=", 64).err(), Some(B64Error::BadPadding));
    }

    #[test]
    fn whitespace_and_url_safe_alphabet_are_tolerated() {
        let wrapped = "Zm9v\nYmFy\r\n";
        assert_eq!(decode(wrapped.as_bytes(), 64).unwrap(), b"foobar");
        // URL-safe 的 `-_` 是 `+/` 的**别名**（刻意容忍：混淆样本两种都见过）。
        // 代价是含 `-_` 的普通文本也可能成为候选，所以调用侧必须配合
        // "≥24 字符 + 解出来像文本"两道过滤（见 `deob::base64_blobs`）。
        assert_eq!(
            decode(b"PD8+AA==", 64).unwrap(),
            decode(b"PD8-AA==", 64).unwrap()
        );
        assert!(decode(b"ab!d", 64).is_err(), "真正的非法字符必须被拒");
    }

    #[test]
    fn utf16_payloads_decode_to_the_command_text() {
        let payload = "Get-Process";
        let mut bytes = Vec::new();
        for u in payload.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(utf16le_to_string(&bytes), payload);
        // 奇数字节：最后半个码元必须被丢弃，而不是补零凑出一个假字符
        bytes.pop();
        let truncated = utf16le_to_string(&bytes);
        assert_eq!(truncated, "Get-Proces");
        assert!(
            !truncated.contains(char::REPLACEMENT_CHARACTER),
            "不许用替换字符把截断藏起来"
        );
    }

    #[test]
    fn escape_run_decoders_only_take_contiguous_runs() {
        assert_eq!(
            decode_hex_escapes(r"\x68\x74\x74\x70").unwrap(),
            b"http".to_vec()
        );
        assert_eq!(
            decode_hex_escapes(r"\x68ello").unwrap(),
            b"h".to_vec(),
            "混合文本只取开头的连续段"
        );
        assert!(decode_hex_escapes("no escapes here").is_none());
        assert_eq!(decode_percent("%68%74%74%70").unwrap(), b"http".to_vec());
        // 不完整的转义不许 panic，也不许解出半个字节
        assert!(decode_hex_escapes(r"\x6").is_none());
        assert!(decode_percent("%6").is_none());
    }

    #[test]
    fn number_extraction_is_bounded() {
        assert_eq!(
            decimal_numbers("104,116,116,112", 64),
            vec![104, 116, 116, 112]
        );
        assert_eq!(decimal_numbers("72 & 116", 64), vec![72, 116]);
        assert_eq!(decimal_numbers("", 64), Vec::<u32>::new());
        // 上限生效：不许把敌意的超长列表变成内存放大
        let long = "9,".repeat(500);
        assert_eq!(decimal_numbers(&long, 8).len(), 8);
        // 超大数字被夹到 u16，不允许溢出成小值
        assert_eq!(decimal_numbers("99999999999", 4), vec![65535]);
    }
}
