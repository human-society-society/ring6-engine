//! CARO 风格威胁命名：`{类型}:{平台}/{家族}.{变体}`（报告 §8.3、§7.6）。
//!
//! 结构遵循 Microsoft 公开命名口径（Type/Platform/Family/Variant），与 MalwareBazaar 的
//! `signature` 字段做映射时，家族名对不上就落 `Generic`，绝不臆造具体家族。

use std::fmt::{self, Display, Write as _};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatNameError {
    MissingSeparatorColon,
    MissingSeparatorSlash,
    EmptyField(&'static str),
    UnknownType(String),
    UnknownPlatform(String),
    IllegalChar {
        field: &'static str,
        ch: char,
    },
    TooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
}

impl Display for ThreatNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSeparatorColon => f.write_str("缺少 `:` 分隔符"),
            Self::MissingSeparatorSlash => f.write_str("缺少 `/` 分隔符"),
            Self::EmptyField(name) => write!(f, "字段 {name} 为空"),
            Self::UnknownType(t) => write!(f, "未知威胁类型 {t:?}"),
            Self::UnknownPlatform(p) => write!(f, "未知平台 {p:?}"),
            Self::IllegalChar { field, ch } => write!(f, "字段 {field} 含非法字符 {ch:?}"),
            Self::TooLong { field, len, max } => {
                write!(f, "字段 {field} 长度 {len} 超过上限 {max}")
            }
        }
    }
}

impl std::error::Error for ThreatNameError {}

/// 威胁类型词。集合是 CARO/微软公开类型词的子集，新增需同步 §12 的评测口径。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThreatType {
    Backdoor,
    Bootkit,
    Downloader,
    Exploit,
    Hacktool,
    Heuristic,
    Keylogger,
    Macro,
    Miner,
    NotVirus,
    PotentiallyUnwanted,
    Ransom,
    Rootkit,
    Screenlock,
    Stealer,
    Trojan,
    VirTool,
    Worm,
}

impl ThreatType {
    pub const ALL: &'static [ThreatType] = &[
        ThreatType::Backdoor,
        ThreatType::Bootkit,
        ThreatType::Downloader,
        ThreatType::Exploit,
        ThreatType::Hacktool,
        ThreatType::Heuristic,
        ThreatType::Keylogger,
        ThreatType::Macro,
        ThreatType::Miner,
        ThreatType::NotVirus,
        ThreatType::PotentiallyUnwanted,
        ThreatType::Ransom,
        ThreatType::Rootkit,
        ThreatType::Screenlock,
        ThreatType::Stealer,
        ThreatType::Trojan,
        ThreatType::VirTool,
        ThreatType::Worm,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Backdoor => "Backdoor",
            Self::Bootkit => "Bootkit",
            Self::Downloader => "Downloader",
            Self::Exploit => "Exploit",
            Self::Hacktool => "Hacktool",
            Self::Heuristic => "Heuristic",
            Self::Keylogger => "Keylogger",
            Self::Macro => "Macro",
            Self::Miner => "Miner",
            Self::NotVirus => "Not-a-virus",
            Self::PotentiallyUnwanted => "PUA",
            Self::Ransom => "Ransom",
            Self::Rootkit => "Rootkit",
            Self::Screenlock => "Screenlock",
            Self::Stealer => "Stealer",
            Self::Trojan => "Trojan",
            Self::VirTool => "VirTool",
            Self::Worm => "Worm",
        }
    }
}

impl Display for ThreatType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThreatType {
    type Err = ThreatNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|t| t.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| ThreatNameError::UnknownType(s.to_owned()))
    }
}

/// 平台词。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    Win32,
    Win64,
    DotNet,
    Js,
    Vbs,
    Vba,
    PowerShell,
    Html,
    Php,
    Python,
    Java,
    Linux,
    AndroidOs,
    MacOs,
    Multi,
}

impl Platform {
    pub const ALL: &'static [Platform] = &[
        Platform::Win32,
        Platform::Win64,
        Platform::DotNet,
        Platform::Js,
        Platform::Vbs,
        Platform::Vba,
        Platform::PowerShell,
        Platform::Html,
        Platform::Php,
        Platform::Python,
        Platform::Java,
        Platform::Linux,
        Platform::AndroidOs,
        Platform::MacOs,
        Platform::Multi,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Win32 => "Win32",
            Self::Win64 => "Win64",
            Self::DotNet => "NET",
            Self::Js => "JS",
            Self::Vbs => "VBScript",
            Self::Vba => "VBA",
            Self::PowerShell => "PS1",
            Self::Html => "HTML",
            Self::Php => "PHP",
            Self::Python => "PY",
            Self::Java => "Java",
            Self::Linux => "Linux",
            Self::AndroidOs => "AndroidOS",
            Self::MacOs => "macOS",
            Self::Multi => "Multi",
        }
    }
}

impl Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = ThreatNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| ThreatNameError::UnknownPlatform(s.to_owned()))
    }
}

const FAMILY_MAX: usize = 32;
const VARIANT_MAX: usize = 16;

fn validate_token(
    value: &str,
    field: &'static str,
    max: usize,
    allow_dot: bool,
) -> Result<(), ThreatNameError> {
    if value.is_empty() {
        return Err(ThreatNameError::EmptyField(field));
    }
    if value.len() > max {
        return Err(ThreatNameError::TooLong {
            field,
            len: value.len(),
            max,
        });
    }
    for ch in value.chars() {
        let ok = ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || (allow_dot && ch == '.');
        if !ok {
            return Err(ThreatNameError::IllegalChar { field, ch });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ThreatName {
    pub kind: ThreatType,
    pub platform: Platform,
    pub family: String,
    pub variant: Option<String>,
}

impl ThreatName {
    pub fn new(
        kind: ThreatType,
        platform: Platform,
        family: impl Into<String>,
        variant: Option<impl Into<String>>,
    ) -> Result<Self, ThreatNameError> {
        let family = family.into();
        validate_token(&family, "family", FAMILY_MAX, false)?;
        let variant = match variant {
            Some(v) => {
                let v = v.into();
                validate_token(&v, "variant", VARIANT_MAX, true)?;
                Some(v)
            }
            None => None,
        };
        Ok(Self {
            kind,
            platform,
            family,
            variant,
        })
    }

    /// 启发式的合法兜底名（报告 §7.7.3：无家族证据不冒充具体家族）。
    pub fn heuristic(platform: Platform) -> Self {
        Self {
            kind: ThreatType::Heuristic,
            platform,
            family: "Generic".into(),
            variant: None,
        }
    }

    pub fn canonical(&self) -> String {
        let mut out = String::with_capacity(
            self.kind.as_str().len() + self.platform.as_str().len() + self.family.len() + 4,
        );
        let _ = write!(out, "{}:{}/{}", self.kind, self.platform, self.family);
        if let Some(v) = &self.variant {
            let _ = write!(out, ".{v}");
        }
        out
    }
}

impl FromStr for ThreatName {
    type Err = ThreatNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (type_part, rest) = s
            .split_once(':')
            .ok_or(ThreatNameError::MissingSeparatorColon)?;
        let (platform_part, name_part) = rest
            .split_once('/')
            .ok_or(ThreatNameError::MissingSeparatorSlash)?;
        let (family, variant) = match name_part.split_once('.') {
            Some((f, v)) => (f, Some(v)),
            None => (name_part, None),
        };
        Self::new(type_part.parse()?, platform_part.parse()?, family, variant)
    }
}

impl Display for ThreatName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_canonical() {
        for s in [
            "Trojan:Win32/Wacatac.B",
            "Ransom:Win64/Wanna.A1",
            "Heuristic:Win32/Generic",
            "PUA:Win32/ClickSor",
            "Not-a-virus:JS/AdBrowse",
            "Bootkit:Win32/BlackLotus",
        ] {
            let parsed: ThreatName = s.parse().expect("should parse");
            assert_eq!(parsed.canonical(), s, "round trip broke on {s}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(ThreatName::new(ThreatType::Trojan, Platform::Win32, "", None::<String>).is_err());
        assert!(ThreatName::new(
            ThreatType::Trojan,
            Platform::Win32,
            "Bad Name",
            None::<String>
        )
        .is_err());
        assert!(ThreatName::new(
            ThreatType::Trojan,
            Platform::Win32,
            "A".repeat(33),
            None::<String>
        )
        .is_err());
        assert!("Nope:Win32/X".parse::<ThreatName>().is_err());
        assert!("Trojan:Win95/X".parse::<ThreatName>().is_err());
        assert!("TrojanWin32/X".parse::<ThreatName>().is_err());
        assert!("Trojan:Win32X".parse::<ThreatName>().is_err());
    }

    #[test]
    fn variant_may_contain_dot_but_family_may_not() {
        assert!(ThreatName::new(ThreatType::Trojan, Platform::Win32, "Fan", Some("1.2a")).is_ok());
        assert!(
            ThreatName::new(ThreatType::Trojan, Platform::Win32, "Fan.X", None::<String>).is_err()
        );
    }

    #[test]
    fn heuristic_fallback_is_valid() {
        let n = ThreatName::heuristic(Platform::Win32);
        assert_eq!(n.canonical(), "Heuristic:Win32/Generic");
        assert_eq!(n.canonical().parse::<ThreatName>().unwrap(), n);
    }
}
