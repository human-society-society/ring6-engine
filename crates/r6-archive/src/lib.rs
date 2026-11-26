//! Ring6 归档解码器。
//!
//! ## 这一层解决的是什么
//! 引擎原来只把 gzip / xz / bzip2 / zstd / tar / 7z 当成"一种识别结果"：
//! `Kind` 认出来了，但 `is_container()` 里没有它们，连展开分派都进不去。
//! 于是引擎扫的是**压缩后那层接近随机的字节** —— 内容规则一条也命中不了，
//! 模型看到的是一段高熵数据。下游再把"零成员"当成"里面没东西"。
//!
//! 实测（43 件真实恶意 PE，各自套一层壳，同一套判据）：
//!
//! | 壳 | 检出 |
//! |---|---|
//! | 裸文件 | 43/43 |
//! | zip（store / deflate / ZipCrypto+口令） | 43/43 |
//! | tar | 2/43 |
//! | 7z（store） | 2/43 |
//! | gzip / xz / bzip2 / 7z（LZMA2）/ 7z（加密）/ zip（AES-256） | 0/43 |
//!
//! 这张表说明：能力缺口不在特征、不在模型，在**根本没能把壳打开**。
//!
//! ## 口径（I1）
//! 本 crate 只提供"解开"的能力，**不判断恶意**。解出来的字节原样交给上层递归扫描。
//! 截断、校验不符、方法不支持一律如实记账 —— 未实现与"里面没东西"必须是两回事，
//! 否则下游会把零成员当成事实，等于给这类容器开免检通道。

pub mod aeszip;
pub mod bzip2;
pub mod gzip;
pub mod lzma;
pub mod sevenz;
pub mod tar;
pub mod xz;
pub mod zstd;

/// 从容器里解出来的一个成员。
#[derive(Debug, Clone)]
pub struct Member {
    /// 成员名（容器里声明的）。可能含 `..` —— 上层要按 zip-slip 同一道门处理。
    pub name: String,
    pub data: Vec<u8>,
    /// 声明为加密且没解开。上层据此记"覆盖不到"，而不是"没有内容"。
    pub encrypted: bool,
}

/// 一次展开的结果：成员 + 记账。
#[derive(Debug, Clone, Default)]
pub struct Unpacked {
    pub members: Vec<Member>,
    /// 解压过程中的异常（截断、校验不符、方法不支持）。**必须上报**，不许吞。
    pub notes: Vec<String>,
}

impl Unpacked {
    pub fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    /// 头都不完整。
    Truncated,
    /// 认错了格式。
    BadMagic,
    /// 认得出但解不开（压缩方法不在支持面内）。
    UnsupportedMethod(String),
    /// 解压输出超预算（解压炸弹防线）。
    OutputLimitExceeded { limit: usize },
    /// 结构自相矛盾。
    Corrupt(&'static str),
}

impl core::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => write!(f, "数据截断"),
            Self::BadMagic => write!(f, "格式魔数不符"),
            Self::UnsupportedMethod(m) => write!(f, "不支持的压缩方法：{m}"),
            Self::OutputLimitExceeded { limit } => write!(f, "解压输出超出预算 {limit} 字节"),
            Self::Corrupt(w) => write!(f, "结构矛盾：{w}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

/// 成员名里的 `..` 或绝对路径（tar-slip，与 zip-slip 同一类）。
pub fn is_path_escape(name: &str) -> bool {
    if name.starts_with('/') || name.starts_with('\\') {
        return true;
    }
    // Windows 盘符
    let b = name.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return true;
    }
    name.split(['/', '\\']).any(|seg| seg == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_escape_detects_the_three_shapes() {
        assert!(is_path_escape("../../etc/passwd"));
        assert!(is_path_escape("/etc/passwd"));
        assert!(is_path_escape("C:\\Windows\\System32\\x.dll"));
        assert!(is_path_escape("a\\..\\b"));
        assert!(!is_path_escape("doc/word/document.xml"));
        assert!(!is_path_escape("..hidden"));
    }
}
