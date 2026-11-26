//! Ring6 核心类型 —— 技术方案报告 §10 的单一真源。
//!
//! 判决、CARO 命名、检测对象、证据、内容版本都从这里出，跨进程/持久化/网络共用同一套定义，
//! 避免各层自己长出自己的 `enum`。

#![forbid(unsafe_code)]

pub mod detection;
pub mod json;
pub mod layout;
pub mod name;
pub mod verdict;

pub use detection::{ContentVersion, Detection, Evidence, EvidenceKind, FileRef, Matrix, TechRef};
pub use name::{ThreatName, ThreatNameError};
pub use verdict::{ActionTier, Layer, Score, Verdict, MUTABLE_ONLY_CAP};

/// 引擎内部统一使用的错误类型别名。
pub type Result<T, E = crate::detection::DetectionError> = std::result::Result<T, E>;
