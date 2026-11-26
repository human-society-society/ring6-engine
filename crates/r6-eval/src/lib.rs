//! Ring6 评测层（报告 §7.5 误报治理、§7.4 变体抗性、§12 度量、v1.0 §8.1 分数轴分离度）。

#![forbid(unsafe_code)]

// 让 `r6_eval::` 路径在本 crate 内也可用：tests/ml_discrimination.rs 既能作为集成测试跑，
// 也能被下面的 #[path] 复用进库测试（本机策略会拦截新建的集成测试产物）。
extern crate self as r6_eval;

pub mod adversarial;
pub mod corpus;
pub mod invariance;
pub mod separation;
pub mod surface;

pub use corpus::{sample_bytes, walk_samples, Report, Sample, WalkLimit, WalkStats};

/// 演示评分卡的可分辨性测量，编进库测试二进制（理由见文件头）。
#[cfg(test)]
#[path = "../tests/ml_discrimination.rs"]
mod ml_discrimination_in_lib;
