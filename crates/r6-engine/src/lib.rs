//! Ring6 本地轨引擎 —— 报告 §7.1 的检测管线编排 + §7.10 的判决融合。
//!
//! 分工刻意的窄：
//! - [`scan`] 负责"取结论"：L0 路由、S1/S2/S7 裁决、PE 静态启发、容器两跳展开；
//! - [`fuse`] 负责"下判断"：全项目只有它能把分数变成动作档（V0–V4）。
//!
//! 本地轨是自足的另一半含义在这里：**云端缺席时这条链完整可用**（§8.2）。本模块不引用任何
//! 网络类型，`Layer::Cloud` 的贡献由并行轨在编排层之外注入，融合规则对两轨一视同仁。

#![forbid(unsafe_code)]

// 让 `r6_engine::` 路径在本 crate 内也可用：tests/pipeline.rs 因此既能作为集成测试跑，
// 也能被下面的 #[path] 复用进库测试（本机策略会拦截新建的集成测试产物）。
extern crate self as r6_engine;

pub mod basis;
pub mod dde;
pub mod external_behavior;
pub mod fuse;
pub mod insight;
pub mod model_gate;
/// L9 非 PE 结构判据层：ELF/Mach-O/文本的结构观测与覆盖缺口声明。
pub mod nonpe;
pub mod profile;
pub mod scan;

pub use fuse::{fuse, Admission, Contribution, FusePolicy, Fused, Strength, STRONG_LITERAL_WEIGHT};
pub use scan::{
    Context, Engine, EngineConfig, LayerMask, RulesMode, ScanError, ScanResult, Scanned,
};

/// 端到端编排测试（含 S4 结构化锚点）。同样编进库测试二进制，理由见上。
#[cfg(test)]
#[path = "../tests/pipeline.rs"]
mod pipeline_in_lib;

/// CAB 成员内容的字节级对账（fixture 由 makecab + CPython 生成），编进库测试二进制。
#[cfg(test)]
#[path = "../tests/cab_expansion.rs"]
mod cab_expansion_in_lib;

/// L4 脱壳在编排层的那一半（夹具复用 r6-emu 的 MASM 自解码 PE），编进库测试二进制。
#[cfg(test)]
#[path = "../tests/l4_unpack.rs"]
mod l4_unpack_in_lib;

/// OLE/CFB 容器在编排层的那一半（夹具来自 r6-cfb 并由 olefile 回读校验），编进库测试二进制。
#[cfg(test)]
#[path = "../tests/ole_container.rs"]
mod ole_container_in_lib;

/// 宏求值面在编排层的验收（夹具来自 r6-vba 并由 olevba 逐字节校验），编进库测试二进制。
#[cfg(test)]
#[path = "../tests/vba_face.rs"]
mod vba_face_in_lib;
