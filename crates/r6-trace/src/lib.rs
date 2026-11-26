//! `r6-trace` —— 行为轨迹契约（L5 / L6 共用）。
//!
//! # 这个 crate 解决什么
//!
//! `docs/设计对照审查-2026-11-26.md` 记了两个事实：`Layer::Sandbox` 从来没有生产者，
//! `EvidenceKind::BehaviorTrace` 只有消费端。也就是说「L5 行为层」到今天一次都没跑过 ——
//! 对它的任何效果评价都没有分母。
//!
//! 补生产者的第一步不是写 ETW 消费者，而是**定契约**：三个生产者（普通 ETW、
//! minifilter 驱动事件、合成夹具）说同一种话，规则才能只写一遍、才能跨机器比较。
//!
//! # 不做什么（与本 crate 的边界一样重要）
//!
//! - **不采集**：没有 ETW / FFI / Windows 依赖。采集器是外部生产者，符合 I14。
//! - **不判决**：输出只有 [`ChainHit`]，转成证据后走 `r6-engine::external_behavior`
//!   的注入通道，默认 `Indicative`，不改 tier。
//! - **不落盘**：`TraceEvent` 的字段全是闭集标签与哈希，没有路径、命令行、URL 原文。
//! - **不跨来源匹配**：一个 [`Tracer`] 只吃一个 [`Source`]；两个来源是独立证据，
//!   不得互证（V1.23 §6）。
//!
//! # 上游文档
//!
//! `docs/L4-L5-L6与行为链-分层规格与当次读数-2026-11-26.md` §3/§5。

pub mod chain;
pub mod event;
pub mod graph;
pub mod ingest;

pub use chain::{group_by_source, ChainHit, ChainRule, Step, TraceConfig, TraceStats, Tracer};
pub use event::{
    EventKind, Ext, HostClass, ModuleClass, PathClass, ProcClass, RegClass, ScriptEngine, Source,
    TraceEvent,
};
pub use graph::{GraphConfig, GraphEvent, Node, ProcessGraph};
pub use ingest::{parse_line, parse_stream, IngestError};
