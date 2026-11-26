//! 短链规则与匹配。
//!
//! # 什么是"短链"
//!
//! 行为链不追长链命中率（`V1.23 §6` 的"明确不做"）。本期只做**两到三步**、
//! 同一谱系、时间窗内、有序的原子事件序列。理由：短链的每一步都能被单独证伪，
//! 而长链的误报会沿着步骤数量指数增长 —— 在还没有真实运行时语料之前，
//! 长链只会生产"看起来很像"的证据。
//!
//! # 三条纪律
//!
//! 1. **不跨谱系拼接**：链上的每个事件都必须属于同一个 root 的谱系。
//!    否则"两个不相关的进程各做一半"会被读成一条攻击链。
//! 2. **不在两个来源间拼**：ETW 与驱动事件的时间基准不同源，混着匹配会把顺序搞错。
//! 一个 `Tracer` 只吃一个 [`Source`]。
//! 3. **不猜**：缺步就是没命中。没有"差不多"这种判定。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::event::{EventKind, HostClass, ModuleClass, PathClass, ProcClass, RegClass, Source, TraceEvent};
use crate::graph::{GraphConfig, ProcessGraph};

/// 链上的一步。谓词只描述**类别**，不描述具体路径/名字。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// 写文件落在这个类别，且扩展名具备执行能力（`Ext::is_executable_payload`）。
    WriteExecutablePayload { class: PathClass },
    /// 写文件落在任意类别（用于"先落盘再说"的弱形态，本期不单独用）。
    Write { class: PathClass },
    /// 加载了无签名/签名无效的模块。
    LoadUnsigned,
    /// 写自启/劫持类注册表。
    WriteReg { class: RegClass },
    /// 连公网。
    ConnectPublic,
    /// 生出指定类别的子进程。
    ChildOf { class: ProcClass },
    /// 产生脚本块。
    Script,
}

impl Step {
    /// 给报告用的一句话。**不许**出现路径。
    pub const fn label(self) -> &'static str {
        match self {
            Step::WriteExecutablePayload { .. } => "写可执行载荷",
            Step::Write { .. } => "写文件",
            Step::LoadUnsigned => "加载无签名模块",
            Step::WriteReg { .. } => "写敏感注册表",
            Step::ConnectPublic => "连公网",
            Step::ChildOf { .. } => "生子进程",
            Step::Script => "执行脚本块",
        }
    }

    fn matches(self, kind: &EventKind) -> bool {
        match (self, kind) {
            (
                Step::WriteExecutablePayload { class },
                EventKind::FileWrite {
                    class: c, ext, ..
                },
            ) => *c == class && ext.is_executable_payload(),
            (Step::Write { class }, EventKind::FileWrite { class: c, .. }) => *c == class,
            (Step::LoadUnsigned, EventKind::ImageLoad { class }) => *class == ModuleClass::Unsigned,
            (Step::WriteReg { class }, EventKind::RegWrite { class: c }) => *c == class,
            (Step::ConnectPublic, EventKind::NetConnect { host, .. }) => *host == HostClass::Public,
            (Step::ChildOf { class }, EventKind::ProcStart { class: c, .. }) => *c == class,
            (Step::Script, EventKind::ScriptBlock { .. }) => true,
            _ => false,
        }
    }
}

/// 一条短链规则。
#[derive(Debug, Clone)]
pub struct ChainRule {
    pub id: &'static str,
    /// 输出的行为码（进 `external_behavior` 的闭合集，带 source）。
    pub code: &'static str,
    /// 链的起点：root 进程必须是这个类别。
    pub root_class: ProcClass,
    /// 时间窗（毫秒），从 root 创建算起。
    pub window_ms: i64,
    pub steps: &'static [Step],
    /// 命中时给出的置信度（千分制，`Indicative` 用）。
    pub confidence_permille: u16,
}

/// 一次命中。字段是**证据的形状**：谁（sha256）、哪条规则、什么时候、看到几步。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHit {
    pub rule_id: &'static str,
    pub code: &'static str,
    pub root_pid: u32,
    /// root 映像 sha256。拿不到就是 `None` —— 没有它这条证据**无法绑定到文件**，
    /// 调用方应当据此降级（只记录，不进判决）。
    pub root_sha256: Option<[u8; 32]>,
    pub root_class: ProcClass,
    pub at_ms: i64,
    pub source: Source,
    pub steps_seen: usize,
    pub confidence_permille: u16,
    pub note: String,
}

#[derive(Debug, Clone, Copy)]
pub struct TraceConfig {
    pub graph: GraphConfig,
    /// 事件缓冲条数。窗口匹配只看这一段 —— 所以它必须 ≥ 单条链可能产生的事件数。
    pub max_events: usize,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            graph: GraphConfig::default(),
            max_events: 2048,
        }
    }
}

/// 轨迹引擎：吃事件、维护谱系、跑规则。
///
/// **一个实例只吃一个来源**（`new` 时固定）。跨来源混着匹配会把时间顺序搞错，
/// 而 V1.23 §6 已经裁决两个来源是独立证据源 —— 它们该各自出证据，再在融合层比。
pub struct Tracer {
    source: Source,
    graph: ProcessGraph,
    events: VecDeque<TraceEvent>,
    rules: Vec<ChainRule>,
    /// 去重键：`(rule_id, root_pid, root_start_ms)`。PID 复用会让同一 PID 出现两条真链，
    /// 用 `root_start_ms` 分开；同一条链的后续事件不再重复产出。
    fired: BTreeSet<(&'static str, u32, i64)>,
    hits: Vec<ChainHit>,
    /// 事件缓冲上限。与 `TraceConfig::max_events` 同值，独立存一份是因为
    /// 匹配循环要用它，不该在热路径上再穿一层配置。
    max_events: usize,
}

impl Tracer {
    pub fn new(source: Source, cfg: TraceConfig, rules: Vec<ChainRule>) -> Self {
        Self {
            source,
            graph: ProcessGraph::new(cfg.graph),
            events: VecDeque::new(),
            rules,
            fired: BTreeSet::new(),
            hits: Vec::new(),
            max_events: cfg.max_events.max(1),
        }
    }

    /// 默认规则集（本期两条）。后续扩展必须各带一条证伪测试。
    pub fn default_rules() -> Vec<ChainRule> {
        vec![
            // 办公文档 → 写启动项的可执行载荷。钓鱼文档最常见的落地路径。
            ChainRule {
                id: "chain.office_to_startup_payload",
                code: "chain.office_startup_payload",
                root_class: ProcClass::Office,
                window_ms: 30_000,
                steps: &[Step::WriteExecutablePayload {
                    class: PathClass::Startup,
                }],
                confidence_permille: 700,
            },
            // 办公文档 → 生脚本宿主 → 连公网 → 落 temp 可执行载荷。
            ChainRule {
                id: "chain.office_script_download",
                code: "chain.download_execute",
                root_class: ProcClass::Office,
                window_ms: 60_000,
                steps: &[
                    Step::ChildOf {
                        class: ProcClass::Script,
                    },
                    Step::ConnectPublic,
                    Step::WriteExecutablePayload {
                        class: PathClass::Temp,
                    },
                ],
                confidence_permille: 800,
            },
        ]
    }

    pub fn graph(&self) -> &ProcessGraph {
        &self.graph
    }

    /// 喂一条事件，返回**本次新产生**的命中（可能为空）。
    ///
    /// 复杂度：每条事件最多扫 `max_events` 条缓冲 × 规则数 × 步数。
    /// 默认 2048 × 2 × 3 ≈ 1.2 万次比较 —— 每秒几十条事件的量级下可以忽略。
    /// 若将来规则变多，先做"事件类型 → 候选规则"的索引，不要先调小窗口。
    pub fn ingest(&mut self, ev: TraceEvent) -> Vec<ChainHit> {
        match &ev.kind {
            EventKind::ProcStart {
                ppid,
                class,
                image_sha256,
                session,
            } => {
                let _ = self.graph.on_start(
                    ev.pid,
                    *ppid,
                    *class,
                    *image_sha256,
                    *session,
                    ev.at_ms,
                );
            }
            EventKind::ProcExit { .. } => {
                self.graph.on_exit(ev.pid);
                // 退出事件不推进任何链，直接入缓冲后返回。
                self.push(ev);
                return Vec::new();
            }
            _ => {
                self.graph.touch(ev.pid, ev.at_ms);
            }
        }
        self.push(ev);
        self.evaluate()
    }

    /// 取走累计命中（调用方批量转证据）。
    pub fn take_hits(&mut self) -> Vec<ChainHit> {
        std::mem::take(&mut self.hits)
    }

    fn push(&mut self, ev: TraceEvent) {
        self.events.push_back(ev);
        while self.events.len() > self.max_events {
            self.events.pop_front();
        }
    }

    fn evaluate(&mut self) -> Vec<ChainHit> {
        let Some(last) = self.events.back().cloned() else {
            return Vec::new();
        };
        let Some(root) = self.graph.root_of(last.pid) else {
            return Vec::new();
        };
        let Some(root_node) = self.graph.get(root).cloned() else {
            return Vec::new();
        };
        let lineage: BTreeSet<u32> = self.graph.lineage(root).into_iter().collect();
        let mut out = Vec::new();

        for rule in &self.rules {
            if root_node.class != rule.root_class {
                continue;
            }
            // 起点必须在窗口内：root 创建时间就是链的锚。
            if last.at_ms.saturating_sub(root_node.start_ms) > rule.window_ms {
                continue;
            }
            let key = (rule.id, root, root_node.start_ms);
            if self.fired.contains(&key) {
                continue;
            }
            let steps_seen = self.match_rule(rule, root, &lineage, root_node.start_ms, last.at_ms);
            if steps_seen < rule.steps.len() {
                continue;
            }
            self.fired.insert(key);
            let hit = ChainHit {
                rule_id: rule.id,
                code: rule.code,
                root_pid: root,
                root_sha256: root_node.image_sha256,
                root_class: root_node.class,
                at_ms: last.at_ms,
                source: self.source,
                steps_seen,
                confidence_permille: rule.confidence_permille,
                note: render_note(rule, root_node.class),
            };
            self.hits.push(hit.clone());
            out.push(hit);
        }
        out
    }

    /// 贪心有序匹配：对固定序列，找"最早满足的下一步"是充分的
    /// （步骤之间没有重叠/互斥约束）。返回匹配到的步数。
    fn match_rule(
        &self,
        rule: &ChainRule,
        root: u32,
        lineage: &BTreeSet<u32>,
        start_ms: i64,
        now_ms: i64,
    ) -> usize {
        let lo = now_ms.saturating_sub(rule.window_ms);
        let mut idx = 0usize;
        for ev in self.events.iter() {
            if idx >= rule.steps.len() {
                break;
            }
            if ev.at_ms < start_ms.max(lo) || ev.at_ms > now_ms {
                continue;
            }
            if !lineage.contains(&ev.pid) {
                continue;
            }
            // root 自身的 ProcStart 不参与步骤；步骤只看 root 之后发生的事。
            if ev.pid == root && matches!(ev.kind, EventKind::ProcStart { .. }) {
                continue;
            }
            if rule.steps[idx].matches(&ev.kind) {
                idx += 1;
            }
        }
        idx
    }
}

fn render_note(rule: &ChainRule, root: ProcClass) -> String {
    let steps: Vec<&str> = rule.steps.iter().map(|s| s.label()).collect();
    format!(
        "行为链 {}：{} 起，{}（{}s 窗口内，同一谱系）",
        rule.id,
        proc_label(root),
        steps.join(" → "),
        rule.window_ms / 1000
    )
}

const fn proc_label(c: ProcClass) -> &'static str {
    match c {
        ProcClass::Office => "办公进程",
        ProcClass::Browser => "浏览器",
        ProcClass::Mail => "邮件客户端",
        ProcClass::Script => "脚本宿主",
        ProcClass::System => "系统进程",
        ProcClass::Installer => "安装器",
        ProcClass::Unknown => "未知进程",
    }
}

/// 诊断计数。**不参与判决**：这里只回答"图被顶掉了多少 / PID 复用了几次"，
/// 让「看不见」不等于「没发生」。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraceStats {
    pub graph_reused: u64,
    pub graph_evicted: u64,
}

impl Tracer {
    pub fn stats(&self) -> TraceStats {
        TraceStats {
            graph_reused: self.graph.reused,
            graph_evicted: self.graph.evicted,
        }
    }
}

/// 便于测试与调用方按来源分组：`BTreeMap<Source, Vec<ChainHit>>`。
pub fn group_by_source(hits: Vec<ChainHit>) -> BTreeMap<Source, Vec<ChainHit>> {
    let mut m: BTreeMap<Source, Vec<ChainHit>> = BTreeMap::new();
    for h in hits {
        m.entry(h.source).or_default().push(h);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Ext, ScriptEngine};

    fn tracer() -> Tracer {
        Tracer::new(
            Source::Synthetic,
            TraceConfig::default(),
            Tracer::default_rules(),
        )
    }

    fn start(pid: u32, ppid: u32, class: ProcClass, at: i64, seq: u64) -> TraceEvent {
        TraceEvent {
            seq,
            at_ms: at,
            pid,
            kind: EventKind::ProcStart {
                ppid,
                class,
                image_sha256: Some([pid as u8; 32]),
                session: 1,
            },
        }
    }

    fn write(pid: u32, class: PathClass, ext: Ext, at: i64, seq: u64) -> TraceEvent {
        TraceEvent {
            seq,
            at_ms: at,
            pid,
            kind: EventKind::FileWrite {
                class,
                ext,
                bytes: 1024,
            },
        }
    }

    fn connect(pid: u32, at: i64, seq: u64) -> TraceEvent {
        TraceEvent {
            seq,
            at_ms: at,
            pid,
            kind: EventKind::NetConnect {
                host: HostClass::Public,
                port: 443,
            },
        }
    }

    /// 正例：办公进程把可执行载荷写进启动项目录。
    #[test]
    fn office_writing_a_startup_payload_is_a_chain() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        let hits = t.ingest(write(200, PathClass::Startup, Ext::Exe, 500, 2));
        assert_eq!(hits.len(), 1, "应当命中，实际 {hits:?}");
        assert_eq!(hits[0].rule_id, "chain.office_to_startup_payload");
        assert_eq!(hits[0].source, Source::Synthetic);
        assert!(hits[0].root_sha256.is_some());
        assert!(!hits[0].note.contains(":\\"), "note 里不许有路径");
    }

    /// 良性对照 1：安装器写启动项是**正常行为**，不能命中。
    #[test]
    fn an_installer_writing_startup_is_not_a_chain() {
        let mut t = tracer();
        t.ingest(start(400, 4, ProcClass::Installer, 0, 1));
        let hits = t.ingest(write(400, PathClass::Startup, Ext::Exe, 500, 2));
        assert!(hits.is_empty(), "良性安装器不该命中：{hits:?}");
    }

    /// 良性对照 2：办公进程写**文档**进启动项（罕见但存在），扩展名不具备执行能力。
    #[test]
    fn office_writing_a_document_is_not_a_payload() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        let hits = t.ingest(write(200, PathClass::Startup, Ext::Document, 500, 2));
        assert!(hits.is_empty(), "文档不是可执行载荷：{hits:?}");
    }

    /// 良性对照 3：超出窗口的写不算同一条链。
    #[test]
    fn a_write_outside_the_window_does_not_count() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        let hits = t.ingest(write(200, PathClass::Startup, Ext::Exe, 31_000, 2));
        assert!(hits.is_empty(), "31s > 30s 窗口，不该命中：{hits:?}");
    }

    /// 跨谱系不拼接：另一个进程写启动项，不能算到办公进程头上。
    #[test]
    fn events_from_another_lineage_are_not_glued_on() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        t.ingest(start(900, 4, ProcClass::Unknown, 10, 2));
        let hits = t.ingest(write(900, PathClass::Startup, Ext::Exe, 500, 3));
        assert!(hits.is_empty(), "跨谱系不许拼：{hits:?}");
    }

    /// 三步链：办公 → 脚本子进程 → 公网 → Temp 载荷。
    #[test]
    fn office_spawning_a_script_that_downloads_is_a_chain() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        t.ingest(start(300, 200, ProcClass::Script, 100, 2));
        t.ingest(connect(300, 400, 3));
        let hits = t.ingest(write(300, PathClass::Temp, Ext::Exe, 600, 4));
        assert_eq!(hits.len(), 1, "应当命中三步链，实际 {hits:?}");
        assert_eq!(hits[0].rule_id, "chain.office_script_download");
        assert_eq!(hits[0].steps_seen, 3);
    }

    /// 缺一步就不是链：只有脚本子进程 + 落盘，没有外连。
    #[test]
    fn a_missing_step_means_no_hit() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        t.ingest(start(300, 200, ProcClass::Script, 100, 2));
        let hits = t.ingest(write(300, PathClass::Temp, Ext::Exe, 600, 3));
        assert!(hits.is_empty(), "没有公网连接就不是下载执行：{hits:?}");
    }

    /// 去重：同一条链后续的同类事件不再重复产出证据。
    #[test]
    fn the_same_chain_fires_once() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 0, 1));
        assert_eq!(
            t.ingest(write(200, PathClass::Startup, Ext::Exe, 500, 2)).len(),
            1
        );
        assert!(t
            .ingest(write(200, PathClass::Startup, Ext::Dll, 600, 3))
            .is_empty());
        assert_eq!(t.take_hits().len(), 1);
    }

    /// 脚本块也算一步（用于 `.hta` / PowerShell 落地）。
    #[test]
    fn a_script_block_can_be_a_step() {
        let mut t = Tracer::new(
            Source::Synthetic,
            TraceConfig::default(),
            vec![ChainRule {
                id: "test.script_then_unsigned",
                code: "chain.script_unsigned",
                root_class: ProcClass::Script,
                window_ms: 10_000,
                steps: &[Step::Script, Step::LoadUnsigned],
                confidence_permille: 600,
            }],
        );
        t.ingest(start(500, 4, ProcClass::Script, 0, 1));
        t.ingest(TraceEvent {
            seq: 2,
            at_ms: 10,
            pid: 500,
            kind: EventKind::ScriptBlock {
                engine: ScriptEngine::PowerShell,
                digest: [7u8; 32],
            },
        });
        let hits = t.ingest(TraceEvent {
            seq: 3,
            at_ms: 20,
            pid: 500,
            kind: EventKind::ImageLoad {
                class: ModuleClass::Unsigned,
            },
        });
        assert_eq!(hits.len(), 1, "{hits:?}");
    }

    /// 事件缓冲有界：喂超过上限的事件，缓冲不会超过上限。
    #[test]
    fn the_event_buffer_is_bounded() {
        let mut t = Tracer::new(
            Source::Synthetic,
            TraceConfig {
                graph: GraphConfig::default(),
                max_events: 4,
            },
            Tracer::default_rules(),
        );
        for i in 0..50u64 {
            t.ingest(write(1, PathClass::Other, Ext::Other, i as i64, i));
        }
        assert_eq!(t.events.len(), 4);
    }

    /// 时间回拨：新事件的 at_ms 比 root 创建还早，不得判成"窗口内"。
    #[test]
    fn a_clock_rollback_does_not_create_a_chain() {
        let mut t = tracer();
        t.ingest(start(200, 4, ProcClass::Office, 1_000, 1));
        let hits = t.ingest(write(200, PathClass::Startup, Ext::Exe, 0, 2));
        assert!(hits.is_empty(), "时间在 root 之前，不该命中：{hits:?}");
    }
}
