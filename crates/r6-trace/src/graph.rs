//! 有界进程谱系图。
//!
//! # 为什么必须有界
//!
//! 这是本机常驻的一段内存，跑上几天会见到几十万次进程创建。没有上限的图 = 内存泄漏；
//! 上限靠"清理定时器"也不够 —— 服务被挂起时定时器不跑，图照样涨。所以淘汰**挂在写入路径上**
//! （每次插入顺手看容量与 TTL），不依赖后台线程。
//!
//! # PID 复用
//!
//! Windows 的 PID 会复用。不做复用检测，就会出现"新进程继承了旧进程的父链"，
//! 把两条无关的行为拼成一条链 —— 那是**编证据**，比漏检严重。判据是：
//! 同一 PID 在未 `ProcExit` 时再次 `ProcStart` ⇒ 覆盖并记 `reused` 计数。
//!
//! # 不做什么
//!
//! - 不存命令行、不存路径（契约层就没有这些字段）；
//! - 不做跨机器关联（V1.23 §4 的 S4 需要先改授权口径）；
//! - 不按名字猜父子关系 —— 只认 `ppid` 字段。

use std::collections::BTreeMap;

use crate::event::ProcClass;

/// 图的容量与寿命。默认值按"一台办公机一分钟"的量级选：
/// 典型场景每秒 1–5 次进程创建，512 个节点 ≈ 2–8 分钟，与 `ttl_ms` 同一量级。
#[derive(Debug, Clone, Copy)]
pub struct GraphConfig {
    pub max_nodes: usize,
    pub ttl_ms: i64,
    /// 上溯父链的最大深度。防环，也防"父链被伪造成长串"。
    pub max_depth: u32,
}

impl Default for GraphConfig {
    fn default() -> Self {
        Self {
            max_nodes: 512,
            ttl_ms: 5 * 60 * 1000,
            max_depth: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub pid: u32,
    pub ppid: u32,
    pub class: ProcClass,
    pub image_sha256: Option<[u8; 32]>,
    pub session: u32,
    pub start_ms: i64,
    pub last_seen_ms: i64,
}

/// 图的操作结果。**不用 `bool`**：调用方需要区分"插入了"与"顶掉了谁"，
/// 否则淘汰在报告里是不可见的，而"看不见"会被读成"没发生"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphEvent {
    Inserted,
    /// 同一 PID 未退出就被再次创建 —— 覆盖了旧节点。
    Reused { old_start_ms: i64 },
    /// 因容量/TTL 淘汰了 N 个节点。
    Evicted { count: usize },
}

#[derive(Debug, Clone)]
pub struct ProcessGraph {
    nodes: BTreeMap<u32, Node>,
    cfg: GraphConfig,
    /// 累计复用次数（诊断用；不参与判决）。
    pub reused: u64,
    /// 累计淘汰次数（诊断用）。
    pub evicted: u64,
}

impl ProcessGraph {
    pub fn new(cfg: GraphConfig) -> Self {
        Self {
            nodes: BTreeMap::new(),
            cfg,
            reused: 0,
            evicted: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn get(&self, pid: u32) -> Option<&Node> {
        self.nodes.get(&pid)
    }

    /// 记录一次进程创建。容量淘汰在这里发生（写路径，不靠定时器）。
    pub fn on_start(
        &mut self,
        pid: u32,
        ppid: u32,
        class: ProcClass,
        image_sha256: Option<[u8; 32]>,
        session: u32,
        at_ms: i64,
    ) -> GraphEvent {
        let mut reused = None;
        if let Some(old) = self.nodes.get(&pid) {
            // 未退出就重新创建：PID 复用。覆盖，不合并。
            reused = Some(old.start_ms);
            self.reused = self.reused.saturating_add(1);
        }
        self.nodes.insert(
            pid,
            Node {
                pid,
                ppid,
                class,
                image_sha256,
                session,
                start_ms: at_ms,
                last_seen_ms: at_ms,
            },
        );
        let evicted = self.evict(at_ms);
        match (reused, evicted) {
            (Some(old), n) => {
                if n > 0 {
                    // 两种都发生：以复用为主，淘汰计数已累加。
                    GraphEvent::Reused { old_start_ms: old }
                } else {
                    GraphEvent::Reused { old_start_ms: old }
                }
            }
            (None, 0) => GraphEvent::Inserted,
            (None, n) => GraphEvent::Evicted { count: n },
        }
    }

    pub fn on_exit(&mut self, pid: u32) {
        self.nodes.remove(&pid);
    }

    /// 事件到达时刷新 `last_seen`。不存在的 PID 不新建节点 ——
    /// "先看到子进程的文件写、后看到它的创建"在真实事件流里会因为丢事件发生，
    /// 但我们不拿它反推一个父链（那是猜）。
    pub fn touch(&mut self, pid: u32, at_ms: i64) -> bool {
        match self.nodes.get_mut(&pid) {
            Some(n) => {
                n.last_seen_ms = n.last_seen_ms.max(at_ms);
                true
            }
            None => false,
        }
    }

    /// 上溯到根。深度上限 + 环检测；父不存在就当自己是根
    /// （丢事件时这是唯一诚实的答案，不虚构中间节点）。
    pub fn root_of(&self, pid: u32) -> Option<u32> {
        let mut cur = pid;
        for _ in 0..self.cfg.max_depth {
            let node = self.nodes.get(&cur)?;
            if node.ppid == 0 || node.ppid == cur {
                return Some(cur);
            }
            match self.nodes.get(&node.ppid) {
                Some(parent) => cur = parent.pid,
                // 父链断在图上：当前节点就是可见的根。
                None => return Some(cur),
            }
        }
        // 超深：按最后看到的节点当根，但这一事实要被调用方看见（返回值仍是 Some）。
        Some(cur)
    }

    /// root 及其全部子孙（按 PID 升序，保证确定性）。
    pub fn lineage(&self, root: u32) -> Vec<u32> {
        let mut out = Vec::new();
        if !self.nodes.contains_key(&root) {
            // 根已退出但子进程还在：只按 ppid 关系收，根自身不在图内。
            for n in self.nodes.values() {
                if self.is_descendant_of(n.pid, root) {
                    out.push(n.pid);
                }
            }
            return out;
        }
        out.push(root);
        for n in self.nodes.values() {
            if n.pid != root && self.is_descendant_of(n.pid, root) {
                out.push(n.pid);
            }
        }
        out.sort_unstable();
        out
    }

    fn is_descendant_of(&self, pid: u32, ancestor: u32) -> bool {
        let mut cur = pid;
        for _ in 0..self.cfg.max_depth {
            let Some(node) = self.nodes.get(&cur) else {
                return false;
            };
            if node.ppid == ancestor {
                return true;
            }
            if node.ppid == 0 || node.ppid == cur {
                return false;
            }
            cur = node.ppid;
        }
        false
    }

    /// 容量 + TTL 淘汰。返回淘汰数。
    ///
    /// 顺序：先 TTL（按 `last_seen` 与当前时间的差），再容量（最久未见的先走）。
    /// 时间回拨（`at_ms` 比节点记录小）不淘汰 —— 时钟跳变不该清空证据。
    fn evict(&mut self, at_ms: i64) -> usize {
        let mut n = 0usize;
        if self.cfg.ttl_ms > 0 {
            let cutoff = at_ms.saturating_sub(self.cfg.ttl_ms);
            let dead: Vec<u32> = self
                .nodes
                .values()
                .filter(|x| x.last_seen_ms < cutoff && at_ms >= x.last_seen_ms)
                .map(|x| x.pid)
                .collect();
            for pid in dead {
                self.nodes.remove(&pid);
                n += 1;
            }
        }
        while self.nodes.len() > self.cfg.max_nodes {
            let victim = self
                .nodes
                .values()
                .min_by_key(|x| (x.last_seen_ms, x.pid))
                .map(|x| x.pid);
            match victim {
                Some(pid) => {
                    self.nodes.remove(&pid);
                    n += 1;
                }
                None => break,
            }
        }
        self.evicted = self.evicted.saturating_add(n as u64);
        n
    }

    /// 只读遍历（规则匹配用）。
    pub fn iter(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> ProcessGraph {
        ProcessGraph::new(GraphConfig::default())
    }

    #[test]
    fn parent_chain_resolves_to_the_root() {
        let mut g = g();
        g.on_start(100, 4, ProcClass::System, None, 0, 0);
        g.on_start(200, 100, ProcClass::Office, None, 1, 10);
        g.on_start(300, 200, ProcClass::Script, None, 1, 20);
        assert_eq!(g.root_of(300), Some(100));
        assert_eq!(g.lineage(100), vec![100, 200, 300]);
    }

    #[test]
    fn a_broken_parent_link_makes_the_child_its_own_root() {
        let mut g = g();
        // 父进程没在图上（丢事件）：不虚构中间节点。
        g.on_start(500, 999, ProcClass::Unknown, None, 0, 0);
        assert_eq!(g.root_of(500), Some(500));
        assert_eq!(g.lineage(500), vec![500]);
    }

    #[test]
    fn pid_reuse_overwrites_and_is_counted() {
        let mut g = g();
        assert_eq!(
            g.on_start(42, 4, ProcClass::System, None, 0, 0),
            GraphEvent::Inserted
        );
        // 同一 PID 未退出就再创建 —— 必须覆盖，不能把新进程挂到旧父链上。
        assert_eq!(
            g.on_start(42, 8, ProcClass::Browser, None, 0, 100),
            GraphEvent::Reused { old_start_ms: 0 }
        );
        assert_eq!(g.reused, 1);
        assert_eq!(g.get(42).unwrap().ppid, 8);
    }

    #[test]
    fn the_graph_never_exceeds_its_capacity() {
        let mut g = ProcessGraph::new(GraphConfig {
            max_nodes: 8,
            ttl_ms: 0,
            max_depth: 32,
        });
        for i in 0..100u32 {
            g.on_start(1000 + i, 4, ProcClass::Unknown, None, 0, i as i64);
        }
        assert_eq!(g.len(), 8, "容量是硬上限");
        assert!(g.evicted >= 92);
    }

    #[test]
    fn old_nodes_are_dropped_by_ttl_but_clock_rollback_keeps_them() {
        let mut g = ProcessGraph::new(GraphConfig {
            max_nodes: 512,
            ttl_ms: 1000,
            max_depth: 32,
        });
        g.on_start(1, 4, ProcClass::Unknown, None, 0, 0);
        // 时间回拨：不许清空。
        g.on_start(2, 4, ProcClass::Unknown, None, 0, -500);
        assert_eq!(g.len(), 2);
        // 正常前进超过 TTL。
        g.on_start(3, 4, ProcClass::Unknown, None, 0, 5000);
        assert!(!g.get(1).is_some(), "TTL 到期的节点必须被淘汰");
    }

    #[test]
    fn a_cycle_in_the_parent_chain_cannot_hang_the_walk() {
        let mut g = g();
        g.on_start(10, 11, ProcClass::Unknown, None, 0, 0);
        g.on_start(11, 10, ProcClass::Unknown, None, 0, 1);
        // 只要不挂、返回值是某个成员即可。
        let r = g.root_of(10).expect("cycle must still resolve");
        assert!(r == 10 || r == 11);
    }
}
