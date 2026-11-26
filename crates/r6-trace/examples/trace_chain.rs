//! 合成事件流 → 行为链命中（`r6-trace` 的端到端演示与验收夹具跑法）。
//!
//! ```text
//! cargo run -q --release -p r6-trace --example trace_chain -- <events.ndjson> [--source synthetic]
//! ```
//!
//! 输出（stdout，每行一条）：
//! ```text
//! HIT <rule_id> root=<pid> class=<..> sha256=<前16位|none> steps=<n> conf=<‰> source=<tag>
//! NOTE <人可读一句>
//! STAT events=<n> errors=<n> nodes=<n> reused=<n> evicted=<n> hits=<n>
//! ```
//!
//! 为什么用 example 而不是 CLI 子命令：这一步是**契约的验收**，不是产品功能。
//! 接生产者（ETW / 驱动）时才需要产品面 —— 那一步的入口在 `r6-host` / 服务侧。

use std::collections::BTreeSet;

use r6_trace::{group_by_source, parse_stream, ChainHit, Source, TraceConfig, Tracer};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = match args.next() {
        Some(p) => p,
        None => {
            eprintln!("用法：trace_chain <events.ndjson> [--source synthetic|etw|driver]");
            std::process::exit(2);
        }
    };
    let mut source = Source::Synthetic;
    while let Some(a) = args.next() {
        if a == "--source" {
            source = match args.next().as_deref() {
                Some("etw") => Source::Etw,
                Some("driver") => Source::Driver,
                Some("emu") => Source::Emu,
                _ => Source::Synthetic,
            };
        }
    }

    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("读不到 {path}：{e}");
        std::process::exit(2);
    });
    let (events, errors) = parse_stream(&text);

    let mut tracer = Tracer::new(source, TraceConfig::default(), Tracer::default_rules());
    let mut all: Vec<ChainHit> = Vec::new();
    for ev in events.iter().cloned() {
        all.extend(tracer.ingest(ev));
    }
    // 只走一条路径：`ingest` 的返回值就是"本次新命中"，而 `take_hits` 会把同一批再取一遍。
    // （第一版两处都取，同一条链打印了两次 —— 计数重复本身就是证据面污染。）
    let _ = tracer.take_hits();

    for h in &all {
        let sha = match &h.root_sha256 {
            Some(s) => hex16(s),
            None => "none".to_string(),
        };
        println!(
            "HIT {} root={} class={:?} sha256={} steps={} conf={}‰ source={}",
            h.rule_id,
            h.root_pid,
            h.root_class,
            sha,
            h.steps_seen,
            h.confidence_permille,
            h.source.tag()
        );
        println!("NOTE {}", h.note);
    }

    // 多来源分组：同一份事件流只应产生一个来源桶（Tracer 只吃一个来源）。
    let grouped = group_by_source(all.clone());
    let tags: BTreeSet<&str> = grouped.keys().map(|s| s.tag()).collect();

    let stats = tracer.stats();
    println!(
        "STAT events={} errors={} nodes={} reused={} evicted={} hits={} sources={}",
        events.len(),
        errors.len(),
        tracer.graph().len(),
        stats.graph_reused,
        stats.graph_evicted,
        all.len(),
        tags.len()
    );
    for e in &errors {
        eprintln!("ERR {e}");
    }
}

fn hex16(s: &[u8; 32]) -> String {
    s[..8].iter().map(|b| format!("{b:02x}")).collect()
}
