//! 一次性诊断：打印样本判决的 definitive/indicative 层分布 + 是否命中共识阻断。
use r6_engine::scan::{Context, Engine, EngineConfig, PublisherTrust};
use r6_sig::SigSet;
fn main() {
    let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).unwrap();
    let ctx = Context {
        signers: &[],
        path_class: None,
        now: 1_000,
        seq: 1,
        ts_ms: 1_700_000_000_000,
        publisher_trust: PublisherTrust::Unknown,
    };
    for p in std::env::args().skip(1) {
        let Ok(b) = std::fs::read(&p) else { continue };
        let Ok(r) = engine.scan(&b, &ctx) else {
            continue;
        };
        let f = &r.root.fused;
        println!(
            "{}: tier={:?} score={} layer={:?}",
            p.rsplit(['/', '\\']).next().unwrap_or(&p),
            f.tier,
            f.score.value(),
            f.layer
        );
        println!(
            "  definitive={:?} indicative={:?} immutable={} verdict={:?}",
            f.definitive, f.indicative, f.immutable_basis, f.verdict
        );
    }
}
