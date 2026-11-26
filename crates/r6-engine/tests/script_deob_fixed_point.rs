//! P1-1 不动点反混淆：端到端验证引擎把 5 级嵌套脚本剥到明文、S2 规则命中。
//!
//! oracle 在 `tools/make_script_deob_fixtures.py` 里由独立 Python 标准库产出，
//! 这里只验证"引擎确实把最深层的明文交给了内容规则"，不验证解码字节本身
//! （那是 r6-script 单测的职责）。改动前本测试应红（只剥 1 层、EICAR 不命中）。

use std::path::PathBuf;

use r6_engine::scan::{Context, Engine, EngineConfig, PublisherTrust, RulesMode};
use r6_sig::SigSet;
use r6_types::verdict::ActionTier;

fn ctx() -> Context<'static> {
    Context {
        signers: &[],
        path_class: None,
        now: 1_700_000_000_000,
        seq: 1,
        ts_ms: 0,
        publisher_trust: PublisherTrust::Unknown,
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/script_deob")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("fixture {}: {}", p.display(), e))
}

fn engine() -> Engine {
    let mut set = SigSet::new();
    // 最小规则包：只放 EICAR 字面串一条（与 .corpus 里 atr_malw_eicar 同串）。
    let pack = "rule eicar_test {\n  meta:\n    weight = 600\n    author = \"test\"\n  strings:\n    $s1 = \"X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\"\n  condition:\n    $s1\n}\n";
    set.load_rules_v2(pack).expect("测试规则包必须能装载");
    let cfg = EngineConfig {
        rules_mode: RulesMode::Enforce,
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("配置自洽")
}

#[test]
fn five_level_nested_eicar_reaches_deepest_plaintext_and_hits() {
    let blob = fixture("nested5.ps1");
    let r = engine().scan(&blob, &ctx()).expect("扫描不应失败");

    // 判据 1：EICAR 明文进了证据（说明剥到了最深层，不是原文可见）。
    let ev = format!("{:?}", r.root.fused.evidence);
    assert!(
        ev.contains("EICAR-STANDARD"),
        "最深层的 EICAR 明文没进证据：notes={:?}",
        r.root.notes
    );
    // 判据 2：内容规则命中（不动点的意义就是让 S2 打在正确字节上）。
    assert!(
        r.root.rule_hit_names.iter().any(|n| n == "eicar_test"),
        "EICAR 规则未命中：names={:?} notes={:?}",
        r.root.rule_hit_names,
        r.root.notes
    );
}

#[test]
fn benign_installer_never_reaches_action_tiers_after_fixed_point() {
    let blob = fixture("benign_installer.ps1");
    let r = engine().scan(&blob, &ctx()).expect("扫描不应失败");
    let tier = r.detection.tier;
    assert!(
        tier < ActionTier::Prompt,
        "不动点把良性安装器脚本顶到提示档以上：{:?}",
        tier
    );
}
