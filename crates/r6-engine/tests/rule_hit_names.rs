//! 引擎必须交出**本对象命中的全部规则名**（2026-11-04 加的 `rule_hit_names`）。
//!
//! 为什么这条要钉住：良性过滤要按"这条规则在良性文件上命中过没有"丢弃规则，
//! 而报告（人读文本 + JSON 的 `evidence`）只印**主命中**那条 ⇒ 其余命中看不见
//! ⇒ "这条规则很干净"是假的 ⇒ 假阳闸形同虚设。引擎把名单交出来，仪器就不必猜。
//!
//! 这个测试钉住两件：① 命中数超过 `MAX_STRONG_HITS`(8) 时，名单仍然是**全的**；
//! ② 成员（容器）层的命中也在名单里。

use r6_engine::scan::{Context, Engine, EngineConfig, RulesMode};
use r6_sig::SigSet;

fn ctx<'a>() -> Context<'a> {
    Context {
        signers: &[],
        path_class: None,
        now: 1_000,
        seq: 3,
        ts_ms: 1_700_000_000_000,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

/// 造 N 条规则，每条一个字面量，全都出现在给定的字节里。
fn pack(n: usize, literals: &[&str]) -> String {
    let mut s = String::new();
    for i in 0..n {
        s.push_str(&format!(
            "rule probe_{i:02} {{\n    meta:\n        weight = 600\n        author = \"t\"\n    strings:\n        $s1 = \"{}\"\n    condition:\n        $s1\n}}\n",
            literals[i]
        ));
    }
    s
}

fn engine_with(pack_text: &str) -> Engine {
    let mut set = SigSet::new();
    set.load_rules_v2(pack_text).expect("规则包必须整体可装载");
    Engine::new(set.finish(), EngineConfig::default()).expect("配置自洽")
}

#[test]
fn root_reports_every_rule_that_hit_beyond_the_strong_cap() {
    // 12 条 > MAX_STRONG_HITS(8)：前 8 条进融合，后 4 条只记账。
    let literals: Vec<String> = (0..12)
        .map(|i| format!("LITERAL-{:02}-PADPAD", i))
        .collect();
    let refs: Vec<&str> = literals.iter().map(|s| s.as_str()).collect();
    let text = pack(12, &refs);
    let engine = engine_with(&text);

    let mut data = Vec::new();
    for l in &literals {
        data.extend_from_slice(l.as_bytes());
        data.push(b'\n');
    }

    let r = engine.scan(&data, &ctx()).expect("扫描应成功");
    let names: Vec<&str> = r.root.rule_hit_names.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        names.len(),
        12,
        "12 条规则都命中了，名单却只有 {} 条：{names:?}",
        names.len()
    );
    for i in 0..12 {
        let want = format!("probe_{i:02}");
        assert!(
            names.contains(&want.as_str()),
            "名单里没有 {want}：{names:?}"
        );
    }
}

/// 一个成员内容为 `MEMBER-MARKER-ONE` 的最小 zip（stored，无压缩）。
const MINIZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x7a, 0x64, 0x5d, 0xf3, 0x21,
    0xce, 0xd6, 0x11, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x6d, 0x2e,
    0x74, 0x78, 0x74, 0x4d, 0x45, 0x4d, 0x42, 0x45, 0x52, 0x2d, 0x4d, 0x41, 0x52, 0x4b, 0x45, 0x52,
    0x2d, 0x4f, 0x4e, 0x45, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x64, 0x7a, 0x64, 0x5d, 0xf3, 0x21, 0xce, 0xd6, 0x11, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x6d, 0x2e, 0x74, 0x78, 0x74, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x33, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn member_hits_are_in_the_member_list() {
    // 容器成员里的命中必须出现在**那个成员**的名单里（根对象拿不到成员层的名字）。
    let text = pack(
        3,
        &[
            "MEMBER-MARKER-ONE",
            "MEMBER-MARKER-TWO",
            "MEMBER-MARKER-THREE",
        ],
    );
    let engine = engine_with(&text);

    let r = engine.scan(MINIZIP, &ctx()).expect("扫描应成功");
    assert!(!r.members.is_empty(), "这个 zip 应当被展开成成员");
    let mut member_names: Vec<&str> = Vec::new();
    for m in &r.members {
        member_names.extend(m.rule_hit_names.iter().map(|s| s.as_str()));
    }
    assert!(
        member_names.iter().any(|n| n.contains("probe_00")),
        "成员层的命中没进名单：{member_names:?}"
    );
}

/// 观察档与正式档都要给名单（只是不计分）—— 仪器在两种档下都要能对账。
#[test]
fn observe_mode_still_lists_the_hits() {
    let text = pack(2, &["OBS-MARKER-ONE", "OBS-MARKER-TWO"]);
    let mut cfg = EngineConfig::default();
    cfg.rules_mode = RulesMode::Observe;
    let engine = Engine::new(engine_sig(&text), cfg).expect("配置自洽");

    let data = b"OBS-MARKER-ONE\nOBS-MARKER-TWO\n";
    let r = engine.scan(data, &ctx()).expect("扫描应成功");
    assert_eq!(
        r.root.rule_hit_names.len(),
        2,
        "观察档也要给名单：{:?}",
        r.root.rule_hit_names
    );
}

fn engine_sig(pack_text: &str) -> SigSet {
    let mut set = SigSet::new();
    set.load_rules_v2(pack_text).expect("规则包必须整体可装载");
    set.finish()
}
