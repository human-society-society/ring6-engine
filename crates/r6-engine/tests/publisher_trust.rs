//! 发布者信任闸：一条**单串**规则命中一个**签名可信**的厂商二进制时不足以定罪。
//!
//! 这条闸的来由是实测（2026-11-04，guest 内）：内容层包里 18,265 条是单串规则
//! （条件就是 `$s1`，weight=600 ≥ block_min=500），字面量大量是 12–24 字节的通用串。
//! 这样的规则在恶意语料上给召回，在**活系统**上给假阳 —— 4 个合法的微软 DLL
//! （`perfctrs.dll` / `Windows.Mirage.dll` / `AzureSettingSyncProvider.dll` /
//! OneDrive 的 `OneDriveTelemetryExperimental.dll`）被判 V3 并阻断。
//!
//! 离线重放（`tools/policy_replay.py`）给出的结论是：**只改证据形状无法同时过两条线**
//! （活系统误阻断降到 0 的代价是留出覆盖率从 942‰ 掉到 861‰），
//! 需要一条**与字符串内容正交**的判据 —— 可验证的发布者信任链。
//!
//! 这里钉的是那条闸的**行为**：
//!
//! 1. 单串规则 + 签名可信 ⇒ **不阻断**（降为询问档），但**证据仍在**；
//! 2. 同一个探针 + 不信任 ⇒ 照旧 V3（负控：闸必须真的在起作用，不是恒真/恒假）；
//! 3. **合取规则**（两段互不相干的字面量同时成立）+ 签名可信 ⇒ 照旧 V3
//!    （两路证据不是"一个通用串"，签名洗不掉它）。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask, PublisherTrust, RulesMode};
use r6_sig::SigSet;
use r6_types::verdict::ActionTier;
use r6_types::EvidenceKind;

/// 一条**单串**规则：条件就是 `$s1`。
const SOLO_PACK: &str = r#"
rule r6_pt_solo {
    meta:
        weight = 600
    strings:
        $s1 = "R6PUBLISHERTRUSTPROBEMARKER"
    condition:
        $s1
}
"#;

/// 一条**合取**规则：两段字面量必须同时成立。
const CONJ_PACK: &str = r#"
rule r6_pt_conj {
    meta:
        weight = 600
    strings:
        $s1 = "R6PUBLISHERTRUSTPROBEMARKER"
        $s2 = "R6PUBLISHERTRUSTPARTNER"
    condition:
        $s1 and $s2
}
"#;

fn ctx<'a>(publisher_trusted: bool) -> Context<'a> {
    Context {
        signers: &[],
        path_class: None,
        now: 1_000,
        seq: 3,
        ts_ms: 1_700_000_000_000,
        publisher_trust: if publisher_trusted {
            PublisherTrust::Trusted
        } else {
            PublisherTrust::Untrusted(0x800B0100)
        },
    }
}

fn engine_of(pack: &str) -> Engine {
    let mut set = SigSet::new();
    set.load_rules_v2(pack).expect("规则包装载");
    Engine::new(
        set.finish(),
        EngineConfig {
            enabled: LayerMask::all(),
            rules_mode: RulesMode::Enforce,
            ..Default::default()
        },
    )
    .expect("配置自洽")
}

fn probe(extra: &[u8]) -> Vec<u8> {
    let mut v = b"R6-PT-PROBE\n".to_vec();
    v.extend_from_slice(b"R6PUBLISHERTRUSTPROBEMARKER");
    v.extend_from_slice(extra);
    v.extend_from_slice(b"\nR6-PT-END\n");
    v
}

#[test]
fn a_solo_rule_cannot_convict_a_trusted_publisher_file() {
    let engine = engine_of(SOLO_PACK);
    let r = engine.scan(&probe(b""), &ctx(true)).expect("扫描");
    assert_ne!(
        r.detection.tier,
        ActionTier::Block,
        "签名可信的文件被单串规则判成阻断档：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
    assert!(
        r.detection.tier >= ActionTier::Prompt,
        "降级后应当仍是询问档（可疑、需要人看），不是直接放行：{:?}",
        r.detection.tier
    );
}

#[test]
fn the_downgrade_is_reversible_and_the_evidence_stays() {
    // 负控：同一个探针，只翻"发布者是否可信"这一个变量，档位必须跟着变。
    // 而"证据被静默丢掉"是不允许的 —— 那样"这条规则很干净"与"这条规则被降级了"
    // 在报告里长得一模一样（与 §21.3 那次假阳闸教训同一族）。
    let engine = engine_of(SOLO_PACK);

    let trusted = engine.scan(&probe(b""), &ctx(true)).expect("扫描");
    let untrusted = engine.scan(&probe(b""), &ctx(false)).expect("扫描");

    assert_eq!(
        untrusted.detection.tier,
        ActionTier::Block,
        "不信任的发布者不受这条闸影响（负控）：{:?} notes={:?}",
        untrusted.detection.verdict,
        untrusted.root.notes
    );
    assert_ne!(
        trusted.detection.tier, untrusted.detection.tier,
        "翻这一个变量读数不变 ⇒ 这条闸是死的"
    );
    assert!(
        trusted.detection.evidence.iter().any(|e| matches!(
            &e.kind,
            EvidenceKind::RuleHit { rule_id, .. } if rule_id == "r6_pt_solo"
        )),
        "降级后证据必须仍在（不许静默丢弃）：{:?}",
        trusted.detection.evidence
    );
    assert!(
        trusted
            .root
            .notes
            .iter()
            .chain(
                trusted
                    .detection
                    .evidence
                    .iter()
                    .filter_map(|e| e.note.as_ref())
            )
            .any(|n| n.contains("信任根")),
        "降级的原因必须写在明面上：{:?}",
        trusted.root.notes
    );
}

#[test]
fn a_conjunction_rule_still_convicts_a_trusted_publisher_file() {
    // 两段互不相干的字面量同时成立 = 两路证据。签名洗不掉它 ——
    // 否则"签名可信"就等于"任何东西都不用拦"，那是把闸门拆了。
    let engine = engine_of(CONJ_PACK);
    let r = engine
        .scan(&probe(b"R6PUBLISHERTRUSTPARTNER"), &ctx(true))
        .expect("扫描");
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "合取规则必须照旧阻断：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
}

#[test]
fn a_half_fired_conjunction_rule_is_not_enough() {
    // 反过来也要钉住：合取规则只命中一半时**不算命中** ——
    // 降级逻辑若把"合取"当成"任意一段"，那它就退化成了单串规则。
    let engine = engine_of(CONJ_PACK);
    let r = engine.scan(&probe(b""), &ctx(true)).expect("扫描");
    assert_ne!(
        r.detection.tier,
        ActionTier::Block,
        "合取只成立一半却阻断了：{:?}",
        r.detection.verdict
    );
}
