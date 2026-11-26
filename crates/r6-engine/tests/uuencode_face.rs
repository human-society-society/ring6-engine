//! P1-3 uuencode 在编排层的验收：关闭容器展开时，uuencode 段里的 EICAR **不可见**；
//! 展开后解码成附件成员，规则命中并定案。夹具来自 r6-mime 的 uu_fixtures
//! （期望值由 binascii.a2b_uu 独立算出）。
//!
//! 这是能力差分（ε 的证据面），不是凭空加分：解码器本身不注入分数，命中的是
//! 解码后明文里的规则字面串。良性侧在 `uuencode_benign_does_not_move_tier` 验证。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask};
use r6_sig::{Literal, SigSet};
use r6_types::verdict::ActionTier;

fn engine(expand: bool) -> Engine {
    let mut set = SigSet::new();
    set.literals
        .insert(Literal {
            id: 1,
            pattern: b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_vec(),
            nocase: false,
            name: "Trojan:Win32/R6UuTest.A".into(),
            weight: 600,
            rule_version: 1,
        })
        .expect("合法规则");
    let cfg = EngineConfig {
        enabled: LayerMask::all(),
        expand_containers: expand,
        max_nesting_depth: 3,
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("阈值自洽")
}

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

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../r6-mime/tests/uu_fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("读 {}：{e}", p.display()))
}

#[test]
fn uuencode_eicar_is_invisible_until_expanded() {
    for name in ["uu_standard.eml", "uu_cte.eml", "uu_traversal.eml"] {
        let eml = fixture(name);
        // 原始邮件字节里不该出现明文标记（否则对比无信息量）
        assert!(
            !eml.windows(10).any(|w| w == b"EICAR-STAN"),
            "{name}: 标记竟然在原始邮件里"
        );

        let off = engine(false).scan(&eml, &ctx()).expect("扫描");
        assert!(
            !off.detection.verdict.is_malicious(),
            "{name}: 没展开却命中 {:?}",
            off.detection.verdict
        );

        let on = engine(true).scan(&eml, &ctx()).expect("扫描");
        assert_eq!(
            on.detection.tier,
            ActionTier::Block,
            "{name}: uuencode 附件里的 EICAR 必须定案：{:?} notes={:?}",
            on.detection.verdict,
            on.root.notes
        );
        assert_eq!(
            on.root.kind,
            r6_filemagic::Kind::Email,
            "{name}: 识别成邮件"
        );
    }
}

#[test]
fn uuencode_benign_does_not_move_tier() {
    // 纯文本 uuencode 附件（非 EICAR）在展开前后都不该命中恶意规则。
    let eml = fixture("uu_text.eml");
    let on = engine(true).scan(&eml, &ctx()).expect("扫描");
    assert!(
        !on.detection.verdict.is_malicious(),
        "良性 uuencode 附件被推高：{:?}",
        on.detection.verdict
    );
    assert_eq!(on.root.kind, r6_filemagic::Kind::Email);
}
