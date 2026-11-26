//! P1-3 TNEF 在编排层的验收：邮件里 base64 编码的 winmail.dat，展开前 EICAR 不可见，
//! 展开后 TNEF 内嵌附件被 `expand_eml` 当成员递归扫描、规则命中定案。
//! 玩家：r6-mime 把 TNEF 解成 EmailPart（tnefparse oracle 对账过），引擎零改动。
//!
//! 良性侧：TNEF 里只有普通文本附件时不推高 tier。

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
            name: "Trojan:Win32/R6TnefTest.A".into(),
            weight: 600,
            rule_version: 1,
        })
        .expect("合法规则");
    let cfg = EngineConfig {
        enabled: LayerMask::all(),
        expand_containers: expand,
        max_nesting_depth: 4,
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
        .join("../r6-mime/tests/tnef_fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("读 {}：{e}", p.display()))
}

#[test]
fn tnef_eicar_inside_mail_is_invisible_until_expanded() {
    for name in ["mail_one_eicar.eml", "mail_two_attach.eml"] {
        let eml = fixture(name);
        assert!(
            !eml.windows(10).any(|w| w == b"EICAR-STAN"),
            "{name}: 标记竟然在原始邮件字节里"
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
            "{name}: winmail.dat 里的 EICAR 必须定案：{:?} notes={:?}",
            on.detection.verdict,
            on.root.notes
        );
        assert_eq!(
            on.root.kind,
            r6_filemagic::Kind::Email,
            "{name}: 识别成邮件"
        );
        assert!(
            on.root.notes.iter().any(|n| n.contains("TNEF")),
            "{name}: 应有 TNEF 展开记账：{:?}",
            on.root.notes
        );
    }
}

#[test]
fn r6_mime_expands_tnef_into_leaf_parts() {
    // 直接验 r6-mime 层：TNEF 附件不再是一个 winmail.dat 叶子，而是内嵌附件叶子。
    let eml = fixture("mail_two_attach.eml");
    let parsed = r6_mime::parse(&eml).expect("parse");
    assert!(
        parsed.parts.len() >= 3,
        "正文 + 2 个 TNEF 内嵌附件，实际 {}：{:?}",
        parsed.parts.len(),
        parsed.parts.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
    assert!(
        parsed.parts.iter().any(|p| p.name == "a.txt"),
        "{:?}",
        parsed.parts.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
    assert!(
        parsed.parts.iter().any(|p| p.name == "b.bin"),
        "{:?}",
        parsed.parts.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}
