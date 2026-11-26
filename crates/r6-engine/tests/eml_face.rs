//! EML 在编排层的验收（M6-14）：**关闭容器展开时，base64 附件里的内容完全不可见**。
//!
//! 夹具由 Python `email` 写、Python `email` 读回（`crates/r6-mime/tests/fixtures`）。
//! 这一组对比有信息量：附件标记在原始 `.eml` 字节里被 base64 编码，找不到；
//! 展开后解码成附件成员，规则才能命中。`inner.zip` 再验证一跳递归。
//!
//! 路径穿越附件名单独走与 zip-slip 同一道门（Identify 300‰，只记录/询问不到阻断）。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask};
use r6_sig::{Literal, SigSet};
use r6_types::verdict::{ActionTier, Layer};
use r6_types::EvidenceKind;

fn engine(expand: bool, rules: &[(&str, &[u8])]) -> Engine {
    let mut set = SigSet::new();
    for (i, (name, pat)) in rules.iter().enumerate() {
        set.literals
            .insert(Literal {
                id: (i + 1) as u32,
                pattern: pat.to_vec(),
                nocase: false,
                name: (*name).to_string(),
                weight: 600,
                rule_version: 1,
            })
            .expect("测试规则必须合法");
    }
    let cfg = EngineConfig {
        enabled: LayerMask::all(),
        expand_containers: expand,
        max_nesting_depth: 2,
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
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
        .join("../r6-mime/tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("读 {}：{e}", p.display()))
}

#[test]
fn a_base64_attachment_is_invisible_until_the_mail_is_expanded() {
    let eml = fixture("plain.eml");
    let marker = b"R6EML-ATTACH-PLAIN";
    assert!(
        !eml.windows(marker.len()).any(|w| w == marker),
        "标记竟然在原始邮件字节里 —— 这一组对比失去信息量"
    );
    let rules = [("Trojan:Win32/MailAttach.A", marker.as_slice())];

    let off = engine(false, &rules).scan(&eml, &ctx()).expect("扫描");
    assert!(
        !off.detection.verdict.is_malicious(),
        "没展开却命中了：{:?}",
        off.detection.verdict
    );
    assert!(off.members.is_empty(), "{}", off.members.len());

    let on = engine(true, &rules).scan(&eml, &ctx()).expect("扫描");
    assert_eq!(
        on.detection.tier,
        ActionTier::Block,
        "附件里的规则必须能定案：{:?} notes={:?}",
        on.detection.verdict,
        on.root.notes
    );
    assert_eq!(on.root.kind, r6_filemagic::Kind::Email);
    assert!(
        on.root.notes.iter().any(|n| n.contains("邮件：部件 2")),
        "{:?}",
        on.root.notes
    );
    assert!(
        on.members
            .iter()
            .any(|m| m.label.contains("邮件成员:note.bin")),
        "{:?}",
        on.members.iter().map(|m| &m.label).collect::<Vec<_>>()
    );
}

/// 邮件部件是**唯一没有容器级预检**的展开路径：所有字节都从 `fold_member` 过。
/// 这条就是那把锁的执行者 —— 预算 10 字节时两个部件都必须被拒，并且逐条记账。
#[test]
fn a_tiny_expansion_budget_refuses_mail_parts_and_says_so() {
    let eml = fixture("plain.eml");
    let cfg = EngineConfig {
        max_nesting_depth: 2,
        max_total_expanded_bytes: 10,
        ..Default::default()
    };
    let e = Engine::new(SigSet::new().finish(), cfg).expect("配置必须自洽");
    let r = e.scan(&eml, &ctx()).expect("扫描");
    assert!(
        r.members.is_empty(),
        "预算 10 字节却展开了邮件部件：{:?}",
        r.members
            .iter()
            .map(|m| m.label.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("超过剩余展开预算")),
        "拒绝没有记账，与\"邮件里什么都没有\"分不开：{:?}",
        r.root.notes
    );
}

#[test]
fn a_zip_attachment_is_expanded_recursively() {
    let eml = fixture("mixed.eml");
    let marker = b"R6EML-INNER-ZIP-MARKER";
    let rules = [("Trojan:Win32/MailZip.A", marker.as_slice())];
    let r = engine(true, &rules).scan(&eml, &ctx()).expect("扫描");
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "zip 附件里的规则必须能定案：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
    // 邮件的 zip 附件在账本里是 `邮件成员:inner.zip`，它的成员按 zip 内部路径记账（`inner.txt`）。
    assert!(
        r.members.iter().any(|m| m.label.contains("inner.txt")),
        "{:?}",
        r.members.iter().map(|m| &m.label).collect::<Vec<_>>()
    );
}

#[test]
fn a_nested_rfc822_attachment_is_walked() {
    let eml = fixture("nested.eml");
    let rules = [(
        "Trojan:Win32/MailNested.A",
        b"R6EML-INNER-ATTACH".as_slice(),
    )];
    let r = engine(true, &rules).scan(&eml, &ctx()).expect("扫描");
    assert_eq!(r.detection.tier, ActionTier::Block, "{:?}", r.root.notes);
}

#[test]
fn a_traversal_attachment_name_is_flagged_but_stays_below_block() {
    let eml = fixture("traversal.eml");
    let r = engine(true, &[]).scan(&eml, &ctx()).expect("扫描");
    assert_eq!(r.detection.score.value(), 300, "{:?}", r.root.notes);
    // 300 正好到询问档（prompt_min=300），但仍不是阻断。
    assert_eq!(r.detection.tier, ActionTier::Prompt);
    let codes: Vec<String> = r
        .detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect();
    assert!(
        r.detection
            .evidence
            .iter()
            .any(|e| e.note.as_deref().is_some_and(|n| n.contains("zip-slip"))),
        "{:?}",
        r.detection.evidence
    );
    // 300 来自 Identify，不是 L2 的恶意结论。
    assert!(r.detection.layer == Layer::Identify || !codes.is_empty());
    assert!(!r.detection.verdict.is_malicious());
}

#[test]
fn a_quoted_printable_body_is_decoded_and_scanned() {
    let eml = fixture("qp.eml");
    let rules = [("Trojan:Win32/MailQp.A", b"R6EML-QP-MARKER".as_slice())];
    assert!(
        !eml.windows(b"R6EML-QP-MARKER".len())
            .any(|w| w == b"R6EML-QP-MARKER"),
        "QP 标记不该以明文在原始字节里"
    );
    let r = engine(true, &rules).scan(&eml, &ctx()).expect("扫描");
    assert_eq!(r.detection.tier, ActionTier::Block, "{:?}", r.root.notes);
}
