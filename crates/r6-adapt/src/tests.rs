//! 许可记忆的测试只盯两件事：**它到底能放松什么**，以及**它放松不了什么**。
//!
//! 一个只会测"能记住、能查回来"的许可模块，等于把 §7.11.1 写的那条投毒路径当成待办事项。
//! 所以下面绝大多数用例都是拒绝、否决与边界 —— 正常路径反而只有几条。

use super::persist::CONSENT_VERSION;
use super::*;
use r6_evidence::{Ledger, Sealed, GENESIS};
use r6_types::detection::{ContentVersion, EvidenceKind};
use r6_types::verdict::ActionTier;

/// 一个形状合法的 64 位十六进制内容键（`Scope::Exact` 用的就是它）。
const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_SHA: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const DAY: i64 = 24 * 3600 * 1000;
const T0: i64 = 1_730_000_000_000;

fn kinds(cs: &[EvidenceKind]) -> Vec<EvidenceKind> {
    cs.to_vec()
}

fn benign_verdict_evidence() -> Vec<EvidenceKind> {
    kinds(&[
        EvidenceKind::RuleHit {
            rule_id: "gen.ado-upd".to_string(),
            module_version: ContentVersion::new(1, 0, 0),
        },
        EvidenceKind::Anomaly {
            code: "pe.overlay_present".to_string(),
            mutable: true,
        },
    ])
}

fn deception() -> EvidenceKind {
    EvidenceKind::DeceptionHit {
        status: "modified".to_string(),
        registry_digest: SHA.to_string(),
    }
}

fn cloud() -> EvidenceKind {
    EvidenceKind::CloudEntry {
        source: "malwarebazaar".to_string(),
        signature: Some("ZeuS".to_string()),
        tags: vec![],
    }
}

fn sandbox_trace() -> EvidenceKind {
    EvidenceKind::BehaviorTrace {
        trace_seq: 7,
        from_seq: 3,
    }
}

/// 授予并落账（夹具用的助手）。账本自己拒了一行是**夹具错**，直接 panic：
/// 有几条断言测的就是 AdaptError 的类别，混在一起会把断言写成只测包装层的噪音。
fn grant(
    m: &mut Memory,
    l: &mut Ledger,
    id: &str,
    scope: Scope,
    key: &str,
    at: AtGrant<'_>,
    ttl_ms: i64,
) -> Result<u64, AdaptError> {
    let p = m.prepare_grant(id, scope, key, at, Span::new(T0, T0 + ttl_ms), "ops")?;
    let sealed = match l.append(p.entry.clone()) {
        Ok(x) => x.clone(),
        Err(e) => panic!("账本拒了这一行（夹具问题）：{e}"),
    };
    m.apply_grant(&p, &sealed)?;
    Ok(sealed.seq)
}

fn grant_ok(m: &mut Memory, l: &mut Ledger, id: &str, scope: Scope, key: &str) -> u64 {
    grant(
        m,
        l,
        id,
        scope,
        key,
        AtGrant {
            tier: ActionTier::Prompt,
            kinds: &benign_verdict_evidence(),
        },
        30 * DAY,
    )
    .unwrap_or_else(|e| panic!("夹具里的 {id} 授予失败：{e}"))
}

fn q(sha: &str) -> Query<'_> {
    Query {
        sha256: sha,
        signer: None,
        label: None,
    }
}

/// 剥掉注释只留代码。形状检查必须扫这个而不是整份源码：本模块的文档注释里
// 本来就要提"不许出现 `Contribution`""不读时钟"这类词，扫散文等于永远绿。
fn code_only(src: &str) -> String {
    src.lines()
        .map(|l| {
            let t = l.trim_start();
            if t.starts_with("//") {
                ""
            } else {
                match t.find("//") {
                    Some(i) => &t[..i],
                    None => t,
                }
            }
        })
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn crate_file(f: &str) -> String {
    let src =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f)).unwrap();
    match src.find("\n#[cfg(test)]") {
        Some(i) => src[..i].to_string(),
        None => src,
    }
}

/// 扫**整个 crate 的非测试源码**，不是一个手写清单。
///
/// 为什么不在测试里写 `["src/lib.rs", "src/persist.rs"]`：加一个模块而忘了加进清单，那几条
/// 形状检查就退化成"只覆盖旧文件"的永远绿仪式 —— 而新模块恰恰是最可能读时钟、碰磁盘、
/// 把路径写进记录的那一个。目录扫描没有这个失效模式：覆盖面只会随代码自己长。
///
/// `tests.rs` 排除在外是因为它自己就要用 `std::fs`（读源码来做扫描），不排除的话
/// "本层不碰文件系统"这条检查会被测试代码自己触发。
fn source_files() -> Vec<String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out: Vec<String> = std::fs::read_dir(&dir)
        .expect("读不到 src 目录：形状检查已失效")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("rs"))
        .filter(|p| p.file_name().and_then(|x| x.to_str()) != Some("tests.rs"))
        .map(|p| format!("src/{}", p.file_name().unwrap().to_str().unwrap()))
        .collect();
    out.sort();
    out
}

// ── A) 授予：先落账，后生效；拒绝一个字都不写 ─────────────────────────

#[test]
fn a_grant_lands_in_the_ledger_before_it_takes_effect() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    assert_eq!(l.len(), 0);
    assert!(m.grants().is_empty());
    // prepare 只造行，不改状态，也不落账
    let p = m
        .prepare_grant(
            "C-01",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &benign_verdict_evidence(),
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    assert_eq!(l.len(), 0, "prepare 不得碰账本");
    assert!(m.grants().is_empty(), "prepare 不得碰内存态");
    assert!(p.grant.ledger_seq.is_none(), "还没生效的那条不该已经有行号");
    let seq = grant_ok(&mut m, &mut l, "C-01", Scope::Exact, SHA);
    assert_eq!(l.len(), 1, "生效必须有一行账");
    assert_eq!(seq, 0);
    assert_eq!(m.grants()[0].ledger_seq, Some(0), "条目要指得回那行账");
    assert_eq!(l.entries()[0].entry.action, Action::ConsentGrant);
}

#[test]
fn the_grant_detail_key_order_is_the_canonical_bytes() {
    let m = Memory::new();
    let p = m
        .prepare_grant(
            "C-01",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &benign_verdict_evidence(),
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    let body = p.entry.detail.render();
    // 断言"字节就长这样"，不是断言"JSON 能解析"（后者对任意键序都成立，没有证明力）
    assert!(
        body.starts_with(
            "{\"id\":\"C-01\",\"to\":\"granted\",\"scope\":\"exact\",\"key\":\"0123456789abcdef"
        ),
        "detail 键序变了：{body}"
    );
    for k in [
        "\"tier\":\"V2\"",
        "\"granted_at_ms\":1730000000000",
        "\"ttl_ms\":2592000000",
        "\"breadth\":\"这一份内容\"",
        "\"kinds\":[\"anomaly\",\"rule-hit\"]",
        "\"by\":\"ops\"",
    ] {
        assert!(body.contains(k), "detail 里少了 {k}：{body}");
    }
}

#[test]
fn subject_is_the_digest_of_the_human_id_not_the_id_itself() {
    let m = Memory::new();
    let p = m
        .prepare_grant(
            "C-01",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    assert_eq!(p.entry.subject, subject_of("C-01"));
    assert_eq!(
        p.entry.subject,
        r6_hash::sha256(b"C-01").hex(),
        "主键必须由 id 摘要得来，且不拿人写的字符串冒充"
    );
    assert!(r6_evidence::is_hex64(&p.entry.subject));
    assert_ne!(p.entry.subject, "C-01");
}

#[test]
fn blank_fields_are_refused_at_the_door() {
    // 槽位表与实参一一对应（M3-4 的教训：两张表不同长时，测试红的是夹具自己）
    let slots = [("id", "C-1"), ("key", SHA), ("by", "ops")];
    for (name, blank) in [("id", ""), ("key", "   "), ("by", "\t")] {
        let mut s = slots;
        let idx = slots
            .iter()
            .position(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("槽位表里没有 {name}：这张表和实参脱节了"));
        s[idx].1 = blank;
        let m = Memory::new();
        let e = m
            .prepare_grant(
                s[0].1,
                Scope::Exact,
                s[1].1,
                AtGrant {
                    tier: ActionTier::Prompt,
                    kinds: &[],
                },
                Span::new(T0, T0 + 30 * DAY),
                s[2].1,
            )
            .expect_err("空字段不该进许可记忆");
        match &e {
            AdaptError::EmptyField(f) => assert_eq!(*f, name, "{name} 报错却指向 {f}"),
            other => panic!("{name} 必须报 EmptyField，实为 {other:?}"),
        }
    }
}

#[test]
fn exact_scope_demands_a_content_digest_shaped_key() {
    let m = Memory::new();
    // 全是指纹形状之外的东西：短了、含非十六进制字符、根本不是摘要
    let too_short = SHA[..63].to_string();
    let mut bad_hex = SHA[..62].to_string();
    bad_hex.push_str("zz");
    for bad in ["C-01", "not-hex", too_short.as_str(), bad_hex.as_str()] {
        let e = m
            .prepare_grant(
                "C-1",
                Scope::Exact,
                bad,
                AtGrant {
                    tier: ActionTier::Prompt,
                    kinds: &[],
                },
                Span::new(T0, T0 + 30 * DAY),
                "ops",
            )
            .expect_err("垃圾内容键不该被收下");
        assert!(matches!(e, AdaptError::BadKey { .. }), "{e}");
        // 形状错不是"为空"：文案不许把人支去填一个已经填了的字段
        assert!(!e.to_string().contains("不能为空"), "{e}");
    }
    // 空的键是**空**，不是形状错：报 BadKey 会让人去查一个根本不存在的键
    let e = m
        .prepare_grant(
            "C-1",
            Scope::Exact,
            "",
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .expect_err("空键不该被收下");
    assert!(matches!(e, AdaptError::EmptyField("key")), "{e}");
    assert!(e.to_string().contains("不能为空"), "{e}");
    // 同一条键给 Signer 作用域就合法 —— 拒的是"Exact 的键必须像摘要"，不是这个字符串本身
    assert!(m
        .prepare_grant(
            "C-1",
            Scope::Signer,
            "Example Corp",
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[]
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .is_ok());
}

#[test]
fn ttl_length_and_clock_order_are_different_errors() {
    // 同一条"M3-1/M3-3 错误类"：两种失败模式的处置动作不同（一个改到期策略，一个改时间戳），
    // 因此必须各有变体，且各自的文案不许说对方的话。
    let m = Memory::new();
    let too_short = m
        .prepare_grant(
            "C-1",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 5_000),
            "ops",
        )
        .expect_err("记住 5 秒不是许可");
    let paradox = m
        .prepare_grant(
            "C-2",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 - 1),
            "ops",
        )
        .expect_err("一出生就过期的许可不该被接受");
    assert_ne!(too_short, paradox, "两类失败不得共用一个变体");
    assert!(matches!(
        too_short,
        AdaptError::TtlOutOfRange { ttl_ms: 5000 }
    ));
    assert!(matches!(
        paradox,
        AdaptError::ClockParadox {
            granted_at_ms: 1_730_000_000_000,
            expires_at_ms: 1_729_999_999_999
        }
    ));
    assert!(
        too_short.to_string().contains("5000"),
        "{too_short} 要带真实长度"
    );
    assert!(!too_short.to_string().contains("不晚于"), "{too_short}");
    assert!(!paradox.to_string().contains("不在"), "{paradox}");
    // 上限也要挡住：三年不是"更宽容的许可"，是永久有效
    let too_long = m
        .prepare_grant(
            "C-3",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + MAX_TTL_MS + 1),
            "ops",
        )
        .expect_err("超过寿命上限");
    assert!(matches!(too_long, AdaptError::TtlOutOfRange { .. }));
}

#[test]
fn the_ttl_cap_is_one_year_and_the_floor_is_a_minute() {
    // 这两个数没有 §7.11 的出处，是本工程的判断。**钉住数值本身**，改数就得改这条测试并说明理由，
    // 免得"寿命上限"在某次顺手重构里变成 i64::MAX。
    assert_eq!(MAX_TTL_MS, 365 * 24 * 3600 * 1000);
    assert_eq!(MIN_TTL_MS, 60 * 1000);
    // 这一条已经搬到编译期（见 lib.rs 里的 `const _: () = assert!(..)`）
}

#[test]
fn duplicate_ids_and_capacity_are_refused() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    let e = grant(
        &mut m,
        &mut l,
        "C-1",
        Scope::Exact,
        OTHER_SHA,
        AtGrant {
            tier: ActionTier::Prompt,
            kinds: &[],
        },
        30 * DAY,
    )
    .expect_err("同 id 该拒");
    assert!(matches!(e, AdaptError::DuplicateId(_)), "{e}");
    assert_eq!(l.len(), 1, "被拒的重复授予不得多写一行账");
    // 容量：填满到上限再进一步
    let mut big = Memory::new();
    let bl = Ledger::new();
    for i in 0..MAX_GRANTS {
        big.grants.push(Grant {
            id: format!("G-{i}"),
            scope: Scope::Product,
            key: format!("prod-{i}"),
            granted_at_ms: T0,
            expires_at_ms: T0 + 30 * DAY,
            tier_at_grant: ActionTier::Prompt,
            kinds_at_grant: vec![],
            by: "fixture".to_string(),
            ledger_seq: None,
            status: GrantStatus::Active,
        });
    }
    let e = big
        .prepare_grant(
            "one-too-many",
            Scope::Product,
            "prod-x",
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .expect_err("超过 MAX_GRANTS 不该被收下");
    assert_eq!(bl.len(), 0, "容量拒绝不写账");
    let t = e.to_string();
    assert!(
        t.contains("1024") && t.contains("许可记忆不是白名单库"),
        "{t}"
    );
}

// ── B) 确证类一票否决：§7.11② 与 §6.6.2 的那条隔离 ────────────────────

#[test]
fn confirmed_evidence_refuses_the_grant_and_names_the_class() {
    let m = Memory::new();
    for (k, label) in [
        (
            EvidenceKind::HashMatch {
                source: "s1".to_string(),
            },
            "hash-match",
        ),
        (cloud(), "cloud-entry"),
        (sandbox_trace(), "behavior-trace"),
        (
            EvidenceKind::EmulatedAnchor { offset: 0, len: 8 },
            "emulated-anchor",
        ),
        (deception(), "deception-hit"),
    ] {
        let e = m
            .prepare_grant(
                "C-1",
                Scope::Exact,
                SHA,
                AtGrant {
                    tier: ActionTier::Prompt,
                    kinds: &kinds(&[k]),
                },
                Span::new(T0, T0 + 30 * DAY),
                "ops",
            )
            .expect_err("{label} 是确证类，不该记下许可");
        match &e {
            AdaptError::Vetoed { kinds } => {
                assert_eq!(kinds, &vec![label], "{label} 被否决却报成 {kinds:?}")
            }
            other => panic!("{label} 必须报 Vetoed，实为 {other:?}"),
        }
        assert!(e.to_string().contains(label), "{e} 要点名是哪一类");
    }
}

#[test]
fn a_canary_hit_cannot_be_whitelisted() {
    // §6.6.2 / M3-3 欠下的那条：诱捕命中**不允许**一键加白。
    // 这里测的是它不再是空对空：既能拒，也拒得出来是因为变体在名单里，
    // 而不是因为代码里搜到了 "canary" 这个字符串。
    let mut m = Memory::new();
    let mut l = Ledger::new();
    let e = grant(
        &mut m,
        &mut l,
        "C-9",
        Scope::Exact,
        SHA,
        AtGrant {
            tier: ActionTier::Prompt,
            kinds: &kinds(&[deception()]),
        },
        30 * DAY,
    )
    .expect_err("蜜标命中被加白了");
    assert!(matches!(e, AdaptError::Vetoed { .. }), "{e}");
    assert_eq!(l.len(), 0, "拒绝不许留下一行授予");
    assert!(m.grants().is_empty());
    // 反向对照：诱捕命中若退化成 Anomaly{code:"canary.*"}，这条禁令就消失了
    let as_anomaly = EvidenceKind::Anomaly {
        code: "canary.modified".to_string(),
        mutable: false,
    };
    assert_eq!(veto_label(&as_anomaly), None);
    assert_eq!(veto_label(&deception()), Some("deception-hit"));
}

#[test]
fn the_veto_table_is_exhaustive_over_every_evidence_kind() {
    // 每一类证据各自裁决一次。新增变体时 veto_label 编译失败（没有 _ 分支），
    // 而**改了分类**时这条表会红 —— 分类是安全边界，不该被顺手改掉。
    let table: Vec<(EvidenceKind, Option<&str>)> = vec![
        (
            EvidenceKind::HashMatch {
                source: "s1".to_string(),
            },
            Some("hash-match"),
        ),
        (EvidenceKind::Literal { offset: 0, len: 4 }, None),
        (
            EvidenceKind::StructAnchor {
                section: ".text".to_string(),
                rva: 1,
                len: 2,
            },
            None,
        ),
        (
            EvidenceKind::FeatureMatch {
                feature: "impash.func".to_string(),
                digest: SHA.to_string(),
            },
            None,
        ),
        (
            EvidenceKind::ContainerMember {
                path: "a/b.txt".to_string(),
            },
            None,
        ),
        (
            EvidenceKind::RuleHit {
                rule_id: "r".to_string(),
                module_version: ContentVersion::new(1, 0, 0),
            },
            None,
        ),
        (EvidenceKind::GeneticMatch { similarity: 80 }, None),
        (
            EvidenceKind::ModelFeatures {
                model: "pe-v1".to_string(),
                top_features: vec![("x".to_string(), 1)],
            },
            None,
        ),
        (
            EvidenceKind::EmulatedAnchor { offset: 0, len: 4 },
            Some("emulated-anchor"),
        ),
        (
            EvidenceKind::BehaviorTrace {
                trace_seq: 1,
                from_seq: 0,
            },
            Some("behavior-trace"),
        ),
        (
            EvidenceKind::Anomaly {
                code: "x".to_string(),
                mutable: true,
            },
            None,
        ),
        (deception(), Some("deception-hit")),
        (cloud(), Some("cloud-entry")),
        (
            EvidenceKind::UserConsent {
                scope: "exact".to_string(),
                granted_at_ms: T0,
            },
            None,
        ),
    ];
    assert_eq!(table.len(), 14, "证据类型共 14 个变体，改动时这里要一起数");
    for (k, want) in &table {
        assert_eq!(&veto_label(k), want, "分类与表不符：{k:?}");
        // 非确证类也必须有标签（它们要进账，否则"当时看到了什么"无法重放）
        assert!(!kind_labels(std::slice::from_ref(k)).is_empty());
    }
}

#[test]
fn a_cloud_hit_after_the_grant_overrides_it_at_consult_time() {
    // 授予侧那次否决不够：许可之后第二天云端说这是 ZeuS，这条许可必须**当场**不再生效。
    // 只判授予侧等于"放行过一次就永久免疫"，正是 §7.11.1 写的投毒路径。
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    let e = m.consult(&q(SHA), ActionTier::Prompt, &kinds(&[cloud()]), T0 + 1);
    match &e {
        Effect::Overridden { id, kinds } => {
            assert_eq!(id, "C-1");
            assert_eq!(*kinds, vec!["cloud-entry"]);
        }
        other => panic!("云已判恶意时必须是 Overridden，实为 {other:?}"),
    }
    assert!(e.describes_itself().contains("cloud-entry"), "{e:?}");
    // 同一条许可在**没有**确证依据时仍然正常降档（证明上面那条红不是许可本身失效了）
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + 1),
        Effect::StepDown {
            id: "C-1".to_string(),
            from: ActionTier::Prompt,
            to: ActionTier::Record
        }
    );
}

// ── C) consult 的影响空间：I13 的落点 ─────────────────────────────────

#[test]
fn only_prompt_ever_steps_down_and_only_to_record() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    let now = T0 + DAY;
    for tier in [
        ActionTier::Allow,
        ActionTier::Record,
        ActionTier::Prompt,
        ActionTier::Block,
        ActionTier::Contain,
    ] {
        let e = m.consult(&q(SHA), tier, &[], now);
        match (&tier, &e) {
            (ActionTier::Prompt, Effect::StepDown { ref id, from, to }) => {
                assert_eq!(
                    id, "C-1",
                    "降打扰那一次必须指得回是哪条许可，否则答不出【为什么没问我】"
                );
                assert_eq!(*from, ActionTier::Prompt);
                // 唯一合法的降档落点。出现 V0 就意味着"一次点击把恶意变成放行"。
                assert_eq!(*to, ActionTier::Record, "降档只能降到 V1：{e:?}");
            }
            (ActionTier::Block, Effect::Review { .. })
            | (ActionTier::Contain, Effect::Review { .. }) => {}
            (ActionTier::Allow, Effect::Nothing) | (ActionTier::Record, Effect::Nothing) => {}
            (t, other) => panic!("{t} 上的结果不该是 {other:?}"),
        }
        // 全局禁令：任何一档都不可能拿到"放行"
        assert!(
            !matches!(
                e,
                Effect::StepDown {
                    to: ActionTier::Allow,
                    ..
                }
            ),
            "V3/V4 绝不允许由端侧放宽（I13）"
        );
    }
}

#[test]
fn a_block_with_consent_goes_to_a_human_not_a_release() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Signer, "Example Corp");
    let qq = Query {
        sha256: OTHER_SHA,
        signer: Some("Example Corp"),
        label: None,
    };
    let e = m.consult(&qq, ActionTier::Block, &[], T0 + DAY);
    assert_eq!(
        e,
        Effect::Review {
            id: "C-1".to_string()
        }
    );
    let d = e.describes_itself();
    assert!(
        d.contains("不放松") && d.contains("V3/V4") && d.contains("仍需人判"),
        "{d}"
    );
    // 这句话不许承诺一个不存在的机制：`Review` 今天的**全部**后果是账上多一行
    // `effect:"review"`，没有队列、没有人被通知。写成"已转人工复核"就是假话
    // （本轮先前就是这么写的 —— 是在写 §19-Q11c 那条"复核队列本身不存在"时才发现输出与事实不符。
    // 注意**没有任何测试能发现"这句话是假的"**，所以这一条断言就是补上的那只眼睛）。
    for promised in ["队列", "已通知", "等待处理", "已排"] {
        assert!(
            !d.contains(promised),
            "生效说明承诺了不存在的机制 {promised:?}：{d}"
        );
    }
}

#[test]
fn a_signer_query_without_a_signer_matches_no_signer_grant() {
    // 命中的关键安全性：**没有签名主体**不等于"匹配所有 signer 作用域的许可"。
    // 写成通配的话，攻击者只要交付一个未签名的二进制，就能撞上"这家厂商的所有二进制我都放行"。
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Signer, "Example Corp");
    let unsigned = Query {
        sha256: OTHER_SHA,
        signer: None,
        label: None,
    };
    assert_eq!(
        m.consult(&unsigned, ActionTier::Prompt, &[], T0 + DAY),
        Effect::Nothing
    );
    // 而带**另一个**主体的也不该匹配
    let other = Query {
        sha256: OTHER_SHA,
        signer: Some("Other Corp"),
        label: None,
    };
    assert_eq!(
        m.consult(&other, ActionTier::Prompt, &[], T0 + DAY),
        Effect::Nothing
    );
    let same = Query {
        sha256: OTHER_SHA,
        signer: Some("Example Corp"),
        label: None,
    };
    assert!(matches!(
        m.consult(&same, ActionTier::Prompt, &[], T0 + DAY),
        Effect::StepDown { .. }
    ));
}

#[test]
fn a_product_label_grant_matches_only_that_label() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Product, "adobe-updater");
    let q1 = Query {
        sha256: OTHER_SHA,
        signer: None,
        label: Some("adobe-updater"),
    };
    let q2 = Query {
        sha256: OTHER_SHA,
        signer: None,
        label: Some("other-thing"),
    };
    assert!(matches!(
        m.consult(&q1, ActionTier::Prompt, &[], T0 + DAY),
        Effect::StepDown { .. }
    ));
    assert_eq!(
        m.consult(&q2, ActionTier::Prompt, &[], T0 + DAY),
        Effect::Nothing
    );
}

#[test]
fn the_expiry_boundary_is_inclusive_and_the_record_survives() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA); // 到期 = T0 + 30*DAY
    let exp = T0 + 30 * DAY;
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], exp - 1),
        Effect::StepDown {
            id: "C-1".to_string(),
            from: ActionTier::Prompt,
            to: ActionTier::Record
        },
        "最后一毫秒仍然生效：边界要说得清"
    );
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], exp),
        Effect::Nothing
    );
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], exp + 1),
        Effect::Nothing
    );
    // 过期不是一次动作，没有留痕可写 —— 但条目**必须还在**，报表要能数出"过期 1 条"
    assert_eq!(m.grants().len(), 1, "过期不许把记录抹掉");
    let s = m.stats(exp);
    assert_eq!((s.total, s.active, s.lapsed, s.revoked), (1, 0, 1, 0));
}

#[test]
fn revoking_leaves_a_row_and_stops_applying_but_not_the_book() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    let gseq = grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    let p = m.prepare_revoke("C-1", "ops", T0 + DAY).unwrap();
    assert_eq!(l.len(), 1, "prepare_revoke 不写账");
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    m.apply_revoke(&p, &sealed).unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l.entries()[1].entry.action, Action::ConsentRevoke);
    assert_eq!(
        l.entries()[1].entry.detail.opt_str("id"),
        Some("C-1"),
        "撤销行要指得回被撤的那条"
    );
    assert_eq!(
        l.entries()[1].entry.detail.opt_str("scope"),
        Some("exact"),
        "撤销行带上被撤销那条的作用域：审计时宽度要说得出"
    );
    assert_eq!(l.entries()[1].entry.detail.opt_str("key"), Some(SHA));
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + DAY + 1),
        Effect::Nothing
    );
    let g = &m.grants()[0];
    assert!(matches!(g.status, GrantStatus::Revoked { .. }));
    assert_eq!(g.ledger_seq, Some(gseq), "授予那行号不能被撤销覆盖掉");
    // 二次撤销：拒绝，且不写第二行
    let e = m
        .prepare_revoke("C-1", "ops", T0 + 2 * DAY)
        .expect_err("二次撤销该拒");
    assert!(matches!(e, AdaptError::AlreadyRevoked(_)), "{e}");
    assert_eq!(l.len(), 2);
    assert!(e.to_string().contains("不可覆盖"), "{e}");
    // 撤销一个不存在的
    assert!(matches!(
        m.prepare_revoke("C-404", "ops", T0 + 2 * DAY),
        Err(AdaptError::UnknownId(_))
    ));
    assert_eq!(l.len(), 2, "未知 id 的撤销也不写账");
    // 过期那天撤销：expired 标志要如实
    let p2 = m.prepare_revoke("C-1", "ops", T0 + 40 * DAY);
    assert!(
        matches!(p2, Err(AdaptError::AlreadyRevoked(_))),
        "过期不影响【已撤销】这个终态"
    );
}

#[test]
fn a_disabled_memory_neither_consults_nor_accepts_new_grants() {
    // I13 的"可关"要是真的：关着还能写，就等于关掉之后再打开，条目照样生效。
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    m.set_enabled(false);
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + DAY),
        Effect::Nothing
    );
    let e = m
        .prepare_grant(
            "C-2",
            Scope::Exact,
            OTHER_SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .expect_err("关闭状态下不接受新授予");
    assert!(matches!(e, AdaptError::Disabled), "{e}");
    assert_eq!(l.len(), 1);
    m.set_enabled(true);
    assert!(matches!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + DAY),
        Effect::StepDown { .. }
    ));
}

#[test]
fn the_first_live_match_wins_when_two_grants_cover_the_file() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    // 故意先放一条已过期的 Exact，再放一条有效的 Signer
    m.grants.push(Grant {
        id: "C-old".to_string(),
        scope: Scope::Exact,
        key: SHA.to_string(),
        granted_at_ms: T0 - 100 * DAY,
        expires_at_ms: T0 - 70 * DAY,
        tier_at_grant: ActionTier::Prompt,
        kinds_at_grant: vec![],
        by: "fixture".to_string(),
        ledger_seq: None,
        status: GrantStatus::Active,
    });
    grant_ok(&mut m, &mut l, "C-new", Scope::Signer, "Example Corp");
    let qq = Query {
        sha256: SHA,
        signer: Some("Example Corp"),
        label: None,
    };
    match m.consult(&qq, ActionTier::Prompt, &[], T0) {
        Effect::StepDown { .. } => {}
        other => panic!("已过期的那条不该挡住有效的那条：{other:?}"),
    }
    // 已过期那条自己单独被查时不生效
    let only = Query {
        sha256: SHA,
        signer: None,
        label: None,
    };
    assert_eq!(
        m.consult(&only, ActionTier::Prompt, &[], T0),
        Effect::Nothing
    );
}

// ── D) 收据：apply 只认从账本里出来的那四条 ───────────────────────────

#[test]
fn apply_refuses_a_receipt_that_is_not_the_right_action_or_subject() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    let p = m
        .prepare_grant(
            "C-1",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    // 拿一条别的动作的行当收据
    let other = Entry::new(
        Action::Restore,
        T0,
        subject_of("C-1"),
        JsonValue::obj(vec![]),
    );
    let sealed = l.append(other).unwrap().clone();
    let e = m.apply_grant(&p, &sealed).expect_err("动作不对的收据该拒");
    assert!(matches!(e, AdaptError::BadReceipt { .. }), "{e}");
    assert!(m.grants().is_empty());
    // 主键对不上：拿 C-2 的收据去生效 C-1
    let mut l2 = Ledger::new();
    let p2 = m
        .prepare_grant(
            "C-2",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    let s2: Sealed = l2.append(p2.entry.clone()).unwrap().clone();
    let e2 = m.apply_grant(&p, &s2).expect_err("收据不是这笔的");
    assert!(
        matches!(e2, AdaptError::BadReceipt { ref why, .. } if why.contains("id")),
        "{e2}"
    );
    assert!(matches!(
        e2,
        AdaptError::BadReceipt { ref id, .. } if id == "C-1"
    ));
}

#[test]
fn a_hand_forged_receipt_is_refused() {
    let mut m = Memory::new();
    let p = m
        .prepare_grant(
            "C-1",
            Scope::Exact,
            SHA,
            AtGrant {
                tier: ActionTier::Prompt,
                kinds: &[],
            },
            Span::new(T0, T0 + 30 * DAY),
            "ops",
        )
        .unwrap();
    let bogus = Sealed {
        seq: 0,
        prev: GENESIS.to_string(),
        entry: p.entry.clone(),
        hash: "not-a-hash".to_string(),
    };
    let e = m.apply_grant(&p, &bogus).expect_err("手搓的收据必须被拒");
    assert!(matches!(e, AdaptError::BadReceipt { .. }), "{e}");
    assert!(e.to_string().contains("不是从账本里出来的"), "{e}");
    assert!(m.grants().is_empty());
}

// ── D2) 全局开关：改的是"这一整类能力"，同样必须先落账 ────────────────

#[test]
fn a_config_flip_only_takes_effect_after_its_ledger_row() {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    let p = m.prepare_config(false, "ops", T0 + DAY).unwrap();
    assert!(m.is_enabled(), "prepare 阶段不该改状态");
    assert_eq!(p.entry.action, Action::ConsentConfig);
    // 开关不针对某一条许可 ⇒ 主键是"这一类动作本身"的摘要，不是任何一条 id 的摘要。
    assert_eq!(p.entry.subject, subject_of("consent:config"));
    assert_ne!(p.entry.subject, subject_of("C-1"));
    assert_eq!(
        p.entry.detail.render(),
        "{\"to\":\"disabled\",\"enabled\":false,\"grants_at_change\":1,\"by\":\"ops\"}",
        "开关行的键序就是规范字节：grants_at_change 让【关的时候账上有几条】可审"
    );
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    assert!(m.is_enabled(), "只落账还不算生效");
    m.apply_config(&p, &sealed).unwrap();
    assert!(!m.is_enabled());
    // 与 set_enabled 那条用例互补：这条证明【走收据】也能关掉，而且关着确实不压制任何东西
    assert_eq!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + 2 * DAY),
        Effect::Nothing
    );
    // 开回来走同一道门，不许留一条"只能关不能开"的后门
    let up = m.prepare_config(true, "ops", T0 + 2 * DAY).unwrap();
    let s2 = l.append(up.entry.clone()).unwrap().clone();
    m.apply_config(&up, &s2).unwrap();
    assert!(m.is_enabled());
    assert!(matches!(
        m.consult(&q(SHA), ActionTier::Prompt, &[], T0 + 2 * DAY),
        Effect::StepDown { .. }
    ));
    assert_eq!(l.len(), 3, "授予 1 行 + 开关 2 行，一行不多");
}

#[test]
fn an_idempotent_flip_is_refused_and_does_not_occupy_a_row() {
    // 报表要回答"这个开关被动过几次"。幂等变更静默成功会让那个数虚高，
    // 而一线查账时最想分辨的正是"改过两次"与"点了四次其中两次什么也没改"。
    let mut m = Memory::new();
    let mut l = Ledger::new();
    let mut applied = 0usize;
    // 起始是"开"：第一次 want=true 是幂等的，后面三次各真的改了一次
    for (want, at) in [
        (true, T0),
        (false, T0 + DAY),
        (false, T0 + 2 * DAY),
        (true, T0 + 3 * DAY),
    ] {
        match m.prepare_config(want, "ops", at) {
            Ok(p) => {
                let s = l.append(p.entry.clone()).unwrap().clone();
                m.apply_config(&p, &s).unwrap();
                applied += 1;
            }
            Err(e) => assert!(
                matches!(e, AdaptError::NoChange { enabled } if enabled == want),
                "{e}"
            ),
        }
    }
    assert_eq!(applied, 2, "四次尝试里只有两次真的改了状态");
    assert_eq!(l.len(), 2);
    assert_eq!(
        l.entries()
            .iter()
            .filter(|s| s.entry.action == Action::ConsentConfig)
            .count(),
        2,
        "账上的开关行数 = 实际变更次数，一次不多"
    );
    // 空白 by 是**入参错**，与幂等是两回事，先判前者
    let mut off = Memory::new();
    off.set_enabled(false);
    let g = off
        .prepare_config(true, "  ", T0)
        .expect_err("没有执行者的开关变更不认");
    assert!(matches!(g, AdaptError::EmptyField("by")), "{g}");
    assert!(off
        .prepare_config(true, "ops", T0)
        .is_ok_and(|p| p.entry.detail.opt_str("to") == Some("enabled")));
}

#[test]
fn a_forged_config_receipt_does_not_flip_the_switch() {
    let mut m = Memory::new();
    let p = m.prepare_config(false, "ops", T0).unwrap();
    // 1) 手搓的（没进过账本的）收据
    let bogus = Sealed {
        seq: 0,
        prev: GENESIS.to_string(),
        entry: p.entry.clone(),
        hash: "not-a-hash".to_string(),
    };
    let e = m.apply_config(&p, &bogus).expect_err("手搓的收据必须被拒");
    assert!(e.to_string().contains("不是从账本里出来的"), "{e}");
    assert!(m.is_enabled());
    // 2) 动作不对：拿一笔撤销行为的行当开关收据
    let mut l = Ledger::new();
    let wrong_action = Entry::new(
        Action::ConsentRevoke,
        T0,
        subject_of("consent:config"),
        JsonValue::obj(vec![("to", JsonValue::str("disabled"))]),
    );
    let s = l.append(wrong_action).unwrap().clone();
    assert!(matches!(
        m.apply_config(&p, &s),
        Err(AdaptError::BadReceipt { .. })
    ));
    // 3) 主键不对：开关行写成了某条许可的摘要
    let wrong_subject = Entry::new(
        Action::ConsentConfig,
        T0,
        subject_of("C-1"),
        JsonValue::obj(vec![("to", JsonValue::str("disabled"))]),
    );
    let s = l.append(wrong_subject).unwrap().clone();
    let e3 = m.apply_config(&p, &s).expect_err("主键不对的收据该拒");
    assert!(
        matches!(e3, AdaptError::BadReceipt { ref id, .. } if id == "consent:config"),
        "{e3}"
    );
    // 4) 目标状态不对：账上写的是"开"，手里要生效的是"关"
    let wrong_to = Entry::new(
        Action::ConsentConfig,
        T0,
        subject_of("consent:config"),
        JsonValue::obj(vec![("to", JsonValue::str("enabled"))]),
    );
    let s = l.append(wrong_to).unwrap().clone();
    let e = m
        .apply_config(&p, &s)
        .expect_err("收据说的方向与待生效相反");
    assert!(e.to_string().contains("目标状态"), "{e}");
    assert!(m.is_enabled(), "四种伪造都没让开关动过");
    // 真走一遍账本，确认失败的是伪造而不是这道门本身
    let real = l.append(p.entry.clone()).unwrap().clone();
    m.apply_config(&p, &real).unwrap();
    assert!(!m.is_enabled());
}

// ── E) 落盘往返：坏一行拒整本 ─────────────────────────────────────────

fn sample_memory() -> Memory {
    let mut m = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut m, &mut l, "C-1", Scope::Exact, SHA);
    grant_ok(&mut m, &mut l, "C-2", Scope::Signer, "Example Corp");
    let p = m.prepare_revoke("C-2", "ops", T0 + 2 * DAY).unwrap();
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    m.apply_revoke(&p, &sealed).unwrap();
    m
}

#[test]
fn the_book_round_trips_byte_for_byte() {
    let m = sample_memory();
    let text = m.to_text();
    let back = Memory::from_text(&text).unwrap();
    assert_eq!(back.to_text(), text, "往返必须逐字节相同");
    assert_eq!(back, m);
    assert_eq!(
        back.grants()[1].status,
        GrantStatus::Revoked {
            at_ms: T0 + 2 * DAY,
            by: "ops".to_string(),
            ledger_seq: Some(2)
        },
        "撤销的三个字段都得活着回来"
    );
    assert!(text.starts_with(&format!(
        "{{\"v\":\"{CONSENT_VERSION}\",\"k\":\"c\",\"enabled\":true}}"
    )));
}

#[test]
fn an_empty_file_is_a_fresh_enabled_empty_book() {
    let m = Memory::from_text("").unwrap();
    assert!(m.is_enabled());
    assert!(m.grants().is_empty());
}

#[test]
fn one_bad_line_refuses_the_whole_book() {
    let text = sample_memory().to_text();
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "改版本",
            text.replace(CONSENT_VERSION, "r6consent/2"),
            "未知版本",
        ),
        (
            "缺键",
            text.replacen("\"by\":\"ops\"", "\"bx\":\"ops\"", 1),
            "缺少键",
        ),
        (
            "未知行种",
            text.replacen("\"k\":\"g\"", "\"k\":\"x\"", 1),
            "未知行种",
        ),
        (
            "未知作用域",
            text.replace("\"scope\":\"exact\"", "\"scope\":\"all\""),
            "未知作用域",
        ),
        (
            "未知档位",
            text.replace("\"tier\":\"V2\"", "\"tier\":\"V9\""),
            "未知档位",
        ),
        (
            "未知证据标签",
            text.replace("\"rule-hit\"", "\"whatever\""),
            "未知证据标签",
        ),
        (
            "未知状态",
            text.replace("\"st\":\"active\"", "\"st\":\"gone\""),
            "未知状态",
        ),
        ("JSON 坏了", text.replacen("C-1", "C-1\" ,", 1), "JSON"),
        (
            "到期早于授予",
            text.replace(
                &format!("\"granted_at_ms\":{T0},\"expires_at_ms\":{}", T0 + 30 * DAY),
                &format!("\"granted_at_ms\":{T0},\"expires_at_ms\":{}", T0 - 1),
            ),
            "不晚于",
        ),
        (
            "同 id 出现两次",
            format!("{text}{}", text.lines().nth(1).unwrap()),
            "第二次",
        ),
        (
            "配置行跑到中间",
            {
                let mut v: Vec<&str> = text.lines().collect();
                let c = v.remove(0);
                v.push(c);
                v.join("\n")
            },
            "第一行",
        ),
    ];
    for (name, tampered, want) in cases {
        let e = Memory::from_text(&tampered).expect_err(&format!("{name} 之后整本该拒")[..]);
        let t = e.to_string();
        assert!(t.contains(want), "{name} 报的不对：{t}");
        assert!(t.contains("第 "), "{t} 必须带行号才能去文件里看");
    }
    // 自检：这些改动确实改到了字节（否则整串"全都拒"可能是因为根本没改）
    assert_ne!(text.replace(CONSENT_VERSION, "r6consent/2"), text);
    assert!(Memory::from_text(&text).is_ok(), "原样必须读得回来");
}

#[test]
fn the_disabled_switch_survives_a_restart() {
    let mut m = sample_memory();
    m.set_enabled(false);
    let back = Memory::from_text(&m.to_text()).unwrap();
    assert!(!back.is_enabled(), "关掉这件事必须活得过重启");
    assert_eq!(back.grants().len(), 2);
    assert_eq!(
        back.consult(&q(SHA), ActionTier::Prompt, &[], T0 + DAY),
        Effect::Nothing
    );
    // 而且导出物里这件事是**写明的**，不是靠"文件里没有配置行"推断的
    assert!(m.to_text().contains("\"enabled\":false"));
}

#[test]
fn stats_reports_counts_and_per_scope_width() {
    let m = sample_memory();
    let s = m.stats(T0 + 3 * DAY);
    assert_eq!(s.total, 2);
    assert_eq!(s.active, 1);
    assert_eq!(s.revoked, 1);
    assert_eq!(s.lapsed, 0);
    assert_eq!((s.exact, s.signer, s.product), (1, 1, 0));
    assert!(s.enabled);
    // 宽度必须分得清：把"放过一个文件"与"放过一家厂商"并排印成"许可 2 条"是假报表
    assert_eq!(Scope::Exact.breadth(), "这一份内容");
    assert!(Scope::Signer.breadth().contains("签名主体"));
    assert!(Scope::Product.breadth().contains("产品标签"));
    assert_ne!(Scope::Exact.breadth(), Scope::Signer.breadth());
}

// ── F) 生效行：许可"今天到底改了什么"必须查得到 ───────────────────────

#[test]
fn an_effect_that_changed_nothing_writes_no_row() {
    let e = apply_entry(&Effect::Nothing, SHA, ActionTier::Prompt, T0, "on-access");
    assert!(
        e.is_none(),
        "【什么都没改】不是一件事，给它写行会把次数变成扫描数"
    );
}

/// 三个生效类别各写什么字节。主键是**被判决那份内容**的摘要，不是许可 id：
/// 查账的人手里先有的是文件哈希。
fn effect_cases() -> Vec<(Effect, &'static str)> {
    vec![
        (
            Effect::StepDown {
                id: "C-1".to_string(),
                from: ActionTier::Prompt,
                to: ActionTier::Record,
            },
            "{\"id\":\"C-1\",\"effect\":\"step-down\",\"tier\":\"V2\",\"from\":\"V2\",\"to\":\"V1\",\"by\":\"ops\"}",
        ),
        (
            Effect::Review {
                id: "C-9".to_string(),
            },
            "{\"id\":\"C-9\",\"effect\":\"review\",\"tier\":\"V3\",\"by\":\"ops\"}",
        ),
        (
            Effect::Overridden {
                id: "C-2".to_string(),
                kinds: vec!["cloud-entry", "deception-hit"],
            },
            "{\"id\":\"C-2\",\"effect\":\"overridden\",\"tier\":\"V4\",\"kinds\":[\"cloud-entry\",\"deception-hit\"],\"by\":\"ops\"}",
        ),
    ]
}

#[test]
fn each_effect_writes_exactly_the_bytes_the_ledger_will_hash() {
    for (eff, want) in effect_cases() {
        let tier = match eff {
            Effect::Overridden { .. } => ActionTier::Contain,
            Effect::Review { .. } => ActionTier::Block,
            _ => ActionTier::Prompt,
        };
        let e = apply_entry(&eff, SHA, tier, T0, "ops").unwrap();
        assert_eq!(e.action, Action::ConsentApply);
        assert_eq!(e.subject, SHA, "主键必须是内容摘要");
        assert_ne!(e.subject, subject_of("C-1"));
        assert_eq!(e.detail.render(), want, "生效行的键序就是规范字节");
    }
    // 三个标签是闭集：出现第四个就意味着有人在给"放行"找一个看起来无害的名字
    let tags: [&str; 3] = ["step-down", "review", "overridden"];
    for (eff, _) in effect_cases() {
        let e = apply_entry(&eff, SHA, ActionTier::Prompt, T0, "ops").unwrap();
        let t = e.detail.opt_str("effect").unwrap();
        assert!(tags.contains(&t), "非闭集的生效标签 {t:?}");
    }
    // 反证：把标签写错的那条必须红（否则上面两段循环是在比对自己的复制粘贴）
    let (eff, _) = effect_cases().into_iter().next().unwrap();
    let e = apply_entry(&eff, SHA, ActionTier::Prompt, T0, "ops").unwrap();
    assert_ne!(
        e.detail.render(),
        e.detail.render().replace("\"step-down\"", "\"released\""),
        "生效标签必须真的出现在字节里"
    );
}

#[test]
fn a_review_row_has_no_field_that_could_be_read_as_a_release() {
    // "review" 那行里不许出现 to/target/release 这类字段：它今天是空的，
    // 但字段存在本身就是"哪天可以填上放行"的接口。
    let e = apply_entry(
        &Effect::Review {
            id: "C-1".to_string(),
        },
        SHA,
        ActionTier::Block,
        T0,
        "ops",
    )
    .unwrap();
    let body = e.detail.render();
    for forbidden in ["release", "\"to\"", "allow", "target"] {
        assert!(
            !body.contains(forbidden),
            "复核行里出现了 {forbidden:?}：{body}"
        );
    }
    assert!(body.contains("\"effect\":\"review\""), "{body}");
}

// ── G) 形状检查：写不成运行期断言的那几条 ─────────────────────────────

#[test]
fn the_adapt_layer_never_reaches_the_verdict_path() {
    // 与 I11 同一手法：最硬的实现方式是**不给依赖**（Cargo.toml 里没有 r6-engine）。
    // 这里从源码侧再确认一次：判决通道的名字一个都不许出现。
    for f in source_files() {
        let code = code_only(&crate_file(&f));
        for banned in ["r6_engine", "Contribution", "Score::", "fuse("] {
            assert!(
                !code.contains(banned),
                "{f} 里出现了 {banned}：端侧自适应拿到了判决通道"
            );
        }
    }
}

#[test]
fn no_effect_variant_can_release_anything() {
    // `Effect` 里没有"放行"这个变体 —— 这条是 I13 的类型层表达。
    // 扫代码而不是靠人记：出现 Release/Allow 作为返回值的那个"值"就该红。
    let code = code_only(&crate_file("src/lib.rs"));
    let body = code
        .split("pub enum Effect")
        .nth(1)
        .and_then(|s| s.split("impl Effect").next())
        .unwrap_or_default()
        .to_string();
    assert!(
        body.contains("StepDown") && body.contains("Overridden"),
        "扫描没扫到枚举本体，检查已失效"
    );
    for banned in ["Release", "Allow,"] {
        assert!(
            !body.contains(banned),
            "Effect 里出现了 {banned}：许可拿到了放行能力"
        );
    }
    // 变体数钉住：加第五个变体必须同时改这几条测试与 §7.11 的文档
    assert_eq!(
        body.lines()
            .filter(|l| l.trim().starts_with("Nothing")
                || l.trim().starts_with("StepDown")
                || l.trim().starts_with("Review")
                || l.trim().starts_with("Overridden"))
            .count(),
        4
    );
}

#[test]
fn the_veto_match_has_no_wildcard_arm() {
    // `veto_label` 的守卫：没有 `_ =>` 分支，新增证据类型时编译失败。
    // 这条测试守的是**那个守卫还在不在**（有人加个兜底就静默变成默认放行）。
    let code = code_only(&crate_file("src/lib.rs"));
    let body = code
        .split("pub fn veto_label")
        .nth(1)
        .and_then(|s| s.split("\nfn ").next())
        .unwrap_or_default()
        .to_string();
    assert!(
        body.contains("EvidenceKind::DeceptionHit"),
        "扫描没扫到函数体"
    );
    assert!(
        !body.contains("_ =>"),
        "veto_label 出现了通配分支：确证类隔离从此默认放行"
    );
}

#[test]
fn consent_records_have_no_path_field() {
    // §7.11.2 的隐私线："导出前必须脱敏"。这里做得更硬：结构上就没有这个字段。
    let code = code_only(&crate_file("src/lib.rs"));
    let body = code
        .split("pub struct Grant")
        .nth(1)
        .and_then(|s| s.split("impl Grant").next())
        .unwrap_or_default()
        .to_string();
    assert!(body.contains("pub scope"), "扫描没扫到结构体，检查已失效");
    for banned in ["path", "file", "dir", "prefix"] {
        assert!(
            !body.contains(&format!("pub {banned}")),
            "Grant 里出现了 pub {banned}：许可记忆开始携带路径"
        );
    }
    // 落盘的字节里也不许出现盘符（真跑一遍导出）
    let text = sample_memory().to_text();
    assert!(
        !text.contains("Windows") && !text.contains(".dll"),
        "导出物里出现了路径形态的东西"
    );
}

#[test]
fn no_clock_reads_and_no_disk_writes_in_the_adapt_layer() {
    for f in source_files() {
        let code = code_only(&crate_file(&f));
        for banned in ["SystemTime", "Instant::now", "Utc::now", "local_time"] {
            assert!(!code.contains(banned), "{f} 读了时钟：{banned}");
        }
        for banned in ["std::fs", "File::create", ".write("] {
            assert!(!code.contains(banned), "{f} 碰了文件系统：{banned}");
        }
        assert!(code.contains("fn "), "{f} 的扫描结果里没有代码，检查已失效");
    }
}

#[test]
fn the_shape_scan_actually_strips_comments() {
    // 自检：扫描器自己坏掉的话，上面每一条形状检查都会变成永远绿的仪式。
    let src = "// Contribution 不许出现\nScore:: 也不许\nuse foo::Contribution;\n";
    let code = code_only(src);
    assert!(!code.contains("不许出现"), "注释没被剥掉");
    assert!(code.contains("use foo::Contribution"), "代码被误伤了");
    // 本模块的文档注释里**确实**提到了这些名字，所以上面那条"代码里不许出现"不是空跑：
    // lib.rs 的模块头写着"不出现 `SystemTime` / `Instant`"，散文里有、代码里没有。
    let lib = crate_file("src/lib.rs");
    assert!(
        lib.contains("SystemTime"),
        "前提没了：文档里不再提这些词，上面的形状检查要重想"
    );
    assert!(!code_only(&lib).contains("SystemTime"));
    assert!(!code_only(&lib).contains("Instant"));
}

#[test]
fn the_shape_checks_are_not_no_ops() {
    // 兜底：覆盖面不许悄悄缩水。清单是**从目录算出来的**，所以这里只断言下界 ——
    // 新增一个模块永远不需要改这条测试；而搬走/删掉一个正被扫的模块会让它变红
    // （那说明扫描范围变了，上面每一条形状检查都要重想一遍）。
    let files = source_files();
    for must in ["src/lib.rs", "src/persist.rs", "src/prevalence.rs"] {
        assert!(
            files.contains(&must.to_string()),
            "{must} 没被扫到：它搬家了，还是目录扫描失效了？"
        );
    }
    for f in &files {
        let n = code_only(&crate_file(f)).len();
        assert!(n >= 1_500, "{f} 的代码只有 {n} 字节，形状检查已经空了");
    }
}

#[test]
fn each_error_variant_names_one_remediation() {
    // 与 M3-1/M3-3/M3-4 同口径：每种失败模式各自一个变体，Display 不许说反话。
    let v = AdaptError::Vetoed {
        kinds: vec!["deception-hit"],
    }
    .to_string();
    assert!(v.contains("deception-hit") && v.contains("自动加白"), "{v}");
    let d = AdaptError::Disabled.to_string();
    assert!(d.contains("关闭"), "{d}");
    assert!(!d.contains("不能为空"), "{d} 说的是开关，不是空值");
    let b = AdaptError::BadKey {
        scope: Scope::Exact,
        value: "C-1".to_string(),
    }
    .to_string();
    assert!(b.contains("64") && b.contains("C-1"), "{b}");
    assert!(!b.contains("不能为空"), "{b} 是形状错，不是空值");
    let t = AdaptError::TtlOutOfRange { ttl_ms: 5000 }.to_string();
    assert!(t.contains("5000"), "{t} 要带上真实长度");
    // 两类不同的失败不得共用一句话
    assert_ne!(
        AdaptError::Disabled.to_string(),
        AdaptError::EmptyField("by").to_string()
    );
}

// ── H) 流行度与年龄（§7.11①）：只会往上抬，抬到 V2 就是顶 ────────────────

use super::prevalence;
use super::prevalence::PathClass;

const ALL_TIERS: [ActionTier; 5] = [
    ActionTier::Allow,
    ActionTier::Record,
    ActionTier::Prompt,
    ActionTier::Block,
    ActionTier::Contain,
];

const ALL_CLASSES: [PathClass; 6] = [
    PathClass::System,
    PathClass::ProgramDir,
    PathClass::Downloads,
    PathClass::Removable,
    PathClass::Temp,
    PathClass::Unknown,
];

fn seen(sha: &str, cls: PathClass) -> prevalence::Seen<'_> {
    prevalence::Seen {
        sha256: sha,
        signer: None,
        path_class: cls,
    }
}

fn seen_by<'a>(sha: &'a str, cls: PathClass, signer: &'a str) -> prevalence::Seen<'a> {
    prevalence::Seen {
        sha256: sha,
        signer: Some(signer),
        path_class: cls,
    }
}

/// 一条"三天大、只见过一次、落在下载目录"的观测 —— `new_and_rare` 的标准样本。
fn new_rare_store(now: i64) -> prevalence::Store {
    let mut s = prevalence::Store::new();
    s.observe(seen(SHA, PathClass::Downloads), now - 3 * DAY)
        .unwrap();
    s
}

/// 只含一条观测（first=last=T0-DAY）的导出文本，供"坏一行拒整本"那批夹具做字符串手术。
fn one_row_text(now: i64) -> String {
    let mut s = prevalence::Store::new();
    s.observe(seen(SHA, PathClass::Downloads), now - DAY)
        .unwrap();
    s.to_text()
}

#[test]
fn pressure_can_only_raise_to_prompt_and_never_relaxes_anything() {
    // 这块东西唯一被允许做的事：把 V0/V1 抬成 V2。写成"所有档位 × 所有压力"的穷举，
    // 是因为单向的性质最怕只测它成立的那一侧。
    let now = T0;
    let s = new_rare_store(now);
    for tier in ALL_TIERS {
        let p = s.pressure(SHA, tier, now, None);
        let after = p.applied(tier);
        // ① 绝不放松：结果档位永远不低于原档位
        assert!(after >= tier, "{tier} 被压成了 {after}：流行度在放松判决");
        // ② 绝不越过 V2：凡是它自己抬上去的，落点只能是 Prompt
        if !p.is_nothing() {
            assert_eq!(
                after,
                ActionTier::Prompt,
                "{tier} 上的压力落点不是 V2：{p:?}"
            );
        }
        match tier {
            ActionTier::Allow | ActionTier::Record => {
                assert!(!p.is_nothing(), "{tier} 上的新且少见必须问一次")
            }
            _ => assert!(p.is_nothing(), "{tier} 不许被流行度改写"),
        }
    }
}

#[test]
fn the_two_learnables_have_disjoint_input_domains() {
    // ①（流行度，往上）的定义域是 {Allow, Record}，②（许可，往下）的是 {Prompt}。
    // 注意这条**不**等于"一次判决只会被改一遍"：① 抬出来的那个 Prompt 会落进 ② 的定义域，
    // 所以合成顺序由 `adapt` 单独实现一次，另有一条测试专门盯它。
    let now = T0;
    let mut mem = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut mem, &mut l, "C-P", Scope::Exact, SHA);

    let s = new_rare_store(now);
    let mut down_on: Vec<ActionTier> = Vec::new();
    let mut up_on: Vec<ActionTier> = Vec::new();
    for tier in ALL_TIERS {
        let down = matches!(
            mem.consult(&q(SHA), tier, &benign_verdict_evidence(), now),
            Effect::StepDown { .. }
        );
        let up = !s.pressure(SHA, tier, now, None).is_nothing();
        assert!(
            !(down && up),
            "{tier} 同时是两个可学习量的输入档：它们开始抢同一个改写"
        );
        if down {
            down_on.push(tier)
        }
        if up {
            up_on.push(tier)
        }
    }
    // 两侧都真的各覆盖了一段（否则"不相交"可能只是因为其中一侧从来没生效过）
    assert_eq!(
        down_on,
        vec![ActionTier::Prompt],
        "② 的定义域变了：{down_on:?}"
    );
    assert_eq!(
        up_on,
        vec![ActionTier::Allow, ActionTier::Record],
        "① 的定义域变了：{up_on:?}"
    );
}

#[test]
fn the_composition_lets_the_human_click_have_the_last_word() {
    // 这是 `adapt` 存在的全部理由。穷举 5 档 × 抬/不抬 × 有许可/没许可，逐一问三件事：
    //   1. V3/V4 一个字都不许动（I13）；
    //   2. 处置低于判决那一档时，**只允许**是 ② 那一级 V2→V1；
    //   3. 只要用户点过许可，① 抬出来的那次弹窗就必须被它降下去 —— 人是最后一步。
    let now = T0;
    let pressed = new_rare_store(now);
    let quiet = prevalence::Store::new(); // 没有这份观测 ⇒ 恒为 Nothing
    let mut mem = Memory::new();
    let mut l = Ledger::new();
    grant_ok(&mut mem, &mut l, "C-P", Scope::Exact, SHA);

    let mut shapes = 0usize;
    for (store, label) in [(&pressed, "新且少见"), (&quiet, "不新或已见过")] {
        for tier in ALL_TIERS {
            for with_grant in [false, true] {
                let m = if with_grant { &mem } else { &Memory::new() };
                let p = store.pressure(SHA, tier, now, None);
                let out = adapt(m, &p, &q(SHA), &benign_verdict_evidence(), tier, now);
                shapes += 1;
                assert_eq!(
                    out.raised,
                    !p.is_nothing(),
                    "{label}/{tier}/许可={with_grant}：raised 说的不是同一件事"
                );
                assert_eq!(out.verdict_tier, tier, "判决那一档被改写掉了");
                // 0) consult 收到的必须是①抬完之后那一档 —— 这条是"人是最后一步"的**前提**，
                //    不是它的推论：档传错了，下面三条都还在绿，但顺序已经反了。
                assert_eq!(
                    out.consulted,
                    if out.raised { ActionTier::Prompt } else { tier },
                    "{label}：{tier}/许可={with_grant} 的 consult 输入档不对"
                );
                // 1) V3/V4 原样传出
                if matches!(tier, ActionTier::Block | ActionTier::Contain) {
                    assert_eq!(
                        out.tier, tier,
                        "{label}：{tier} 被端侧自适应改成了 {}",
                        out.tier
                    );
                }
                // 2) 低于判决时只赦免那一级，而且必须是许可干的
                if out.tier < tier {
                    assert_eq!(
                        (tier, out.tier),
                        (ActionTier::Prompt, ActionTier::Record),
                        "{label}：{tier} 被放松成 {} —— 越过了那一级 V2→V1",
                        out.tier
                    );
                    assert!(
                        matches!(out.consent, Effect::StepDown { .. }),
                        "{label}：这次放松不是由许可造成的，而是由另一个来源"
                    );
                }
                // 3) 有许可 + ① 抬过 ⇒ 落点必须是 Record
                if with_grant && out.raised {
                    assert_eq!(
                        out.tier,
                        ActionTier::Record,
                        "{label}：{tier} 抬到 V2 之后没让人那一次点击收尾，落点是 {}",
                        out.tier
                    );
                }
            }
        }
    }
    assert_eq!(shapes, 20, "穷举没跑满，上面那三条在空转");
    // 反证：consult 收到的必须是**抬完之后**那一档。顺序写反时这里会先红。
    let p = pressed.pressure(SHA, ActionTier::Allow, now, None);
    let out = adapt(
        &mem,
        &p,
        &q(SHA),
        &benign_verdict_evidence(),
        ActionTier::Allow,
        now,
    );
    assert!(
        matches!(
            out.consent,
            Effect::StepDown {
                from: ActionTier::Prompt,
                to: ActionTier::Record,
                ..
            }
        ),
        "consult 的输入档位不是 ① 抬完那一档：{:?}",
        out.consent
    );
    assert_eq!(out.tier, ActionTier::Record);
    // 生效行按 consult 的输入档位记账（查账的人据此才知道②是在 V2 上做的决定）
    let e = apply_entry(&out.consent, SHA, ActionTier::Prompt, now, "act").unwrap();
    assert_eq!(
        e.detail.render(),
        "{\"id\":\"C-P\",\"effect\":\"step-down\",\"tier\":\"V2\",\"from\":\"V2\",\"to\":\"V1\",\"by\":\"act\"}"
    );
}

#[test]
fn new_and_rare_is_three_conditions_each_tested_on_both_sides() {
    // 年龄、命中数、落点三个约束**同时**成立才算。每一条都测它的两侧 ——
    // 只测"满足时报压力"的话，把界写成 `<=` 或 `>` 也能一路绿。
    let now = T0;
    let cases: &[(&str, i64, u32, PathClass, bool)] = &[
        ("第一天", DAY, 1, PathClass::Downloads, true),
        (
            "第六天 23 小时",
            6 * DAY + 23 * 3600 * 1000,
            1,
            PathClass::Downloads,
            true,
        ),
        (
            "整七天 ⇒ 不再新",
            prevalence::NEW_AGE_MS,
            1,
            PathClass::Downloads,
            false,
        ),
        ("第八天", 8 * DAY, 1, PathClass::Downloads, false),
        (
            "少见差一次",
            DAY,
            prevalence::RARE_HITS - 1,
            PathClass::Temp,
            true,
        ),
        (
            "不再少见",
            DAY,
            prevalence::RARE_HITS,
            PathClass::Temp,
            false,
        ),
        ("落在系统目录", DAY, 1, PathClass::System, false),
    ];
    for (name, age, hits, cls, want) in cases {
        let mut s = prevalence::Store::new();
        s.observe(seen(SHA, *cls), now - age).unwrap();
        for _ in 1..*hits {
            s.observe(seen(SHA, *cls), now).unwrap();
        }
        let o = s.get(SHA).unwrap();
        assert_eq!(o.hits, *hits, "{name}：夹具没造出预期的命中数");
        assert_eq!(
            o.new_and_rare(now),
            *want,
            "{name}：年龄 {} ms、命中 {hits}、落点 {}",
            o.age_ms(now),
            cls.tag()
        );
        assert_eq!(
            !s.pressure(SHA, ActionTier::Allow, now, None).is_nothing(),
            *want,
            "{name}：pressure 与 new_and_rare 不一致"
        );
    }
}

#[test]
fn the_pressuring_classes_are_the_three_vents_and_nothing_else() {
    // 五档落点里只有"下载 / 可移动介质 / 临时"值得多问一次。系统与程序目录**不问**：
    // 那里的新文件多半是更新与安装，把它们当可疑只会在每次打补丁时把用户淹没。
    let now = T0;
    for cls in ALL_CLASSES {
        let mut s = prevalence::Store::new();
        s.observe(seen(SHA, cls), now - DAY).unwrap();
        let pressed = !s.pressure(SHA, ActionTier::Allow, now, None).is_nothing();
        assert_eq!(
            pressed,
            cls.is_ventil(),
            "{} 的压力与落点分类不一致",
            cls.tag()
        );
    }
    let vents: Vec<_> = ALL_CLASSES
        .iter()
        .filter(|c| c.is_ventil())
        .map(|c| c.tag())
        .collect();
    assert_eq!(vents, vec!["downloads", "removable", "temp"]);
    // Unknown 单独钉一次：它一旦变成通风口，"证明不了落点"就自动等价于"可疑"
    assert!(
        !PathClass::Unknown.is_ventil(),
        "Unknown 开始施压：猜出来的落点会变成弹窗"
    );
    // 标签与序号两侧都认得回来（落盘写标签、内存用序号，任一侧漏一档就会静默降档）
    for cls in ALL_CLASSES {
        assert_eq!(PathClass::parse(cls.tag()), Some(cls), "{}", cls.tag());
    }
    assert_eq!(PathClass::parse("home"), None);
    assert_eq!(PathClass::parse(""), None);
    // `unknown` 是一个**值**，不是一个兜底：调用方必须显式承认自己证明不了
    assert_eq!(PathClass::parse("unknown"), Some(PathClass::Unknown));
    let mut idx = ALL_CLASSES.iter().map(|c| c.index()).collect::<Vec<_>>();
    idx.sort();
    assert_eq!(
        idx,
        vec![0, 1, 2, 3, 4, 5],
        "六档落点的序号不再是 0..5 的满射"
    );
}

#[test]
fn decay_is_integer_and_replayable() {
    // 每满一个半衰期右移一位。**整数 ⇒ 同一份观测 + 同一个 now 永远是同一个数**；
    // 用浮点衰变就把这条卖点交到了 libm 手上。
    let now = T0;
    let mut s = prevalence::Store::new();
    for _ in 0..41 {
        s.observe(seen(SHA, PathClass::Downloads), now).unwrap();
    }
    let o = s.get(SHA).unwrap();
    assert_eq!(o.hits, 41);
    assert_eq!(o.decayed_hits(now), 41, "刚到就衰减等于自己吃掉自己");
    let mut prev = 41u32;
    for k in 1..=5 {
        let d = o.decayed_hits(now + k * prevalence::HALF_LIFE_MS);
        assert!(d <= prev, "过了 {k} 个半衰期反而涨回 {d}");
        assert_eq!(d, 41u32 >> k, "{k} 个半衰期后的衰减值");
        prev = d;
    }
    // 一千年后仍然是个非负整数：右移过头必须落到 0，不能 panic 也不能回绕成大数
    assert_eq!(o.decayed_hits(now + 1000 * DAY), 0);
    // 时钟倒退不许 panic（年龄 saturating，倒退不会被读成"极新"）
    assert_eq!(o.age_ms(now - 10 * DAY), 0);
    assert_eq!(
        o.decayed_hits(now - 10 * DAY),
        41,
        "倒退的时钟不许让命中数膨胀"
    );
}

#[test]
fn a_cloud_verdict_stops_the_pressing_until_the_content_rolls_back() {
    // 云说"这份是良性的"（而且说的是**当前这套内容**）比"本机没见过"这个统计信号更具体，
    // 所以不再多问一次。但内容版本一变那次判决就作废 ⇒ 重新问。
    // 这条不是装饰：规则回滚一次，如果本机还拿着回滚前的"云说良性"去静音，
    // 就等于把一次已经不存在的判决当真。
    let now = T0;
    let v1 = ContentVersion::new(1, 0, 0);
    let mut s = new_rare_store(now);
    assert!(!s
        .pressure(SHA, ActionTier::Allow, now, Some(v1))
        .is_nothing());

    s.set_cloud(SHA, prevalence::CloudVerdict::Clean, v1)
        .unwrap();
    assert!(
        s.pressure(SHA, ActionTier::Allow, now, Some(v1))
            .is_nothing(),
        "云已判良性还继续追问，就是 §7.11.2 说的那种打扰"
    );
    // 内容回滚 ⇒ 那次"良性"作废 ⇒ 压力回来了
    let v2 = ContentVersion::new(1, 0, 9);
    assert!(
        !s.pressure(SHA, ActionTier::Allow, now, Some(v2))
            .is_nothing(),
        "作废后的云结论还在替这份内容静音"
    );
    // 调用方没给当前版本 ⇒ 无法判断是否作废 ⇒ 保守按作废处理
    assert!(!s.pressure(SHA, ActionTier::Allow, now, None).is_nothing());
    // 而"存了判决"这件事本身要在报表里看得见，作废数不许谎报为 0
    let st = s.stats(now, Some(v1));
    assert_eq!(st.with_cloud_verdict, 1);
    assert_eq!(st.voided_verdicts, 0);
    assert_eq!(s.stats(now, Some(v2)).voided_verdicts, 1);
    assert_eq!(
        s.stats(now, None).voided_verdicts,
        1,
        "没给版本时不许报成 0"
    );
}

#[test]
fn a_cloud_confirmed_malware_is_never_routed_into_a_consentable_prompt() {
    // 云说恶意时**不给压力**，听起来像少做了一件事，其实是 I13 的另一半：
    // V2 是用户能点掉的一档。把一份云端确证的恶意样本"抬"到 V2，等于用端侧统计替人
    // 做了一个可被一键放过的判决。该由检测去处理它，而不是由这台机器的计数器。
    let now = T0;
    let v = ContentVersion::new(1, 0, 0);
    let mut s = new_rare_store(now);
    s.set_cloud(SHA, prevalence::CloudVerdict::Malicious, v)
        .unwrap();
    assert!(
        s.pressure(SHA, ActionTier::Allow, now, Some(v))
            .is_nothing(),
        "云端确证的恶意被流行度改写成了一次弹窗"
    );
    // 对照组：同一个存储**没挂判决时**确实会给压力 ⇒ 上面的沉默是这条判据造成的，
    // 不是夹具根本没跑到压力分支。
    let mut control = new_rare_store(now);
    assert!(!control
        .pressure(SHA, ActionTier::Allow, now, Some(v))
        .is_nothing());
    control
        .set_cloud(SHA, prevalence::CloudVerdict::Malicious, v)
        .unwrap();
    assert!(control
        .pressure(SHA, ActionTier::Allow, now, Some(v))
        .is_nothing());
}

#[test]
fn the_key_is_the_content_not_the_place() {
    // §7.11.2 原表把键写成 (sha256, signer, path_class)，而它自己的 PRIMARY KEY 是 sha256。
    // 按内容一条实现：一份内容因为被挪了目录就变成两个独立计数，会把"从下载目录移进程序目录"
    // 看起来像"出现了两个不同文件" —— 而前者恰恰是攻击者最省事的洗白路径。
    let now = T0;
    let mut s = prevalence::Store::new();
    s.observe(seen(SHA, PathClass::Downloads), now - DAY)
        .unwrap();
    s.observe(seen(SHA, PathClass::ProgramDir), now).unwrap();
    assert_eq!(s.rows().len(), 1, "挪个目录就多一条观测：键不是内容");
    let o = s.get(SHA).unwrap();
    assert_eq!(o.hits, 2);
    assert_eq!(
        o.first_seen_ms,
        now - DAY,
        "第一次见到的时刻不许被挪目录改掉"
    );
    assert_eq!(o.path_class, PathClass::ProgramDir);
    // 落点按最近这一次记：移进程序目录后不再"值得多问一次"
    assert!(s.pressure(SHA, ActionTier::Allow, now, None).is_nothing());
    // 而挪出去也一样不改键：计数不会因为换落点而清零重算
    s.observe(seen(SHA, PathClass::Temp), now).unwrap();
    assert_eq!(s.get(SHA).unwrap().hits, 3);
    assert_eq!(s.rows().len(), 1);
}

#[test]
fn a_consult_never_invents_an_observation() {
    // 没记过的内容摘要 ⇒ Nothing，而且**不许**顺手建一行（否则"查过一次"就变成"见过一次"，
    // 计数器会被自己的查询喂大）。
    let s = prevalence::Store::new();
    assert!(s.pressure(SHA, ActionTier::Allow, T0, None).is_nothing());
    assert_eq!(s.rows().len(), 0, "一次查阅写出了数据");
    // 键的形状错与"没有这条观测"是两种失败，各说各的处置
    let mut m = prevalence::Store::new();
    let e = m
        .observe(seen("C-1", PathClass::Temp), T0)
        .expect_err("非十六进制摘要该拒");
    assert!(e.to_string().contains("64"), "{e}");
    assert_eq!(m.rows().len(), 0, "被拒的观测不许占位");
    let e = m
        .set_cloud(
            SHA,
            prevalence::CloudVerdict::Clean,
            ContentVersion::new(1, 0, 0),
        )
        .expect_err("没有观测时挂判决该拒");
    assert!(e.to_string().contains("observe"), "{e}");
    assert_eq!(m.rows().len(), 0);
}

#[test]
fn writes_are_refused_while_disabled() {
    // 与许可记忆的 `Disabled` 同一条理由：偷偷记下的数在重新打开那一刻立刻生效，那"关"就不是关。
    let mut s = prevalence::Store::new();
    let p = s.prepare_switch(false, T0, "ops").unwrap();
    let mut l = Ledger::new();
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    s.apply_switch(&p, &sealed).unwrap();
    assert!(!s.is_enabled());

    let e = s
        .observe(seen(SHA, PathClass::Downloads), T0)
        .expect_err("关着还记");
    assert!(e.to_string().contains("关闭"), "{e}");
    let e = s
        .set_cloud(
            SHA,
            prevalence::CloudVerdict::Clean,
            ContentVersion::new(1, 0, 0),
        )
        .expect_err("关着还挂判决");
    assert!(e.to_string().contains("关闭"), "{e}");
    let e = s
        .prepare_reset(T0, "ops")
        .expect_err("关着的时候没有东西可清，也不该记这一笔");
    assert!(e.to_string().contains("关闭"), "{e}");
    assert_eq!(l.len(), 1, "三笔被拒的写没多占一行账");
    assert_eq!(s.rows().len(), 0);
    // 读侧不受影响：关着的时候照样能查（返回 Nothing），这才叫"关"而不是"坏"
    assert!(s.pressure(SHA, ActionTier::Allow, T0, None).is_nothing());
    assert!(!s.stats(T0, None).enabled);
}

#[test]
fn a_full_store_evicts_the_longest_unseen_and_says_who() {
    // 满了先淘汰 `(hits == 1 ∧ 已老)` 里最久没再见到的那条。淘汰是这块东西**唯一会删除本机
    // 状态**的路径，所以"挤掉了谁"必须交回调用方，而不是静默发生。
    let now = T0;
    let mut s = prevalence::Store::with_limit(2);
    s.observe(seen(SHA, PathClass::Temp), now - 60 * DAY)
        .unwrap();
    s.observe(seen(OTHER_SHA, PathClass::Temp), now - 45 * DAY)
        .unwrap();
    let third = "11".repeat(32);
    let out = s.observe(seen(&third, PathClass::Downloads), now).unwrap();
    assert_eq!(out.evicted.as_deref(), Some(SHA), "{out:?}");
    assert!(s.get(SHA).is_none());
    assert!(s.get(OTHER_SHA).is_some(), "该走的是最久没见那一条");
    assert_eq!(s.rows().len(), 2);
    // 同样的画像 + 同一个 now 再来一次 ⇒ 淘汰的是同一条（可重放，不看哈希表随机种子）
    let mut s2 = prevalence::Store::with_limit(2);
    s2.observe(seen(SHA, PathClass::Temp), now - 60 * DAY)
        .unwrap();
    s2.observe(seen(OTHER_SHA, PathClass::Temp), now - 45 * DAY)
        .unwrap();
    let out2 = s2
        .observe(seen(&"22".repeat(32), PathClass::Temp), now)
        .unwrap();
    assert_eq!(out2.evicted, out.evicted, "淘汰次序不可重放");
    // 没到上限时不淘汰，而且 first / hits 从 0 数起
    let mut s3 = prevalence::Store::with_limit(2);
    let o3 = s3.observe(seen(SHA, PathClass::Temp), now).unwrap();
    assert!(
        o3.first && o3.evicted.is_none() && o3.hits_before == 0 && o3.hits_after == 1,
        "{o3:?}"
    );
}

#[test]
fn a_full_store_refuses_rather_than_squeezing_out_a_useful_row() {
    // 一条都不够格淘汰（都在 30 天内，或命中都 >1）⇒ **拒绝新增**，
    // 而不是悄悄挤掉一条有用的：挤掉谁必须是一个说得出名字的决定，说不出来就不做。
    let now = T0;
    let mut s = prevalence::Store::with_limit(2);
    s.observe(seen(SHA, PathClass::Temp), now - DAY).unwrap();
    s.observe(seen(OTHER_SHA, PathClass::Temp), now - 2 * DAY)
        .unwrap();
    let e = s
        .observe(seen(&"33".repeat(32), PathClass::Temp), now)
        .expect_err("没有够格淘汰的条目时必须拒绝新增");
    assert!(e.to_string().contains("拒绝新增"), "{e}");
    assert_eq!(s.rows().len(), 2, "被拒的新增不许挤掉旧的");
    assert!(s.get(SHA).is_some() && s.get(OTHER_SHA).is_some());

    // 老但"不只见过一次"的也不够格当牺牲品
    let mut s = prevalence::Store::with_limit(2);
    for age in [90, 80] {
        s.observe(seen(SHA, PathClass::Temp), now - age * DAY)
            .unwrap();
        s.observe(seen(OTHER_SHA, PathClass::Temp), now - age * DAY)
            .unwrap();
    }
    assert_eq!(
        s.get(OTHER_SHA).unwrap().hits,
        2,
        "夹具没造出两条都命中 2 的画像"
    );
    let e = s
        .observe(seen(&"44".repeat(32), PathClass::Temp), now)
        .expect_err("hits>1 的条目不该被当成牺牲品，更不该因此放行新增");
    assert!(e.to_string().contains("拒绝新增"), "{e}");
    assert_eq!(
        s.get(SHA).unwrap().hits,
        2,
        "被拒的那次新增不许给旧条目加命中"
    );
}

#[test]
fn a_reset_only_clears_the_profile_after_its_ledger_row() {
    // 抹掉本机画像 = 把这台机器退回零经验。所以它必须**先出账、后生效**，
    // 而且账上要写清楚清掉了几条。
    let now = T0;
    let mut s = new_rare_store(now);
    s.observe(seen(OTHER_SHA, PathClass::Temp), now - DAY)
        .unwrap();
    let p = s.prepare_reset(now, "ops").unwrap();
    assert_eq!(p.rows, 2);
    // 账还没落 ⇒ 画像一个字都没少
    assert_eq!(s.rows().len(), 2);
    let mut l = Ledger::new();
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    assert_eq!(s.apply_reset(&p, &sealed).unwrap(), 2);
    assert!(s.rows().is_empty());
    assert_eq!(sealed.entry.action, Action::PrevalenceReset);
    assert_eq!(sealed.entry.subject, prevalence::reset_subject());
    assert_eq!(
        sealed
            .entry
            .detail
            .get("rows_cleared")
            .unwrap()
            .as_i64()
            .unwrap(),
        2
    );
    assert_eq!(
        sealed.entry.detail.render(),
        "{\"rows_cleared\":2,\"enabled_after\":true,\"by\":\"ops\"}"
    );
    // 空画像再重置一次：账上写 0 条。这是"确实清过、没什么可清"，不是失败
    let p = s.prepare_reset(now + 1, "ops").unwrap();
    assert_eq!(p.rows, 0);
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    assert_eq!(s.apply_reset(&p, &sealed).unwrap(), 0);
}

#[test]
fn a_forged_reset_receipt_leaves_the_profile_intact() {
    let now = T0;
    let mut s = new_rare_store(now);
    let p = s.prepare_reset(now, "ops").unwrap();
    let mut l = Ledger::new();
    // 1) 手搓的、没进过账本的收据
    let bogus = Sealed {
        seq: 0,
        prev: GENESIS.to_string(),
        entry: p.entry.clone(),
        hash: "not-a-hash".to_string(),
    };
    assert!(matches!(
        s.apply_reset(&p, &bogus),
        Err(AdaptError::BadReceipt { .. })
    ));
    assert_eq!(s.rows().len(), 1);
    // 2) 动作不对：拿一笔许可撤销当重置收据
    let wrong_action = Entry::new(
        Action::ConsentRevoke,
        now,
        prevalence::reset_subject(),
        JsonValue::obj(vec![("rows_cleared", JsonValue::int(1))]),
    );
    let sd = l.append(wrong_action).unwrap().clone();
    assert!(matches!(
        s.apply_reset(&p, &sd),
        Err(AdaptError::BadReceipt { .. })
    ));
    // 3) 主键不对：写成某条许可的摘要
    let wrong_subject = Entry::new(
        Action::PrevalenceReset,
        now,
        subject_of("C-1"),
        JsonValue::obj(vec![("rows_cleared", JsonValue::int(1))]),
    );
    let sd = l.append(wrong_subject).unwrap().clone();
    let e = s.apply_reset(&p, &sd).expect_err("主键不对的收据该拒");
    assert!(
        matches!(e, AdaptError::BadReceipt { ref id, .. } if id == "prevalence:reset"),
        "{e}"
    );
    // 4) 条数不对：账上写清了 0 条，手里那笔数出来是 1 条
    let wrong_rows = Entry::new(
        Action::PrevalenceReset,
        now,
        prevalence::reset_subject(),
        JsonValue::obj(vec![("rows_cleared", JsonValue::int(0))]),
    );
    let sd = l.append(wrong_rows).unwrap().clone();
    let e = s.apply_reset(&p, &sd).expect_err("条数对不上该拒");
    assert!(e.to_string().contains("1 条"), "{e} 要说出真实的那个数");
    assert_eq!(s.rows().len(), 1, "四种伪造都没让画像少一条");
    // 真走一遍账本，确认失败的是伪造而不是这道门本身
    let real = l.append(p.entry.clone()).unwrap().clone();
    assert_eq!(s.apply_reset(&p, &real).unwrap(), 1);
    assert!(s.rows().is_empty());
}

#[test]
fn a_switch_flip_only_takes_effect_after_its_ledger_row() {
    let mut s = prevalence::Store::new();
    s.observe(seen(SHA, PathClass::Downloads), T0).unwrap();
    // 幂等翻转被拒，而且不占账
    let e = s
        .prepare_switch(true, T0, "ops")
        .expect_err("本来就是开的，不该记这一笔");
    assert!(matches!(e, AdaptError::NoChange { enabled: true }), "{e}");
    let mut l = Ledger::new();
    let before = l.len();
    let p = s.prepare_switch(false, T0, "ops").unwrap();
    let sealed = l.append(p.entry.clone()).unwrap().clone();
    assert_eq!(l.len(), before + 1);
    assert!(
        s.is_enabled(),
        "账刚落、还没 apply 就把开关拨了：收据不再是生效的前提"
    );
    s.apply_switch(&p, &sealed).unwrap();
    assert!(!s.is_enabled());
    assert_eq!(sealed.entry.action, Action::PrevalenceConfig);
    assert_eq!(sealed.entry.subject, prevalence::config_subject());
    assert_eq!(sealed.entry.detail.opt_str("to"), Some("disabled"));
    assert_eq!(
        sealed
            .entry
            .detail
            .get("rows_at_change")
            .unwrap()
            .as_i64()
            .unwrap(),
        1,
        "关的时候画像里还有东西，这件事要写在账上"
    );
    // 改回来的那笔也带上当时的条数
    let p2 = s.prepare_switch(true, T0 + 1, "ops").unwrap();
    let sd2 = l.append(p2.entry.clone()).unwrap().clone();
    s.apply_switch(&p2, &sd2).unwrap();
    assert!(s.is_enabled());
    // 伪造的开关收据不让开关动
    let forged = Sealed {
        seq: 9,
        prev: GENESIS.to_string(),
        entry: p2.entry.clone(),
        hash: "deadbeef".to_string(),
    };
    assert!(matches!(
        s.apply_switch(&p2, &forged),
        Err(AdaptError::BadReceipt { .. })
    ));
    let wrong_to = Entry::new(
        Action::PrevalenceConfig,
        T0 + 2,
        prevalence::config_subject(),
        JsonValue::obj(vec![("to", JsonValue::str("enabled"))]),
    );
    let sd3 = l.append(wrong_to).unwrap().clone();
    let p3 = s.prepare_switch(false, T0 + 2, "ops").unwrap();
    assert!(matches!(
        s.apply_switch(&p3, &sd3),
        Err(AdaptError::BadReceipt { .. })
    ));
    assert!(s.is_enabled(), "两种伪造都没让开关动过");
}

#[test]
fn an_escalation_writes_exactly_the_bytes_the_ledger_will_hash() {
    // 生效行是唯一能证明"这次流行度确实改变了这台机器的行为"的东西。键序就是规范字节，
    // 所以这里逐字节钉住：任何一次改名、加键、把 V2 写成别的，都会在这里变红。
    let now = T0;
    let s = new_rare_store(now);
    let p = s.pressure(SHA, ActionTier::Allow, now, None);
    let e = prevalence::escalate_entry(&p, SHA, ActionTier::Allow, now, "act").unwrap();
    assert_eq!(e.action, Action::PrevalenceEscalate);
    assert_eq!(e.subject, SHA, "主键必须是内容摘要");
    assert_eq!(
        e.detail.render(),
        "{\"effect\":\"escalate\",\"tier\":\"V0\",\"from\":\"V0\",\"to\":\"V2\",\"rule\":\
         \"new-and-rare\",\"age_ms\":259200000,\"hits\":1,\"decayed_hits\":1,\"path_class\":\
         \"downloads\",\"limit_age_ms\":604800000,\"limit_hits\":5,\"by\":\"act\"}"
    );
    // Nothing 没有行：一次什么都没改的查询不该在账上占位
    let n = s.pressure(SHA, ActionTier::Block, now, None);
    assert!(
        prevalence::escalate_entry(&n, SHA, ActionTier::Block, now, "act").is_none(),
        "没有压力的那一次也写了一行账"
    );
    // 生效说明里不许承诺不存在的机制（与 §19-Q11c 同一条教训）
    let d = p.describes_itself();
    for promised in ["已送沙箱", "已上报", "已通知", "队列"] {
        assert!(
            !d.contains(promised),
            "生效说明承诺了不存在的机制 {promised:?}：{d}"
        );
    }
    // 反证：上面的字节比对不是拿自己的复制粘贴对照
    let mut tampered = e.detail.clone();
    if let JsonValue::Object(m) = &mut tampered {
        for (k, v) in m.iter_mut() {
            if k == "to" {
                *v = JsonValue::str("V3");
            }
        }
    }
    assert_ne!(tampered.render(), e.detail.render(), "夹具没真的改到 to");
    assert!(tampered.render().contains("\"to\":\"V3\""), "{tampered:?}");
    // 两个界值也必须出现在字节里：查账的人要能重算出这条判决
    let body = e.detail.render();
    for want in ["604800000", "\"limit_hits\":5", "\"decayed_hits\":1"] {
        assert!(body.contains(want), "生效行缺了 {want}：{body}");
    }
}

#[test]
fn prevalence_round_trips_through_its_own_text() {
    let now = T0;
    let mut s = prevalence::Store::new();
    s.observe(seen_by(SHA, PathClass::Downloads, "Contoso"), now - 3 * DAY)
        .unwrap();
    s.observe(seen(OTHER_SHA, PathClass::Temp), now - DAY)
        .unwrap();
    s.set_cloud(
        SHA,
        prevalence::CloudVerdict::Clean,
        ContentVersion::new(1, 2, 3),
    )
    .unwrap();
    let text = s.to_text();
    let back = prevalence::Store::from_text(&text).unwrap();
    assert_eq!(back, s, "往返不等：写出去的字节读不回原来那台机器的状态");
    assert_eq!(back.to_text(), text, "二次导出字节不稳：键序没有写死");
    assert_eq!(text.lines().count(), 3, "配置行 + 两条观测");
    // 关着的状态必须能活过一次重启（否则"我明明关了，重启又生效"就回来了）
    let p = s.prepare_switch(false, now, "ops").unwrap();
    let mut l = Ledger::new();
    let sd = l.append(p.entry.clone()).unwrap().clone();
    s.apply_switch(&p, &sd).unwrap();
    let off = prevalence::Store::from_text(&s.to_text()).unwrap();
    assert!(!off.is_enabled(), "开关没被写进文件");
    assert_eq!(off.rows().len(), 2, "开关行不该吃掉观测行");
    // 空文件 = 全新的、开启的、零条（与许可文件同一例外口径）
    let empty = prevalence::Store::from_text("").unwrap();
    assert!(empty.is_enabled() && empty.rows().is_empty());
}

#[test]
fn a_broken_prevalence_file_is_refused_whole() {
    // 坏一行拒整本。每一例都单独构造，是为了确认**每种**坏形都真的被拦住 ——
    // 少拦一种，半份画像就会被当成整份画像用。
    let now = T0;
    let good = one_row_text(now);
    let row = good.lines().nth(1).unwrap().to_string();
    let cases: &[(&str, String)] = &[
        ("没有配置行", format!("{row}\n")),
        ("版本不符", good.replacen("r6prev/1", "r6prev/2", 1)),
        (
            "sha256 形状错",
            good.replacen(&format!("\"{SHA}\""), "\"nope\"", 1),
        ),
        ("重复的观测键", format!("{good}{row}\n")),
        ("hits 为 0", good.replacen("\"hits\":1", "\"hits\":0", 1)),
        (
            "最后见到早于第一次见到",
            good.replacen(
                &format!("\"last_seen_ms\":{}", now - DAY),
                &format!("\"last_seen_ms\":{}", now - 30 * DAY),
                1,
            ),
        ),
        ("未知落点", good.replacen("downloads", "home", 1)),
        (
            "enabled 不是布尔",
            good.replacen("\"enabled\":true", "\"enabled\":\"yes\"", 1),
        ),
        (
            "cloud 有而版本没有",
            good.replacen("\"cloud\":null", "\"cloud\":\"clean\"", 1),
        ),
        (
            "content_ver 有而判决没有",
            good.replacen("\"content_ver\":null", "\"content_ver\":\"1.0.0\"", 1),
        ),
        (
            "声明的行数与实际不符",
            good.replacen("\"rows_at_write\":1", "\"rows_at_write\":2", 1),
        ),
        ("未知行种", good.replacen("\"k\":\"o\"", "\"k\":\"z\"", 1)),
        (
            "signer 的形状像路径",
            good.replacen(
                "\"signer\":null",
                &format!("\"signer\":{}", JsonValue::str("C:\\a\\b.exe").render()),
                1,
            ),
        ),
    ];
    for (name, text) in cases {
        match prevalence::Store::from_text(text) {
            Err(e) => assert!(
                matches!(e, AdaptError::Malformed { .. }),
                "{name}：错类不对（{e}）"
            ),
            Ok(s) => panic!(
                "{name}：坏文件被读回来了，还带着 {} 行 / 开关 {}",
                s.rows().len(),
                s.is_enabled()
            ),
        }
    }
    // 反证：这批夹具确实改到了字节，否则上面十几条是在拿原文自查
    for (name, text) in cases {
        if *name != "没有配置行" && *name != "重复的观测键" {
            assert_ne!(text, &good, "{name} 的夹具根本没改到东西");
        }
    }
    // 好文件仍然读得回来（否则"全部被拒"会因为整串坏了而显得像是通过了）
    assert_eq!(prevalence::Store::from_text(&good).unwrap().rows().len(), 1);
}

#[test]
fn no_path_can_reach_the_profile_not_even_through_the_signer_field() {
    // 本模块**没有**路径参数也没有路径字段；剩下的唯一入口是调用方给的 signer 自由文本。
    // 这里把它也堵上：形状像路径的一律拒收，而不是"存下来指望导出时再脱敏"。
    let now = T0;
    let mut s = prevalence::Store::new();
    for shape in [
        "C:\\Users\\adm\\x.exe",
        "D:/kit/a.dll",
        "\\\\srv\\share\\a",
        "",
    ] {
        let e = s
            .observe(seen_by(SHA, PathClass::Temp, shape), now)
            .expect_err("签名主体形状不对，不该被存下来");
        assert!(
            e.to_string().contains("路径") || e.to_string().contains("空"),
            "{shape:?} ⇒ {e}"
        );
        assert_eq!(s.rows().len(), 0, "{shape:?}：被拒的一次观测不许占位");
    }
    s.observe(seen_by(SHA, PathClass::Temp, "Contoso"), now)
        .unwrap();
    let text = s.to_text();
    assert!(text.contains("Contoso"));
    assert!(!text.contains('\\'), "导出物里有反斜杠：{text}");
    // 正斜杠**不能**一律禁：版本号 `r6prev/1` 里就有。禁掉它会让这条检查看起来严格而实际
    // 只是在跟自己的格式打架。这里只看 `signer` 那一段的值。
    for l in text.lines() {
        if let Some(rest) = l.split("\"signer\":\"").nth(1) {
            let val = rest.split('"').next().unwrap_or("");
            assert!(!val.contains('/'), "signer 里混进了正斜杠：{val}");
        }
    }
    let signer_rows = text.lines().filter(|l| l.contains("\"signer\":\"")).count();
    assert_eq!(signer_rows, 1, "夹具里应当只有一条带 signer 的观测");
    for banned in [".exe", ".dll", "Users", "C:"] {
        assert!(
            !text.contains(banned),
            "导出物里出现了路径形态的东西 {banned:?}"
        );
    }
    // 空主体与"没有主体"是两件事：一个拒，一个是合法的"没签名"
    s.observe(seen(SHA, PathClass::Temp), now).unwrap();
    assert_eq!(s.get(SHA).unwrap().signer.as_deref(), Some("Contoso"));
}

#[test]
fn prevalence_records_have_a_closed_field_set() {
    // §7.11.2 的隐私线："导出前必须脱敏"。这里做得更硬：字段是闭集，加一个就变红。
    // 断言"字段集合等于这张表"而不是"不含某个坏名字"—— 后者挡不住 `pub origin` 这种改名。
    let code = code_only(&crate_file("src/prevalence.rs"));
    let fields_of = |name: &str| -> Vec<String> {
        code.split(&format!("pub struct {name}"))
            .nth(1)
            .and_then(|s| s.split('}').next())
            .map(|body| {
                body.lines()
                    .filter_map(|l| {
                        l.trim()
                            .strip_prefix("pub ")?
                            .split(':')
                            .next()
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut obs = fields_of("Obs");
    obs.sort();
    assert_eq!(
        obs,
        vec![
            "cloud_verdict",
            "content_ver",
            "first_seen_ms",
            "hits",
            "last_seen_ms",
            "path_class",
            "sha256",
            "signer"
        ],
        "Obs 的字段集合变了：隐私线要重想"
    );
    let mut seen_fields = fields_of("Seen");
    seen_fields.sort();
    assert_eq!(
        seen_fields,
        vec!["path_class", "sha256", "signer"],
        "Seen 的输入形状与 Obs 不再对齐"
    );
    assert!(
        code.contains("pub struct Obs"),
        "扫描没扫到结构体，检查已失效"
    );
    // 键里不许出现任何"路径"字段名（`path_class` 是枚举，不是路径 —— 所以按类型名而不是子串判）
    for l in code.lines() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("pub path ") {
            panic!("出现了 pub path {rest}：本模块开始携带路径");
        }
    }
}

#[test]
fn no_pressure_variant_can_block_contain_or_release() {
    // I13 的另一半写成类型：`Pressure` 只有两个变体，落点只能是 Prompt。
    let code = code_only(&crate_file("src/prevalence.rs"));
    let body = code
        .split("pub enum Pressure")
        .nth(1)
        .and_then(|s| s.split("impl Pressure").next())
        .unwrap_or_default()
        .to_string();
    assert!(
        body.contains("Escalate") && body.contains("Nothing"),
        "扫描没扫到枚举本体，检查已失效"
    );
    for banned in ["Release", "Block", "Contain", "Allow"] {
        assert!(
            !body.contains(banned),
            "Pressure 里出现了 {banned}：流行度拿到了它不该有的处置能力"
        );
    }
    assert_eq!(
        body.lines()
            .filter(|l| l.trim().starts_with("Nothing") || l.trim().starts_with("Escalate"))
            .count(),
        2,
        "压力变体数变了：加第三个必须同时改 §7.11.2 与这几条测试"
    );
    // 落点在实现里也是写死的，不是从输入里读出来的
    let applied = code
        .split("pub fn applied")
        .nth(1)
        .and_then(|s| s.split("pub fn ").next())
        .unwrap_or_default()
        .to_string();
    assert!(
        applied.contains("ActionTier::Prompt") && !applied.contains("ActionTier::Block"),
        "applied() 不再把落点写死在 V2：{applied}"
    );
}
