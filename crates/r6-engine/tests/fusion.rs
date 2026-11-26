//! 融合层不变量测试（报告 §7.10 的四条硬约束 + I2/I6）。
//!
//! 这些测试是**规则本身**，不是实现细节：任何一条失败都意味着动作档可以被单源、
//! 可控字段或无证据结论拿到 —— 那正是杀毒软件最贵的两类事故（误拦生产软件 / 静默阻断）。

use r6_engine::fuse::{fuse, Admission, Contribution, FusePolicy, Strength};
use r6_types::verdict::{ActionTier, Layer, Score, Verdict};
use r6_types::{Evidence, EvidenceKind};

fn ev(note: &str) -> Vec<Evidence> {
    vec![Evidence::new(EvidenceKind::Anomaly {
        code: "test.signal".into(),
        mutable: false,
    })
    .with_note(note.to_string())]
}

fn c(layer: Layer, strength: Strength, permille: u16, name: Option<&str>) -> Contribution {
    Contribution::new(
        layer,
        strength,
        Score::from_permille(permille),
        name.map(str::to_string),
        ev("测试证据"),
    )
}

fn s1(permille: u16) -> Contribution {
    c(
        Layer::Signature,
        Strength::Definitive,
        permille,
        Some("Trojan:Win32/Known.A"),
    )
}

fn policy() -> FusePolicy {
    FusePolicy::default()
}

// ———————————————————— 硬约束 2：概率级单独不阻断 ————————————————————

#[test]
fn indicative_from_a_single_source_never_reaches_blocking_tiers() {
    // **单源**概率级证据永远不够阻断：这是引擎最贵的两类事故（误拦生产软件 / 静默阻断）之一。
    //
    // 注意这条不变量在 2026-11-17 被**收窄**过一次：那天新增了"共识阻断"路径
    // （`consensus_block_min`，默认 800），允许**跨层高共识**的纯概率级证据阻断
    // （条件：total ≥ 800 且可解释层合计 ≥ 300）。所以"全是概率级就不阻断"这个更强的说法
    // 已不再成立 —— 成立的是"**单一来源**的概率级证据不阻断"。
    //
    // 这条测试此前**没有真正跑过**：2026-11-17 的架构变更给 `Admission` 加了
    // `trusted_publisher` 字段，本文件的三处构造没跟上，整个 integration 套件编译不过，
    // 于是这条老不变量与新设计之间的冲突被掩盖了。编译错误已修（见本文件三处构造）。
    for layer in [
        Layer::Signature,
        Layer::MachineLearning,
        Layer::Behavior,
        Layer::Emulation,
        Layer::Sandbox,
        Layer::Specialized,
    ] {
        let f = fuse(
            &[c(layer, Strength::Indicative, 400, None)],
            &Admission::default(),
            &policy(),
        );
        assert!(
            f.tier <= ActionTier::Prompt,
            "单层 {layer:?} 的概率级证据却进了阻断档：{}",
            f.tier
        );
        assert!(!matches!(f.verdict, Verdict::Malicious { .. }));
    }
}

#[test]
fn cross_layer_consensus_of_indicative_evidence_can_block() {
    // 跨层高共识的纯概率级证据**可以**阻断（2026-11-17 共识阻断路径）。
    // 这条与上面那条一起，把"单源不行、跨层可以"的边界钉死。
    let contribs: Vec<Contribution> = [
        Layer::Signature,
        Layer::Behavior,
        Layer::Emulation,
        Layer::Sandbox,
        Layer::Specialized,
    ]
    .iter()
    .map(|l| c(*l, Strength::Indicative, 400, None))
    .collect();
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(f.score.value(), 1000, "跨层相加应封顶在 1000");
    assert_eq!(
        f.tier,
        ActionTier::Block,
        "五层一致的高共识应当允许共识阻断"
    );
}

#[test]
fn single_layer_structural_signals_cannot_consensus_block() {
    // 2026-11-17 修复：共识阻断必须真的是"多层"共识。
    // 反例来自全盘扫描实测：合法 mingw 运行库 msys-2.0.dll 有 8 条 PE 结构启发
    // （section_rwx / missing_dynamic_base / missing_nx_compat / missing_guard_cf /
    // iat_missing / exception_unsorted …），全部属 Signature 单层，累加到 945 分，
    // 旧口径下同时满足 total≥800 与 explainable≥300 而被判 V3 —— 违反 scan.rs
    // "结构信号再多也只够 V2" 的设计纪律。同层多条信号不是"跨层共识"。
    // 用一条 945 分的 Signature 贡献模拟：explainable_score=945 过门槛、total=945 过门槛，
    // 唯一的拦截点就是"只有一层"这一条 —— 这样测试才真正钉住单层修复，而不是靠分数不够。
    let contribs = vec![c(Layer::Signature, Strength::Indicative, 945, None)];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(f.score.value(), 945, "分数应达到实测的 945");
    assert_eq!(
        f.tier,
        ActionTier::Prompt,
        "单层结构信号即使分数过共识门槛也只能到询问档，不能冒充跨层共识阻断"
    );
}

#[test]
fn two_layer_consensus_still_blocks_after_single_layer_fix() {
    // 修复的边界：真正跨两层的可解释证据仍可阻断（保护加密链探针这类行为证据）。
    let contribs = vec![
        c(Layer::Signature, Strength::Indicative, 500, None),
        c(Layer::Behavior, Strength::Indicative, 400, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(
        f.tier,
        ActionTier::Block,
        "两层共识（结构+行为）应仍可阻断，单层修复不能误伤真正的跨层证据"
    );
}

#[test]
fn heuristic_name_is_used_when_definitive_source_has_no_family() {
    let f = fuse(
        &[c(Layer::Signature, Strength::Definitive, 900, None)],
        &Admission::default(),
        &policy(),
    );
    match &f.verdict {
        Verdict::Malicious { name, .. } => {
            assert!(name.starts_with("Heuristic"), "兜底名不合法：{name}");
        }
        other => panic!("精确级结论必须判恶意：{other:?}"),
    }
    assert_eq!(f.tier, ActionTier::Block);
}

// ———————————————————— 观察期证据：只记录，永远不改判决 ————————————————————

#[test]
fn record_only_never_changes_score_or_tier() {
    let baseline = c(Layer::Signature, Strength::Indicative, 250, None);
    let observed = Contribution::new(
        Layer::Signature,
        Strength::Definitive,
        Score::from_permille(1000),
        Some("Trojan:Win32/Observed".to_string()),
        ev("观察期规则命中"),
    )
    .record_only();
    let f = fuse(
        &[baseline.clone(), observed],
        &Admission::default(),
        &policy(),
    );
    assert_eq!(f.score.value(), 250, "观察期证据不得计分");
    assert_eq!(f.tier, ActionTier::Record);
    assert!(!matches!(f.verdict, Verdict::Malicious { .. }));
    assert_eq!(f.layer, Layer::Signature);
    assert!(
        f.evidence
            .iter()
            .any(|e| e.note.as_deref() == Some("观察期规则命中")),
        "证据仍须进报表：{:?}",
        f.evidence
    );
    assert!(
        f.decisive_evidence
            .iter()
            .all(|e| e.note.as_deref() != Some("观察期规则命中")),
        "观察期证据不得进入决策/上传集合：{:?}",
        f.decisive_evidence
    );
    let uploaded = f.as_contribution("member");
    assert!(
        uploaded
            .evidence
            .iter()
            .all(|e| e.note.as_deref() != Some("观察期规则命中")),
        "观察期证据不得随容器成员上传：{:?}",
        uploaded.evidence
    );
    let track = f.as_track_contribution();
    assert!(
        track
            .evidence
            .iter()
            .all(|e| e.note.as_deref() != Some("观察期规则命中")),
        "观察期证据不得跨轨上传：{:?}",
        track.evidence
    );
}

#[test]
fn record_only_evidence_cannot_satisfy_the_block_evidence_gate() {
    let definitive_without_evidence = Contribution::new(
        Layer::Signature,
        Strength::Definitive,
        Score::from_permille(600),
        Some("Trojan:Win32/NoEvidence".to_string()),
        Vec::new(),
    );
    let observed = Contribution::new(
        Layer::Signature,
        Strength::Indicative,
        Score::zero(),
        None,
        ev("观察期规则命中"),
    )
    .record_only();
    let f = fuse(
        &[definitive_without_evidence, observed],
        &Admission::default(),
        &policy(),
    );
    assert_eq!(f.tier, ActionTier::Prompt, "观察期证据不能替阻断补证据");
    assert!(f.decisive_evidence.is_empty(), "决策集合里不该有观察期证据");
}

// ———————————————————— 硬约束 1 与 4：V3/V4 的准入 ————————————————————

#[test]
fn single_definitive_source_blocks_but_does_not_contain() {
    let f = fuse(&[s1(1000)], &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Block);
}

#[test]
fn two_definitives_from_the_same_layer_still_only_block() {
    // S1 精确哈希 + S2 强字面串同属 L2：一条规则误发不该升级为应急遏制
    let contribs = vec![
        s1(1000),
        c(
            Layer::Signature,
            Strength::Definitive,
            700,
            Some("Trojan:Win32/Rule.B"),
        ),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Block);
    assert_eq!(f.definitive, vec![Layer::Signature]);
}

#[test]
fn two_distinct_definitive_layers_with_high_score_contain() {
    let contribs = vec![
        s1(1000),
        c(
            Layer::Cloud,
            Strength::Definitive,
            800,
            Some("Trojan:Win32/Known.A"),
        ),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Contain);
    assert_eq!(f.definitive.len(), 2);
}

#[test]
fn cross_layer_definitives_add_rather_than_max() {
    let contribs = vec![
        c(Layer::Signature, Strength::Definitive, 500, None),
        c(Layer::Cloud, Strength::Definitive, 500, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    // 500+500 = 1000 ≥ contain_min，但两条同分不同层 → 仍应 V4；
    // 这条测试锁的是"跨层相加"而不是"取最大值"，写反了就变 V3。
    assert_eq!(f.tier, ActionTier::Contain, "score={}", f.score.value());
}

// ———————————————————— 硬约束 3：可控字段刷不动分 ————————————————————

#[test]
fn mutable_signals_add_only_a_bounded_amount_on_top_of_fixed_ones() {
    // 一条不可控信号 300‰ + 十条可控信号 500‰ → 同层取最大 300，可控合计封 60 → 360
    let mut contribs = vec![c(Layer::Signature, Strength::Indicative, 300, None)];
    for _ in 0..10 {
        contribs.push(c(Layer::Signature, Strength::Indicative, 500, None).mutable_only());
    }
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(
        f.score.value(),
        300 + r6_types::MUTABLE_ONLY_CAP,
        "可控字段提供了超出上限的分数"
    );
    assert!(f.tier <= ActionTier::Prompt);
}

#[test]
fn purely_mutable_contributions_are_capped_and_quiet() {
    let contribs: Vec<Contribution> = (0..20)
        .map(|_| c(Layer::Signature, Strength::Indicative, 500, None).mutable_only())
        .collect();
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert!(
        f.score.value() <= r6_types::MUTABLE_ONLY_CAP,
        "可控字段合计分数越界：{}",
        f.score.value()
    );
    assert!(
        f.tier <= ActionTier::Record,
        "只靠可控字段就够到处置档：{}",
        f.tier
    );
    assert!(!f.immutable_basis, "全是可控贡献时不可能有不可变依据");
}

// ———————————————————— M2-13：V2 以上必须有不可变依据 ————————————————————

#[test]
fn nothing_above_record_without_an_immutable_basis_across_several_layers() {
    // 每层都"只有可控贡献"，合起来 3×900。旧写法只看"是否整体被标成可控"，
    // 这条钉的是新规则本身：**没有任何一条不可变贡献，就不许进询问档**。
    let contribs = vec![
        c(Layer::Signature, Strength::Indicative, 900, None).mutable_only(),
        c(Layer::MachineLearning, Strength::Indicative, 900, None).mutable_only(),
        c(Layer::Behavior, Strength::Indicative, 900, None).mutable_only(),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(
        f.score.value(),
        r6_types::MUTABLE_ONLY_CAP,
        "可控部分必须跨层合计封顶一次，不是每层各封一次"
    );
    assert!(
        f.tier <= ActionTier::Record,
        "无不可变依据却进了处置档：{}",
        f.tier
    );
}

#[test]
fn policy_validation_closes_the_prompt_band_too_not_only_block() {
    // 这条是 M2-13 期间发现的**真空档**：`check()` 原来只卡 block_min ≥ 可控上限，
    // 于是"询问档 ≤ 60‰"是一份能通过校验的下发策略，纯可控分数就能弹给用户。
    // 运行期钳位能兜住它，但兜住不等于不该拒 —— 策略是内容通道来的数据（I1），
    // 配反了就该在装载时失败，而不是靠下游补丁假装它合法。
    let mut bad = policy();
    bad.prompt_min = r6_types::MUTABLE_ONLY_CAP;
    let e = bad.check().unwrap_err();
    assert!(e.contains("prompt_min"), "该拒却没拒：{e}");
    bad.prompt_min = r6_types::MUTABLE_ONLY_CAP + 1;
    assert!(
        bad.check().is_ok(),
        "刚好越过上限就该放行：{}",
        bad.check().unwrap_err()
    );
    // 默认策略里这两个数的关系就是那句话本身：60 的上限离 300 的门槛有五个身位
    assert_eq!((policy().prompt_min, policy().record_min), (300, 60));
}

#[test]
fn a_member_without_immutable_basis_cannot_become_one_by_being_packaged() {
    // 容器路径：成员结论压成一条贡献上传时，`mutable_only` 必须跟着走。
    // 不带这个位，"纯可控 60‰ 的成员"会在父对象里被当成不可变依据加进总分。
    let member = fuse(
        &[c(Layer::Signature, Strength::Indicative, 900, None).mutable_only()],
        &Admission::default(),
        &policy(),
    );
    assert!(!member.immutable_basis);
    assert!(
        member.as_contribution("inner.dll").mutable_only,
        "成员上传时丢了可控标记"
    );
    assert!(
        member.as_track_contribution().mutable_only,
        "跨轨上传时丢了可控标记"
    );
    // 而有不可变依据的成员不该被误标成可控
    let ok = fuse(
        &[
            c(Layer::Signature, Strength::Indicative, 200, None),
            c(Layer::Signature, Strength::Indicative, 60, None).mutable_only(),
        ],
        &Admission::default(),
        &policy(),
    );
    assert!(ok.immutable_basis);
    assert!(!ok.as_contribution("ok.dll").mutable_only);
}

#[test]
fn the_mutable_cap_is_one_number_shared_by_three_enforcement_points() {
    // PE 信号折叠 / 融合层 / ML 推理期执行同一道上限。三处各写一个 60 的话，
    // 漂了之后"只改可控字段刷不动分"只对其中一层成立，而这句话是要写进判决纪律的。
    assert_eq!(
        r6_ml::MAX_MUTABLE_CONTRIB as u16,
        r6_types::MUTABLE_ONLY_CAP
    );
    let all = r6_pe::signal::fold_split(&r6_pe::signal::all_mutable_signals());
    assert_eq!(all.mutable_counted, r6_types::MUTABLE_ONLY_CAP);
    assert_eq!(all.fixed.value(), 0, "这批信号应全为可控");
    assert!(
        all.mutable_raw > all.mutable_counted,
        "封顶必须真的挡住了东西"
    );
    assert!(!all.has_immutable_basis());
}

// ———————————————————— §8.1：白名单只压弱结论 ————————————————————

#[test]
fn allow_list_damps_weak_but_never_masks_definitive() {
    let admitted = Admission {
        allow_reason: Some("vendor pair".into()),
        known_benign: true,
        trusted_publisher: false,
    };
    let weak = fuse(
        &[c(Layer::Signature, Strength::Indicative, 400, None)],
        &admitted,
        &policy(),
    );
    assert_eq!(weak.score.value(), policy().allow_damp);
    assert!(weak.damped);
    assert!(weak.needs_review, "白名单压过分要进复核队列，不得静默");

    let strong = fuse(&[s1(1000)], &admitted, &policy());
    assert_eq!(strong.tier, ActionTier::Block, "白名单掩盖了精确级命中");
    assert_eq!(strong.score.value(), 1000);
    assert!(!strong.damped);
    assert!(strong.needs_review);

    // S1 精确级良性 vs S7 策略性放行：前者改写结论，后者只压分数
    let policy_only = Admission {
        allow_reason: Some("path class".into()),
        known_benign: false,
        trusted_publisher: false,
    };
    let by_rule = fuse(
        &[c(Layer::Signature, Strength::Indicative, 40, None)],
        &policy_only,
        &policy(),
    );
    assert!(
        matches!(by_rule.verdict, Verdict::Suspicious(_)),
        "S7 不得把残余分数写成良性结论：{:?}",
        by_rule.verdict
    );
    let by_hash = fuse(
        &[c(Layer::Signature, Strength::Indicative, 40, None)],
        &admitted,
        &policy(),
    );
    assert_eq!(by_hash.verdict, Verdict::Benign, "精确级良性哈希应当说了算");
}

#[test]
fn allow_list_with_nothing_fired_is_benign_and_silent() {
    let admitted = Admission {
        allow_reason: Some("vendor".into()),
        known_benign: false,
        trusted_publisher: false,
    };
    let f = fuse(&[], &admitted, &policy());
    assert_eq!(f.verdict, Verdict::Benign);
    assert_eq!(f.tier, ActionTier::Allow);
    assert!(!f.needs_review);
}

// ———————————————————— I2/I6：无证据不阻断 ————————————————————

#[test]
fn definitive_without_evidence_downgrades_to_prompt() {
    let mut contrib = c(
        Layer::Signature,
        Strength::Definitive,
        1000,
        Some("Trojan:Win32/NoProof.A"),
    );
    contrib.evidence.clear();
    let f = fuse(&[contrib], &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Prompt, "没有证据却给了阻断档");
    assert!(f.evidence.is_empty());
}

#[test]
fn blocking_tiers_always_carry_evidence() {
    let cases: Vec<Vec<Contribution>> = vec![
        vec![s1(1000)],
        vec![
            s1(1000),
            c(
                Layer::Cloud,
                Strength::Definitive,
                900,
                Some("Worm:Win32/X.A"),
            ),
        ],
        vec![c(Layer::Signature, Strength::Definitive, 600, None)],
    ];
    for contribs in cases {
        let f = fuse(&contribs, &Admission::default(), &policy());
        if f.tier.must_be_reversible() {
            assert!(!f.evidence.is_empty(), "{:?} 进了阻断档却没有证据", f.tier);
            let d = f
                .to_detection(1, 0, r6_types::ContentVersion::default(), None)
                .expect("合法判决应可构造");
            assert!(!d.evidence.is_empty());
        }
    }
}

// ———————————————————— 可复现性：顺序无关 ————————————————————

#[test]
fn fusion_is_independent_of_contribution_order() {
    let base = vec![
        s1(1000),
        c(
            Layer::Cloud,
            Strength::Definitive,
            700,
            Some("Ransom:Win32/Y.A"),
        ),
        c(Layer::MachineLearning, Strength::Indicative, 250, None),
        c(Layer::Behavior, Strength::Indicative, 120, None).mutable_only(),
        c(Layer::Emulation, Strength::Indicative, 80, None),
    ];
    let reference = fuse(&base, &Admission::default(), &policy());
    let mut shuffled = base.clone();
    // 确定性"洗牌"：不用随机数，失败可复现
    for i in 0..shuffled.len() {
        shuffled.rotate_left(i + 1);
        let f = fuse(&shuffled, &Admission::default(), &policy());
        assert_eq!(f.score, reference.score, "第 {i} 轮分数随顺序变化");
        assert_eq!(f.tier, reference.tier, "第 {i} 轮档位随顺序变化");
        assert_eq!(f.verdict, reference.verdict, "第 {i} 轮结论随顺序变化");
        assert_eq!(f.layer, reference.layer, "第 {i} 轮主责层随顺序变化");
    }
}

#[test]
fn primary_layer_is_the_highest_scoring_source() {
    let contribs = vec![
        c(Layer::Signature, Strength::Indicative, 200, None),
        c(Layer::MachineLearning, Strength::Indicative, 300, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(
        f.layer,
        Layer::MachineLearning,
        "主责层归属错了，分层召回率就无法核算"
    );
}

#[test]
fn empty_input_produces_unknown_and_allow() {
    let f = fuse(&[], &Admission::default(), &policy());
    assert_eq!(f.verdict, Verdict::Unknown);
    assert_eq!(f.tier, ActionTier::Allow);
    assert_eq!(f.layer, Layer::Fusion);
    assert!(!f.needs_review);
}

// ———————————————————— 阈值配置自洽（内容是可下发的，配反了必须失败）————————————————————

#[test]
fn policy_check_rejects_inverted_thresholds() {
    let mut p = policy();
    p.record_min = 900;
    assert!(p.check().is_err(), "record_min > prompt_min 应被拒绝");

    let mut p = policy();
    p.block_min = 20;
    assert!(p.check().is_err(), "block_min 低于可控字段上限应被拒绝");

    let mut p = policy();
    p.contain_min = 100;
    assert!(p.check().is_err(), "contain_min < block_min 应被拒绝");

    let mut p = policy();
    p.max_evidence = 0;
    assert!(p.check().is_err(), "证据上限为 0 会让所有阻断失去证据");

    assert!(policy().check().is_ok());
}

// ———————————————————— §4.6：模型可以是确证级，但只有过了三关才是 ————————————————————

/// 这条测试测的是**升级的实际后果**：同样 700‰ 的模型贡献，`Indicative` 只到询问档，
/// `Definitive` 才够到阻断档。没有这条，`model_gate` 就只是一个返回枚举的函数，
/// 而报告要的是"验收线 1 在数学上有可能成立"。
#[test]
fn model_definitive_lifts_tier_but_indicative_does_not() {
    let ml_ind = c(Layer::MachineLearning, Strength::Indicative, 700, None);
    let f = fuse(&[ml_ind], &Admission::default(), &policy());
    assert!(
        f.tier <= ActionTier::Prompt,
        "概率级 700‰ 不该进阻断档： {:?}",
        f.tier
    );

    let ml_def = c(Layer::MachineLearning, Strength::Definitive, 700, None);
    let f = fuse(&[ml_def], &Admission::default(), &policy());
    assert_eq!(
        f.tier,
        ActionTier::Block,
        "过三关的模型确证应能单独进阻断档"
    );
    assert_eq!(f.definitive.len(), 1, "只有一条确证来源");
}

/// 但**确证 ≠ 遏制**：V4 要两条独立的精确级来源（§4.6 末句"任何模型都不得单独推到 V4"）。
/// 这条存在的理由：升级 ML 的强度之后，最容易出现的事故就是"模型过了三关就能隔离网络"，
/// 而那正是产品不允许单源做到的事。
#[test]
fn a_single_model_definitive_never_reaches_contain() {
    let only_ml = c(Layer::MachineLearning, Strength::Definitive, 999, None);
    let f = fuse(&[only_ml], &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Block, "单源确证最高只能到阻断档");

    let with_second = vec![
        c(Layer::MachineLearning, Strength::Definitive, 999, None),
        s1(700),
    ];
    let f = fuse(&with_second, &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Contain, "两条独立确证 + 高分才进遏制档");
}

// ———————————————————— 高置信模型阻断的分档（2026-11-17）————————————————————
//
// 背景：5724 件真实良性（System32 DLL 3740 + Program Files 1984）实测发现，
// vec1220 模型对 **7-zip32.dll** 给出 973‰ 原概率，"模型独断阻断"直接把它判成 V3 恶意。
// 7-Zip 是装机率极高的合法软件，这种误报不可接受。
//
// 但把佐证要求一刀切加上去，域外黑 277 会从 269 掉到 214（丢 55 件真检出）——
// 模型是那个语料的主要检出器，不能这么砍。所以分档：
//   · ≥980‰（高于所有观测到的良性模型读数 973 + 余量）：允许**独断**阻断；
//   · 800-949‰：必须有其它可解释证据佐证（explainable ≥ prompt_min）。
//
// 这三条测试把这条分档锁住：以后谁改门槛或改条件，这里会红。

fn model_contrib(prob_permille: u16) -> Contribution {
    let mut c = Contribution::new(
        Layer::MachineLearning,
        Strength::Indicative,
        Score::from_permille(400),
        None,
        ev("模型证据"),
    );
    c = c.with_model_confidence(prob_permille);
    c
}

#[test]
fn model_alone_below_alone_threshold_does_not_block() {
    // 7-zip32.dll 的实测读数：973‰ + 一条人人都有的结构弱信号（69‰）。
    let contribs = vec![
        model_contrib(973),
        c(Layer::Signature, Strength::Indicative, 69, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert!(
        f.tier <= ActionTier::Prompt,
        "模型 973‰（低于独断门槛 980）且无佐证，却进了阻断档：{}",
        f.tier
    );
}

#[test]
fn model_alone_at_or_above_alone_threshold_blocks() {
    let contribs = vec![
        model_contrib(980),
        c(Layer::Signature, Strength::Indicative, 69, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(
        f.tier,
        ActionTier::Block,
        "模型 980‰（独断门槛）应当允许独断阻断"
    );
    assert!(matches!(f.verdict, Verdict::Malicious { .. }));
}

#[test]
fn model_in_mid_band_blocks_only_with_corroboration() {
    // 900‰ 落在 800-949 区间：没有佐证 ⇒ 不阻断。
    let alone = vec![
        model_contrib(900),
        c(Layer::Signature, Strength::Indicative, 69, None),
    ];
    let f = fuse(&alone, &Admission::default(), &policy());
    assert!(
        f.tier <= ActionTier::Prompt,
        "900‰ 区间无佐证却进了阻断档：{}",
        f.tier
    );
    // 同一读数 + 足够强的其它可解释证据 ⇒ 可以阻断。
    let corroborated = vec![
        model_contrib(900),
        c(Layer::Signature, Strength::Indicative, 400, None),
    ];
    let f2 = fuse(&corroborated, &Admission::default(), &policy());
    assert_eq!(f2.tier, ActionTier::Block, "900‰ + 400‰ 佐证应当允许阻断");
}

#[test]
fn blocked_member_uploads_as_definitive_even_without_rule_hit() {
    // 2026-11-17 修复：走 consensus_block 到 V3 的容器成员（无 definitive 规则命中），
    // 上抛给父容器时必须保持 Definitive。旧逻辑只看 definitive 数组 ⇒ 打成 Indicative
    // ⇒ 外层 zip 里装着阻断档木马却只判警示档。
    let contribs = vec![
        c(Layer::Signature, Strength::Indicative, 500, None),
        c(Layer::Behavior, Strength::Indicative, 400, None),
    ];
    let f = fuse(&contribs, &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Block, "前提：成员本身是 V3");
    assert!(
        f.definitive.is_empty(),
        "前提：没有 definitive 规则命中（走共识）"
    );
    let up = f.as_contribution("member.exe");
    assert_eq!(
        up.strength,
        r6_engine::fuse::Strength::Definitive,
        "已阻断的成员上抛必须保持精确级，否则父容器会被降档"
    );
}

#[test]
fn mutable_only_member_never_uploads_as_definitive() {
    // 边界：全靠可控字段撑起的分数（immutable_basis=false）即使到了 V3，
    // 上抛也不许当 Definitive —— 否则"改个段名"就能让容器阻断（违反 I2）。
    use r6_engine::fuse::Strength;
    let contribs = vec![c(Layer::Signature, Strength::Indicative, 900, None)];
    let f = fuse(&contribs, &Admission::default(), &policy());
    let mut f2 = f.clone();
    f2.immutable_basis = false; // 模拟：分数全靠可控字段
    let up = f2.as_contribution("member.exe");
    assert_eq!(
        up.strength,
        Strength::Indicative,
        "无不可变依据的成员不得上抛为精确级"
    );
}

#[test]
fn model_conf_member_upload_makes_parent_block() {
    // 2026-11-18：走 model_conf_block 到 V3 的成员，分数可能低于 block_min=600
    // （实测 svg.exe.zip 成员 V3/469），只传分数父容器永远到不了 V3。
    // 修复后 Fused 记住原始模型概率，上抛时带上 ⇒ 父容器走同一条 model_conf 路径。
    let mut ml = c(Layer::MachineLearning, Strength::Indicative, 400, None);
    ml.model_confidence = Some(980);
    let sig = c(Layer::Signature, Strength::Indicative, 69, None);
    let member = fuse(&[ml, sig], &Admission::default(), &policy());
    assert_eq!(
        member.tier,
        ActionTier::Block,
        "前提：成员靠 model_conf 到 V3"
    );
    assert!(member.score.value() < 600, "前提：成员分数低于 block_min");
    let up = member.as_contribution("m.exe");
    assert_eq!(up.model_confidence, Some(980), "原始概率必须随上抛传出");
    // 父容器只有这一条成员贡献：分数 469 < 600，但 model_conf=980 走独断路径 ⇒ V3。
    let parent = fuse(&[up], &Admission::default(), &policy());
    assert_eq!(parent.tier, ActionTier::Block, "父容器应继承成员的 V3 资格");
}

// ———————————————————— 强证据线的一致性（2026-11-21 加） ————————————————————

/// 锁住"字面串强证据门槛 == 阻断档下限"这条设计约定。
/// fuse.rs 的 STRONG_LITERAL_WEIGHT 注释明确写着"二者必须一致，否则精确级结论
/// 会因分数不够而落不到 V3"。这条测试把那个约定变成编译级/运行级事实：
/// 任何一改这个数字的人都会被这里挡住，而不是等上线后才发现"规则命中了却没阻断"。
#[test]
fn strong_weight_and_block_min_are_one_number() {
    use r6_engine::fuse::STRONG_LITERAL_WEIGHT;
    let p = policy();
    assert_eq!(
        STRONG_LITERAL_WEIGHT, p.block_min,
        "STRONG_LITERAL_WEIGHT 与默认 block_min 脱开：精确级结论会落不到 V3"
    );
}

/// L9 弱结构观测**不得**靠"多一个可解释层"把 V2 顶成 V3。
///
/// 2026-11-21 实测：一个 zip 里 `general.bat` 的 `text.long_b64`（3.06 bit / 122‰）
/// 作为第二个可解释层，让根对象从 V2/930 变成 V3/1000。而 `tools/control_audit.py`
/// 量出共识阻断需要 LLR*≈17.1 bit —— 3 bit 的观测当决定性第二层在数学上不成立。
/// 这条测试把「修之前」和「修之后」两种行为都钉住：不标旗标确实会 V3，标了就只到 V2。
#[test]
fn weak_structural_observation_cannot_be_the_second_consensus_layer() {
    let strong_l2 = c(Layer::Signature, Strength::Indicative, 930, None);
    let weak_l9 = c(Layer::Specialized, Strength::Indicative, 122, None);

    // 对照：不加闸时，两个可解释层 + 总分过 800 ⇒ 共识阻断 V3。
    let ungated = fuse(
        &[strong_l2.clone(), weak_l9.clone()],
        &Admission::default(),
        &policy(),
    );
    assert_eq!(
        ungated.tier,
        ActionTier::Block,
        "对照：未加闸时共识确实会阻断"
    );

    // 加闸后：弱观测仍进总分与证据，但不计可解释层 ⇒ 只能停在询问档。
    let gated = weak_l9.consensus_ineligible();
    let f = fuse(
        &[strong_l2.clone(), gated.clone()],
        &Admission::default(),
        &policy(),
    );
    assert!(
        f.tier <= ActionTier::Prompt,
        "弱结构观测制造了阻断：{}",
        f.tier
    );
    assert!(f.score.value() >= 930, "加闸不该把总分也抹掉");
    assert!(
        f.evidence
            .iter()
            .any(|e| format!("{e:?}").contains("test.signal")),
        "加闸只是不计层，证据仍须在"
    );

    // 容器成员上抛时旗标不许丢（这是实测漏掉的那一环）。
    let member = fuse(&[gated], &Admission::default(), &policy());
    assert!(member.consensus_ineligible_only);
    let up = member.as_contribution("general.bat");
    assert!(up.consensus_ineligible, "成员上抛丢了共识旗标");
    let root = fuse(&[strong_l2, up], &Admission::default(), &policy());
    assert!(
        root.tier <= ActionTier::Prompt,
        "经容器上抛后又漏成了 V3：{}",
        root.tier
    );
}

/// 钉死"单条规则恰好过强证据线就阻断"这个边界，以及"差 1 就掉到询问档"。
/// 这是"单规则阻断"的精确行为边界 —— 它对应 LLR ≈ 5.56 bit（见 fuse.rs 常量注释），
/// 而决策论阈值 LLR* ≈ 17.1 bit。这条测试**只记录行为**，不替产品做"要不要改"的决定；
/// 改 block_min 或 STRONG 的人会立刻看到这里红，从而必须显式面对那个产品取舍。
#[test]
fn a_single_rule_at_the_strong_threshold_blocks_and_one_below_does_not() {
    let at = c(
        Layer::Signature,
        Strength::Definitive,
        r6_engine::fuse::STRONG_LITERAL_WEIGHT,
        Some("Trojan:Linux/AtThreshold"),
    );
    let f = fuse(&[at], &Admission::default(), &policy());
    assert_eq!(f.tier, ActionTier::Block, "恰好在强证据线上，应阻断");

    let below = c(
        Layer::Signature,
        Strength::Indicative,
        r6_engine::fuse::STRONG_LITERAL_WEIGHT - 1,
        None,
    );
    let f = fuse(&[below], &Admission::default(), &policy());
    assert!(
        f.tier <= ActionTier::Prompt,
        "低于强证据线一条，不应阻断：{}",
        f.tier
    );
}
