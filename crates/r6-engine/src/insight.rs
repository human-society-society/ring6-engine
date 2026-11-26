//! 判决之外的**可解释层**：证据冲突、能力归类、不确定性质量、拒绝建议。
//!
//! # 这一层刻意不碰判决
//!
//! [`crate::fuse`] 是全项目唯一能把分数变成档位（V0–V4）的地方。本模块是纯读的：
//! 输入 `ScanResult` 与 `FusePolicy`，输出一组**描述性**信号，不写回 `Fused`、
//! 不改阈值、不改档位、不参与动作准入。因此打开/关闭这一层，同一批样本的
//! `scan --json` 输出必须逐字节一致 —— 评测口径不因为"加了解释"而漂移。
//!
//! # 借鉴了什么（只借思路，不含任何外部代码）
//!
//! - **把未分配质量显式留下来**：Galdames 等（Mathematics 2025, 13(16):2677）对
//!   Dempster–Shafer 融合策略的系统对比指出，DST 相对"把概率直接相加"的实质价值
//!   是**不确定性表达与可解释**，不是精度提升；其 mass 里 `m(Θ)=1−C` 就是留给
//!   "不知道"的那一份。这里的 `uncertainty_mass_permille` 借这个**结构**，
//!   但是确定性启发式，**不是概率、不是校准质量**，绝不参与判决。
//! - **分歧惩罚**：多源融合工程实践中，两源高置信但强分歧时应回落到中间分并给出
//!   abstain，而不是让加权和继续假装确定。这里把"分歧"做成显式枚举与数值，
//!   用 `disagreement_permille` 表达，不回填分数。
//! - **classification with rejection**：Transcend / Transcendent（USENIX Sec 17 /
//!   IEEE S&P 22）用保形评估的 credibility 在模型老化前把不可靠样本**拒绝**而非硬判。
//!   本模块只给 `abstain_suggested` 建议位，供上层决定要不要转人工复核；
//!   它不是保形预测，没有覆盖保证，也不改变 `tier`。
//! - **能力命名空间**：Mandiant capa 的核心思路是"规则描述程序**能做什么**，并按层级
//!   命名空间归类，输出是 triage 摘要而非 verdict"。这里把 `rule_hit_names`
//!   按项目既有命名前缀折叠成 `capabilities`，让"命中了 12 条字节串"变成可读的能力分布。
//!
//! # 为什么用 `Signals` 标量接口
//!
//! 融合后的 `Fused` 没有保留 per-layer 分数（这是刻意的设计，避免第二套口径）。
//! 把信号提取与计算分开，`from_signals` 就能用纯标量做单元测试，不必构造
//! `Evidence` / `Detection` / `PublisherTrust` 等重型结构 —— 测试因此能钉住
//! 每一个分支，而不是只测"跑起来不崩"。

use crate::fuse::FusePolicy;
use crate::scan::{Coverage, ScanResult};
use r6_types::verdict::ActionTier;

pub const INSIGHT_SCHEMA: &str = "r6-insight/1";

/// 证据冲突的**类型**。顺序不代表严重程度；每类都对应一条可审计的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conflict {
    /// 没有检测到冲突。
    None,
    /// **静态展开覆盖不到**：加密条目 / 解压失败 / 清单截断 / 预算用尽。
    /// 这时 V0 只表示"看到的部分没命中"，绝不表示"文件是干净的"。
    /// 没有这一档，引擎就是"看不见却报干净"的瞎子（2026-11-15 加密 ZIP 实测）。
    OpaqueContainer,
    /// 白名单压制与精确级结论同时存在（融合里已置 needs_review，这里把它归类可见）。
    AllowlistVsDefinitive,
    /// 命中规则被 `MAX_STRONG_HITS` 截断：报告里看不见的命中仍在。
    EvidenceCapped,
    /// 分数全部由攻击者可单方修改的字段支撑。
    MutableOnlyBasis,
    /// 只有指示性层、没有确证层，分数却已接近询问档。
    IndicativeOnlyNearThreshold,
    /// 确证层与指示性层同时存在：两个信息源并列，值得复核而非直接采信。
    LayerDisagreement,
}

impl Conflict {
    pub fn tag(self) -> &'static str {
        match self {
            Conflict::None => "none",
            Conflict::OpaqueContainer => "opaque-container",
            Conflict::AllowlistVsDefinitive => "allowlist-vs-definitive",
            Conflict::EvidenceCapped => "evidence-capped",
            Conflict::MutableOnlyBasis => "mutable-only-basis",
            Conflict::IndicativeOnlyNearThreshold => "indicative-only-near-threshold",
            Conflict::LayerDisagreement => "layer-disagreement",
        }
    }
}

/// 一个能力命名空间里的命中统计（借鉴 capa 的分层命名空间，非抄其规则）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub namespace: &'static str,
    pub rules: usize,
    pub example: String,
}

/// 规则名 → 能力命名空间。项目已有命名前缀，折叠规则是**确定性的**，
/// 不查表、不读配置，换一批样本不会变。
pub fn namespace_of(rule: &str) -> &'static str {
    if rule.starts_with("r6_cj_") {
        "conjunction"
    } else if rule.starts_with("r6_m12_") || rule.starts_with("r6_byte_") {
        "byte-literal"
    } else if rule.contains("anchor") || rule.starts_with("r6_s4_") {
        "structural-anchor"
    } else if rule.contains("hash") || rule.starts_with("r6_s1_") {
        "hash-intel"
    } else if rule.contains("model") || rule.starts_with("r6_l3_") {
        "model"
    } else {
        "other"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insight {
    pub schema: &'static str,
    pub capabilities: Vec<Capability>,
    pub conflict: Conflict,
    /// 0..1000 的确定性分歧度。**不是概率**，不参与判决。
    pub disagreement_permille: u16,
    /// 0..1000 的"未分配质量"，借 DST 的结构表达"不知道"。**不是概率**。
    pub uncertainty_mass_permille: u16,
    /// 建议转人工复核 / 拒绝自动判定。**仅建议**，不改 tier。
    pub abstain_suggested: bool,
    /// 每条结论都要能回答"凭什么"。
    pub reasons: Vec<&'static str>,
}

/// 从融合结果里抽出的纯标量。字段来源见 `from_scan`。
pub struct Signals<'a> {
    pub score: u16,
    pub tier: ActionTier,
    pub definitive_layers: usize,
    pub indicative_layers: usize,
    pub evidence_len: usize,
    pub capped_rule_hits: usize,
    pub damped: bool,
    pub needs_review: bool,
    pub immutable_basis: bool,
    pub rule_names: &'a [String],
    /// 结构化覆盖缺口（根 + 所有成员聚合）。
    pub coverage: Coverage,
}

impl Signals<'_> {
    pub fn from_scan<'a>(r: &'a ScanResult) -> Signals<'a> {
        let f = &r.root.fused;
        // 成员层的展开失败也可能记在成员自己身上，根上不一定有；两处都要收。
        let mut coverage = r.root.coverage;
        for m in &r.members {
            coverage.encrypted_entries = coverage
                .encrypted_entries
                .saturating_add(m.coverage.encrypted_entries);
            coverage.expand_failures = coverage
                .expand_failures
                .saturating_add(m.coverage.expand_failures);
        }
        Signals {
            score: f.score.value(),
            tier: f.tier,
            definitive_layers: f.definitive.len(),
            indicative_layers: f.indicative.len(),
            evidence_len: f.evidence.len(),
            capped_rule_hits: r.root.capped_rule_hits.len(),
            damped: f.damped,
            needs_review: f.needs_review,
            immutable_basis: f.immutable_basis,
            rule_names: &r.root.rule_hit_names,
            coverage,
        }
    }
}

/// 计算可解释信号。**纯函数**：同样输入恒得同样输出，不读时钟、不碰 IO。
pub fn from_signals(s: &Signals<'_>, policy: &FusePolicy) -> Insight {
    let mut reasons: Vec<&'static str> = Vec::new();

    // 能力归类：按命名空间折叠，example 取该命名空间里字典序最小的规则名。
    let mut caps: Vec<Capability> = Vec::new();
    for name in s.rule_names {
        let ns = namespace_of(name);
        if let Some(c) = caps.iter_mut().find(|c| c.namespace == ns) {
            c.rules += 1;
            if name < &c.example {
                c.example = name.clone();
            }
        } else {
            caps.push(Capability {
                namespace: ns,
                rules: 1,
                example: name.clone(),
            });
        }
    }
    caps.sort_by(|a, b| a.namespace.cmp(b.namespace).then(b.rules.cmp(&a.rules)));

    // 冲突分类：优先级即"最需要人看的那件事"，且每类都留原因，不静默。
    let near_prompt = s.score >= policy.prompt_min.saturating_sub(60)
        && s.score < policy.prompt_min.saturating_add(60);
    // 覆盖缺口优先于一切其它冲突：连内容都没看到，讨论证据冲突没有意义。
    // 这时必须显式拒绝自动判定，V0 不许被读成"干净"。
    let conflict = if s.coverage.is_opaque() {
        reasons.push(
            "静态展开覆盖不到（加密条目/解压失败/清单截断/预算用尽）：V0 只表示看到的部分没命中，必须显式拒绝自动判定",
        );
        Conflict::OpaqueContainer
    } else if s.damped && s.definitive_layers > 0 {
        reasons.push("白名单压制与精确级结论并存：融合已置 needs_review，此处显式归类");
        Conflict::AllowlistVsDefinitive
    } else if !s.immutable_basis && s.score > 0 {
        reasons.push("分数只由可控字段支撑：不可变依据缺失，已由融合降级，此处显式归类");
        Conflict::MutableOnlyBasis
    } else if s.capped_rule_hits > 0 {
        reasons.push("有规则命中被证据上限截断：报告里看不见的命中仍在，不能当成'规则很干净'");
        Conflict::EvidenceCapped
    } else if s.definitive_layers == 0 && s.indicative_layers > 0 && near_prompt {
        reasons.push("只有指示性层、分数贴近询问档：单一信息源不足以支撑打扰用户");
        Conflict::IndicativeOnlyNearThreshold
    } else if s.definitive_layers > 0 && s.indicative_layers > 0 {
        reasons.push("确证层与指示性层并列：两源未相互印证，值得复核");
        Conflict::LayerDisagreement
    } else {
        Conflict::None
    };

    // 分歧度：借鉴"分歧惩罚"的结构，但只做加法式记账，不回填分数。
    let mut dis: u32 = 0;
    if s.coverage.is_opaque() {
        dis += 400;
    }
    if s.damped && s.definitive_layers > 0 {
        dis += 300;
    }
    if !s.immutable_basis && s.score > 0 {
        dis += 250;
    }
    if s.capped_rule_hits > 0 {
        dis += 150;
    }
    if s.definitive_layers > 0 && s.indicative_layers > 0 {
        dis += 120;
    }
    if s.needs_review {
        dis += 100;
    }
    if s.definitive_layers == 0 && s.indicative_layers > 0 && near_prompt {
        dis += 180;
    }
    let disagreement_permille = dis.min(1000) as u16;

    // 未分配质量：证据稀疏、贴近阈值、分歧大 => 留给"不知道"的那一份更大。
    // 明确边界：这是确定性启发式，不是概率，也不做覆盖保证。
    let max_ev = policy.max_evidence.max(1);
    let fullness = ((s.evidence_len.saturating_mul(1000)) / max_ev).min(1000) as u32;
    let sparsity = 1000 - fullness;
    let gap = (s.score as i32 - policy.prompt_min as i32)
        .unsigned_abs()
        .min(1000) as u32;
    let near_threshold = 1000u32.saturating_sub(gap.saturating_mul(2));
    let uncertainty = (near_threshold / 3)
        .saturating_add(sparsity / 3)
        .saturating_add(disagreement_permille as u32 / 3);
    let uncertainty_mass_permille = uncertainty.min(1000) as u16;
    if uncertainty_mass_permille >= 500 {
        reasons.push("证据稀疏/贴近阈值/存在分歧：不确定性质量偏高");
    }

    // 拒绝建议：只在"有冲突 且 不确定性或分歧确实高"时给，避免把每个样本都推给人工。
    // 覆盖缺口下无条件建议拒绝自动判定：看不见就不许自动放行。
    let abstain_suggested = conflict == Conflict::OpaqueContainer
        || (conflict != Conflict::None
            && (uncertainty_mass_permille >= 550 || disagreement_permille >= 400));
    if abstain_suggested {
        reasons.push("建议转人工复核/拒绝自动判定；本建议不改变档位与判决");
    }
    if s.tier >= ActionTier::Block && abstain_suggested {
        // V3/V4 一律不建议"放行式拒绝"，只能建议复核；这里只加一句原因。
        reasons.push("已达阻断档：abstain 仅表示需要复核，绝不表示放松处置");
    }
    if reasons.is_empty() {
        reasons.push("未检测到证据冲突或高不确定性");
    }

    Insight {
        schema: INSIGHT_SCHEMA,
        capabilities: caps,
        conflict,
        disagreement_permille,
        uncertainty_mass_permille,
        abstain_suggested,
        reasons,
    }
}

pub fn from_scan(r: &ScanResult, policy: &FusePolicy) -> Insight {
    from_signals(&Signals::from_scan(r), policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig() -> Signals<'static> {
        Signals {
            score: 0,
            tier: ActionTier::Allow,
            definitive_layers: 0,
            indicative_layers: 0,
            evidence_len: 0,
            capped_rule_hits: 0,
            damped: false,
            needs_review: false,
            immutable_basis: true,
            rule_names: &[],
            coverage: Coverage::default(),
        }
    }

    #[test]
    fn clean_sample_has_no_conflict_and_no_abstain() {
        let i = from_signals(&sig(), &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::None);
        assert_eq!(i.disagreement_permille, 0);
        assert!(!i.abstain_suggested);
        assert!(i.capabilities.is_empty());
    }

    #[test]
    fn opaque_container_refuses_auto_verdict_even_at_v0() {
        // 2026-11-15 实测回归：两个加密 ZIP 全是 V0/score=0，notes 里写着
        // 「含加密条目：静态展开覆盖不到」，可解释层却判 conflict=none / route=auto。
        // 这不是"检出率低"，是"看不见却报干净"—— 必须显式拒绝自动判定。
        let mut s = sig();
        s.coverage = Coverage {
            encrypted_entries: 3,
            expand_failures: 2,
        };
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::OpaqueContainer);
        assert!(i.abstain_suggested);
        assert!(i.disagreement_permille >= 400);
        assert!(i.reasons.iter().any(|r| r.contains("拒绝自动判定")));
    }

    #[test]
    fn allowlist_vs_definitive_is_classified_not_hidden() {
        let mut s = sig();
        s.damped = true;
        s.definitive_layers = 1;
        s.needs_review = true;
        s.score = 645;
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::AllowlistVsDefinitive);
        assert!(i.disagreement_permille >= 400);
        assert!(i.abstain_suggested);
    }

    #[test]
    fn capped_hits_are_visible_and_flagged() {
        let mut s = sig();
        s.capped_rule_hits = 24;
        s.evidence_len = 64;
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::EvidenceCapped);
        assert!(i.reasons.iter().any(|r| r.contains("截断")));
    }

    #[test]
    fn mutable_only_basis_is_flagged_even_at_low_score() {
        let mut s = sig();
        s.score = 40;
        s.immutable_basis = false;
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::MutableOnlyBasis);
        assert!(i.disagreement_permille >= 250);
    }

    #[test]
    fn indicative_only_near_prompt_is_flagged() {
        let mut s = sig();
        s.score = 300;
        s.indicative_layers = 1;
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.conflict, Conflict::IndicativeOnlyNearThreshold);
    }

    #[test]
    fn namespace_folding_is_deterministic_and_grouped() {
        let names = vec![
            "r6_m12_15329".to_string(),
            "r6_cj_0001".to_string(),
            "r6_m12_0002".to_string(),
        ];
        let mut s = sig();
        s.rule_names = &names;
        let i = from_signals(&s, &FusePolicy::default());
        assert_eq!(i.capabilities.len(), 2);
        assert_eq!(i.capabilities[0].namespace, "byte-literal");
        assert_eq!(i.capabilities[0].rules, 2);
        assert_eq!(i.capabilities[1].namespace, "conjunction");
    }

    #[test]
    fn uncertainty_stays_bounded_and_is_reproducible() {
        let mut s = sig();
        s.score = 301;
        s.definitive_layers = 1;
        s.indicative_layers = 1;
        s.capped_rule_hits = 3;
        s.needs_review = true;
        let p = FusePolicy::default();
        let a = from_signals(&s, &p);
        let b = from_signals(&s, &p);
        assert_eq!(a, b);
        assert!(a.uncertainty_mass_permille <= 1000);
        assert!(a.disagreement_permille <= 1000);
    }

    #[test]
    fn abstain_never_implies_release_at_block_tier() {
        let mut s = sig();
        s.score = 700;
        s.tier = ActionTier::Block;
        s.damped = true;
        s.definitive_layers = 1;
        s.needs_review = true;
        let i = from_signals(&s, &FusePolicy::default());
        assert!(i.abstain_suggested);
        assert!(i.reasons.iter().any(|r| r.contains("绝不表示放松")));
    }
}
