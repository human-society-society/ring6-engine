//! 外部依据声明 → 引擎强度的**唯一**映射层（阶段 2「结合方案」，2026-11-15）。
//!
//! # 为什么要这一层
//!
//! 内容包（我们训的、外部实时下发的）如果用 Sigma / STIX 2.1 / MISP / YARA `meta`
//! 的字段来声明一条依据，那些字段**各有自己的语义**：
//! `level` 是严重度/确定性线索、`confidence` 是生产者对正确性的信心、
//! `to_ids` 是「是否 actionable」、`status`/`revoked` 是成熟度。
//! 直接把其中任何一个当成引擎的 `Strength` 或 `ActionTier`，等于让内容包绕过
//! [`crate::fuse::fuse`] —— 而"全项目唯一有权决定动作档的地方"是本项目最硬的纪律。
//!
//! 所以这里是**双层**：
//! - 外层 [`ExternalBasis`] 保留外部标准字段名与语义，便于和 Sigma/STIX/MISP 互操作；
//! - 内层 [`BasisClaim`] 只带引擎自己定义的 [`Strength`]，**结构上没有 `ActionTier`**。
//!
//! 两层之间只有 [`map_declaration`] 这一个纯函数，规则全部写死在这里、可逐条测试。
//! 映射结果交给 `fuse()` 后，档位仍由 `fuse()` 唯一决定。
//!
//! # 三条硬纪律
//!
//! 1. **`level` 不是档位，也不是强度开关**：Sigma `level=critical` 原文是
//!    "probability borders certainty"，它只要求**配确定性依据**；`Informational` 到
//!    `High` 一律不改变 `Strength`。把 `level` 映射成 V2/V3 是本层明确禁止的。
//! 2. **缺失即 unspecified，不猜**：STIX `confidence` 缺失 ⇒ 不升 `Definitive`；
//!    MISP `to_ids` MUST be present，缺失或 false ⇒ 整条依据不进 V3 准入。
//!    **不设数值置信度门槛** —— 那个门槛要由阶段 2 的准入集实测标定，不能拍脑袋。
//! 3. **fail-closed 而非静默放行**：未知枚举、退役状态、良性回归集命中，
//!    一律降级为 `IndicativeOnly` 或 `Rejected`，绝不因为"解析不了就当没事"。
//!
//! # 与现有判决路径的关系
//!
//! 本模块**不接入** `scan.rs` 的装载路径，当前只是可独立测试的能力。
//! 因此加入它不改变任何现有判决；接入是阶段 2 的事，届时必须用 §6 那套
//! 12045 件逐件对账证明 `tier/score` 0 差异。

use crate::fuse::Strength;

/// 依据的**有效时间窗**（对标 STIX 2.1 Indicator 的 `valid_from` / `valid_until`）。
///
/// STIX 原文（§4.7 / 2.0 Part 2 §2.5.1）：
/// - `valid_from` (required): "The time from which this Indicator should be considered
///   valuable intelligence."
/// - `valid_until` (optional): "The time at which this Indicator should no longer be
///   considered valuable intelligence. If the valid_until property is omitted, then
///   there is no constraint on the latest time for which the Indicator should be used."
///
/// 用 Unix epoch 秒而不是字符串：映射层必须保持纯函数，不引入时间格式解析。
/// **两个都为空 = 无时间约束**（对应 STIX "omitted ⇒ no constraint"），
/// 这是唯一允许 `now=None` 的情形；只要声明了窗，调用方不给 `now` 就 fail-closed。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidityWindow {
    pub valid_from: Option<u64>,
    pub valid_until: Option<u64>,
}

impl ValidityWindow {
    pub fn has_constraint(self) -> bool {
        self.valid_from.is_some() || self.valid_until.is_some()
    }

    /// STIX 2.1 §4.7.1 原文：`valid_until` "MUST be greater than the valid_from".
    /// 前后颠倒的窗不是「没约束」，是自相矛盾的声明 —— 必须拒载而不是猜作者意图。
    pub fn is_well_formed(self) -> bool {
        match (self.valid_from, self.valid_until) {
            (Some(from), Some(until)) => until > from,
            _ => true,
        }
    }
}

/// Sigma `level` 五档 + 未知。字段语义照抄 Sigma Rules Specification，不改名。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigmaLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
    /// 包里出现不认识的值。保留而不是报错丢弃，但必须 fail-closed。
    Unknown,
}

/// Sigma `status` 与 STIX `revoked` 合并后的成熟度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Maturity {
    Stable,
    Test,
    Experimental,
    Deprecated,
    Unsupported,
    Revoked,
    Unknown,
}

/// 内容包声明「这条依据到底是哪一类」。
///
/// 只有前三类能对应现有 `Strength::Definitive` 的来源：
/// `EvidenceKind::HashMatch` / `FeatureMatch` / `model_gate` 三关通过的
/// `ModelDefinitive`（见 `scan.rs` 里所有 `Strength::Definitive` 的产生点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasisKind {
    KnownHash,
    StrongLiteral,
    ModelAttestation,
    /// 其它（启发式、统计、弱字面串…）—— 永远只到 `Indicative`。
    Other,
}

impl BasisKind {
    /// 是不是「确定性依据」。`level=Critical` 必须配这一类，否则不许升档。
    pub fn is_deterministic(self) -> bool {
        matches!(
            self,
            BasisKind::KnownHash | BasisKind::StrongLiteral | BasisKind::ModelAttestation
        )
    }
}

/// 「允许自动化处置」的**动作级闸门**（对标 MISP `to_ids`、Sentinel
/// `incidentConfiguration.createIncident`、Elastic `building_block_type`、
/// Sigma `level: informational` 原文 "No case or alerting should be triggered"）。
///
/// 调研结论：这不是一个布尔能盖住的语义。但**它仍然不是 `ActionTier`**：
/// 这里只回答「这条依据允许被用在哪种处置」，档位依旧由 `fuse()` 唯一决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionScope {
    /// 只做富化 / 打标。
    Enrich,
    /// 允许告警，交人工复核。
    Alert,
    /// 允许参与阻断准入（`has_definitive` 仍要成立）。
    Block,
}

/// 内容包为一条依据声明的外部字段（字段名保留原标准语义以便互操作）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalBasis {
    /// MISP `to_ids`：该条是否 actionable / 可进自动化流程。`None` = 未提供 = unspecified。
    pub actionable: Option<bool>,
    /// STIX 2.1 `confidence` 0–100 / MISP `opinion`。`None` = unspecified。
    /// **注意**：本层只区分「有没有」，不按数值设门槛。
    pub confidence: Option<u8>,
    pub level: SigmaLevel,
    pub maturity: Maturity,
    pub kind: BasisKind,
    /// Sigma `falsepositives`：包自报的已知误报场景；非空即要求良性回归集验证。
    pub known_false_positives: Vec<String>,
    /// 人可读证据标识（Sigma `id` UUID / Suricata `sid` / 哈希 / 字面串名），进证据链。
    pub evidence_id: String,

    // ── 以下是对标 Sigma / STIX / MISP / Suricata 后补齐的**审计元数据** ──
    // 它们一律**不参与强度判定**：`level` 是 criticality、`related` 是血缘、
    // `tags` 是分类、`author/license/references` 是出处。把这些混进准入映射，
    // 就等于让内容包的描述性字段决定能不能阻断 —— 正是本模块要防的事。
    /// STIX `valid_from`/`valid_until`。**唯一会改变准入结果的审计字段**：
    /// 过期 / 尚未生效 / 无法核对时钟 ⇒ 整条依据不进 V3。
    pub validity: ValidityWindow,
    /// Sigma `id` 的修订号（Suricata `rev`、Elastic `version`）。同一 id 改内容必须升号。
    pub revision: u32,
    /// Sigma `date` / `modified`（ISO 8601 `YYYY-MM-DD`），保留原字符串、不强解析。
    pub created: Option<String>,
    pub modified: Option<String>,
    /// Sigma `related` 中被本条取代的规则 id（`type: obsolete` 的反向记录）。
    /// 非空 ⇒ 本条是新版本，旧 id 应退役；仅作血缘审计，不改本条强度。
    pub supersedes: Vec<String>,
    /// Sigma `author` / `license` / `references` / `tags` / `scope`。
    /// 交付第三方时这几项是「这条依据从哪来、能用在什么范围」的最小凭据。
    pub author: Option<String>,
    pub license: Option<String>,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub scope: Vec<String>,

    // ── 两路调研交叉印证后补的 P0 字段 ──
    // 依据：Sigma JSON Schema（status/id/date/modified/related/scope）、
    // STIX 2.1 §3.2/§4.7.1（revoked 永久撤销、valid_until MUST > valid_from、
    // 同 id 不同 modified 即不同版本）、MISP Standard RFC（to_ids /
    // Sighting type=2 = 该属性在观测时过期）、Sentinel createIncident、
    // Elastic building_block_type / deprecation_date / threat_mappings。
    /// STIX `revoked` 与 Sigma `status` **是两个独立语义**，不能混在一个枚举里：
    /// 前者永久撤销（"Revoking an object is permanent"），后者只是成熟度。
    /// `Maturity::Revoked` 保留为兼容写法，新包请用本字段。
    pub revoked: bool,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
    /// 允许的自动化动作集合。**空 = 未声明 → fail-closed 只到 V2**；
    /// 必须含 `Block` 才可能进 V3 准入（`has_definitive` 仍要另判）。
    pub allowed_actions: Vec<ActionScope>,
    /// Sentinel `suppressionEnabled` / Elastic `building_block_type`：被抑制的依据
    /// 只观察、不升档。**不要把 MISP `disable_correlation` 等同于此** —— MISP
    /// 培训材料原文「will disable correlation, NOT remove the toIDS flag」，
    /// 它只关关联、不关 IDS/自动化标志位；那是 `actionable` 的语义，两个通道不能混。
    pub suppressed: bool,
    /// 稳定规则 ID（Sigma `id` UUID / Suricata `sid`），与展示用 `evidence_id` 分开。
    /// STIX：同 id + 不同 `modified` = 不同版本，故 `revision` 必须随之升号。
    pub rule_id: Option<String>,
    /// ATT&CK 映射（"tactic:technique"，对应 Elastic `threat_mappings`）。
    pub attack: Vec<String>,
    /// 适用范围 / 扫描上下文（Sigma `scope`、Elastic `scan_context(File|Memory)`、
    /// Suricata `requires`）。纯审计，不进强度判定。
    pub scan_context: Vec<String>,
    /// Elastic RuleMeta `deprecation_date`（ISO 8601），与 `valid_until` 分开记账。
    pub deprecation_date: Option<String>,
}

// 故意**不**吸收的字段（调研对照后的设计决策，写在代码里免得以后有人补错）：
// - `severity` / `risk_score`（Elastic）/ `signature_severity`（Suricata）：
//   是**严重度**不是证据强度，且与 Sigma `level` 语义重叠；让它进 V3 准入
//   等于把"影响多大"当成"有多确定"。
// - `logsource` / `detection` / `queryPeriod` / `triggerThreshold`（Sigma/Elastic/Sentinel）：
//   是规则的运行配置与匹配逻辑，属于规则引擎，不属于依据声明。
// - `distribution` / `sharing_group_id` / `comment`（MISP）：
//   是分发策略与人工备注，与准入无关。
// - `decay` / `sightings` / `x_opencti_score`：**不收的理由现有一手依据**。
//   OpenCTI 官方 GraphQL schema（`opencti.graphql` / `indicator.graphql`）把
//   `x_opencti_score`（随 decay 衰减的当前恶意度）与 `confidence`（信息可信度）
//   做成**两个独立字段**，并用 `decay_revoke_score` 在分数降到阈值时自动
//   revoked；MISP 官方 2.4 `format/2.4/schema.json` 只是「Validator for
//   misp events」，不含 first_seen / last_seen / decay / sighting 一等字段
//   （靠 Sighting type=2 与 Decaying Models 旁路表达）。
//   ⇒ 三者都是**动态重校准输入**，不是发布时的静态声明；塞进装载期单条判定
//   既会静默改 `Strength`，又会把「当前恶意度」与「信息可信度」混算。故不收。

/// 引擎侧的唯一输出。**没有 `ActionTier` 字段**，这是编译期保证。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasisClaim {
    pub kind: BasisKind,
    /// 只有引擎能产生这个值；外部字段永远不能直接给出 `Strength`。
    pub strength: Strength,
    pub evidence_id: String,
    /// 非空 `known_false_positives` ⇒ 必须在良性回归集上验证后才能进 V3。
    pub requires_benign_check: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasisReject {
    /// `to_ids=false`：明确不允许进自动化流程。
    NotActionable,
    /// `to_ids` 缺失：MISP 要求 MUST be present，STIX 语义是 unspecified。
    ActionableUnspecified,
    /// `deprecated` / `unsupported` / `revoked`。
    Retired,
    /// 良性回归集命中已知误报（Trident §1 的规则层验证机制）。
    FalsePositiveHit,
    /// `now > valid_until`：STIX "no longer considered valuable intelligence"。
    Expired,
    /// `now < valid_from`：尚未生效。
    NotYetValid,
    /// 声明了有效窗但调用方没给时钟 —— 不能假装它有效，fail-closed。
    ValidityUnverifiable,
    /// `valid_until <= valid_from`：STIX 2.1 "MUST be greater than" 的硬约束。
    /// 自相矛盾的声明要拒载，不能猜作者意图，也不能静默当成"无约束"。
    InvalidValidityWindow,
}

/// 三态而非布尔：退役/不可用、只到询问档、够格进阻断准入——三者必须能分开记账。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasisOutcome {
    /// `strength == Definitive`，可交给 `fuse()` 参与 V3 准入。
    Admitted(BasisClaim),
    /// `strength == Indicative`，只到 V2；不进 V3 准入，也不静默丢弃证据。
    IndicativeOnly(BasisClaim),
    /// 整条依据退役/不可用。
    Rejected(BasisReject),
}

fn claim(d: &ExternalBasis, strength: Strength) -> BasisClaim {
    BasisClaim {
        kind: d.kind,
        strength,
        evidence_id: d.evidence_id.clone(),
        requires_benign_check: !d.known_false_positives.is_empty(),
    }
}

/// 唯一的映射函数：纯函数、无 I/O、无全局状态，输入相同输出必相同。
///
/// 不带时钟的重载：**仅当声明里没有时间窗时**才合法；一旦 `validity` 有约束，
/// 必须改用 [`map_declaration_at`] 传 `now`，否则 `Rejected(ValidityUnverifiable)`。
/// 这样"忘了传时间"不会悄悄变成"永不过期"。
pub fn map_declaration(d: &ExternalBasis) -> BasisOutcome {
    map_declaration_at(d, None)
}

/// 带时钟的完整映射。`now` 为 Unix epoch 秒。
pub fn map_declaration_at(d: &ExternalBasis, now: Option<u64>) -> BasisOutcome {
    // ⓪ 时间窗本身必须先自洽（STIX 2.1 §4.7.1: valid_until MUST > valid_from）。
    //    反了的窗不是"没约束"，是矛盾声明，拒载而不是猜。
    if !d.validity.is_well_formed() {
        return BasisOutcome::Rejected(BasisReject::InvalidValidityWindow);
    }

    // ① 有效期：过期的依据不该再参与任何判定，比成熟度还靠前。
    //    MISP 无原生 valid_until，其 Sighting type=2（expiration sighting）
    //    也统一映射到这个窗，避免两套过期语义各自漂。
    if d.validity.has_constraint() {
        let Some(t) = now else {
            return BasisOutcome::Rejected(BasisReject::ValidityUnverifiable);
        };
        if d.validity.valid_from.is_some_and(|from| t < from) {
            return BasisOutcome::Rejected(BasisReject::NotYetValid);
        }
        if d.validity.valid_until.is_some_and(|until| t > until) {
            return BasisOutcome::Rejected(BasisReject::Expired);
        }
    }

    // ② 退役 / 撤销：Sigma `status` 与 STIX `revoked` 分开判断。
    //    STIX 原文 "Revoking an object is permanent; future versions of the
    //    object with this id MUST NOT be created."
    if d.revoked
        || matches!(
            d.maturity,
            Maturity::Deprecated | Maturity::Unsupported | Maturity::Revoked
        )
    {
        return BasisOutcome::Rejected(BasisReject::Retired);
    }

    // ②b Sigma `status: test` / `experimental` 原文：「hasn't been tested outside
    //     of lab environments and could lead to many false positives」、
    //     「doesn't show any obvious false positives on a limited set of test
    //     systems」⇒ 未充分验证的规则不许进 V3 准入，但证据仍进账。
    if matches!(d.maturity, Maturity::Test | Maturity::Experimental) {
        return BasisOutcome::IndicativeOnly(claim(d, Strength::Indicative));
    }

    // ③ MISP `to_ids`：MUST be present，false 明确不许自动化。
    match d.actionable {
        Some(false) => return BasisOutcome::Rejected(BasisReject::NotActionable),
        None => return BasisOutcome::Rejected(BasisReject::ActionableUnspecified),
        Some(true) => {}
    }

    // ③b 动作级闸门：调研核实「允许自动化处置」不止一个布尔
    //     （Sentinel createIncident / Elastic building_block_type /
    //      Sigma level: informational "No case or alerting should be triggered"）。
    //     未声明动作集合、被抑制、或集合里不含 Block ⇒ 只到 V2。
    //     注意 `level` 本身仍**不**在这里参与判定：它是 criticality，不是强度。
    if !d.allowed_actions.contains(&ActionScope::Block) || d.suppressed {
        return BasisOutcome::IndicativeOnly(claim(d, Strength::Indicative));
    }

    // ③ 以下情形都只降级到 Indicative，不整条丢弃（证据仍进账）：
    //    - 成熟度未知 / level 未知 / kind 未知（fail-closed）
    //    - confidence 缺失（STIX：unspecified）
    //    - level=Critical 却不是确定性依据（Sigma：critical 只在逼近确定时使用）
    //    - kind 本身是启发式/统计类
    let uncertain = matches!(d.maturity, Maturity::Unknown)
        || matches!(d.level, SigmaLevel::Unknown)
        || !d.kind.is_deterministic()
        || d.confidence.is_none()
        || (matches!(d.level, SigmaLevel::Critical) && !d.kind.is_deterministic());

    if uncertain {
        return BasisOutcome::IndicativeOnly(claim(d, Strength::Indicative));
    }

    BasisOutcome::Admitted(claim(d, Strength::Definitive))
}

/// 良性回归集验证后的收口：只要在良性样本上触发，整条依据丢弃。
///
/// 依据 Trident §1 Introduction 的规则层验证机制（"discard any that trigger false
/// positives on benign training samples"）。命中数为 0 时原样返回，不改强度。
pub fn after_benign_check(outcome: BasisOutcome, benign_hits: usize) -> BasisOutcome {
    if benign_hits > 0 {
        BasisOutcome::Rejected(BasisReject::FalsePositiveHit)
    } else {
        outcome
    }
}

/// 交给 `fuse()` 时取强度的唯一出口。刻意**不**返回 `ActionTier`：
/// 档位只能由 `fuse()` 决定，映射层没有资格、也没有字段去表达它。
pub fn contribution_strength(c: &BasisClaim) -> Strength {
    c.strength
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuse::{fuse, Admission, Contribution, FusePolicy};
    use r6_types::{Evidence, EvidenceKind, Layer, Score};

    fn basis() -> ExternalBasis {
        ExternalBasis {
            actionable: Some(true),
            confidence: Some(90),
            level: SigmaLevel::High,
            maturity: Maturity::Stable,
            kind: BasisKind::KnownHash,
            known_false_positives: vec![],
            evidence_id: "rule-001".to_string(),
            validity: ValidityWindow::default(),
            revision: 1,
            created: Some("2026-11-15".to_string()),
            modified: None,
            supersedes: vec![],
            author: Some("Ring6".to_string()),
            license: Some("MIT".to_string()),
            references: vec![],
            tags: vec![],
            scope: vec![],
            revoked: false,
            revoked_at: None,
            revoked_by: None,
            allowed_actions: vec![ActionScope::Block],
            suppressed: false,
            rule_id: Some("00000000-0000-4000-8000-000000000001".to_string()),
            attack: vec![],
            scan_context: vec![],
            deprecation_date: None,
        }
    }

    fn strength_of(o: &BasisOutcome) -> Option<Strength> {
        match o {
            BasisOutcome::Admitted(c) | BasisOutcome::IndicativeOnly(c) => Some(c.strength),
            BasisOutcome::Rejected(_) => None,
        }
    }

    #[test]
    fn a_well_formed_deterministic_basis_is_admitted() {
        let o = map_declaration(&basis());
        assert_eq!(strength_of(&o), Some(Strength::Definitive));
        assert!(matches!(o, BasisOutcome::Admitted(_)));
    }

    #[test]
    fn critical_level_with_to_ids_false_does_not_become_definitive() {
        // 这是最容易出错的一条：level=critical 看起来"最强"，
        // 但 MISP to_ids=false 明确不许进自动化流程 ⇒ 必须整条拒绝。
        let mut d = basis();
        d.level = SigmaLevel::Critical;
        d.actionable = Some(false);
        assert_eq!(
            map_declaration(&d),
            BasisOutcome::Rejected(BasisReject::NotActionable)
        );
    }

    #[test]
    fn missing_to_ids_is_unspecified_not_silently_accepted() {
        let mut d = basis();
        d.actionable = None;
        assert_eq!(
            map_declaration(&d),
            BasisOutcome::Rejected(BasisReject::ActionableUnspecified)
        );
    }

    #[test]
    fn missing_confidence_never_reaches_definitive() {
        // STIX：缺失即 unspecified。注意是降级而不是整条丢弃，证据仍要进账。
        let mut d = basis();
        d.confidence = None;
        assert_eq!(
            strength_of(&map_declaration(&d)),
            Some(Strength::Indicative)
        );
    }

    #[test]
    fn retired_basis_is_rejected() {
        for m in [
            Maturity::Deprecated,
            Maturity::Unsupported,
            Maturity::Revoked,
        ] {
            let mut d = basis();
            d.maturity = m;
            assert_eq!(
                map_declaration(&d),
                BasisOutcome::Rejected(BasisReject::Retired),
                "{m:?}"
            );
        }
    }

    #[test]
    fn unknown_fields_are_fail_closed_to_indicative() {
        for (name, d) in [
            ("unknown maturity", {
                let mut x = basis();
                x.maturity = Maturity::Unknown;
                x
            }),
            ("unknown level", {
                let mut x = basis();
                x.level = SigmaLevel::Unknown;
                x
            }),
            ("heuristic kind", {
                let mut x = basis();
                x.kind = BasisKind::Other;
                x
            }),
            ("critical without deterministic kind", {
                let mut x = basis();
                x.level = SigmaLevel::Critical;
                x.kind = BasisKind::Other;
                x
            }),
        ] {
            assert_eq!(
                strength_of(&map_declaration(&d)),
                Some(Strength::Indicative),
                "{name}"
            );
        }
    }

    #[test]
    fn level_alone_is_never_a_strength_switch() {
        // Informational 到 Critical 都不该改变强度：level 不是档位、也不是强度开关。
        for l in [
            SigmaLevel::Informational,
            SigmaLevel::Low,
            SigmaLevel::Medium,
            SigmaLevel::High,
            SigmaLevel::Critical,
        ] {
            let mut d = basis();
            d.level = l;
            assert_eq!(
                strength_of(&map_declaration(&d)),
                Some(Strength::Definitive),
                "{l:?} 不该改变 strength"
            );
        }
    }

    #[test]
    fn known_false_positives_force_a_benign_check_and_hits_discard_the_basis() {
        let mut d = basis();
        d.known_false_positives = vec!["common installer".to_string()];
        let o = map_declaration(&d);
        match &o {
            BasisOutcome::Admitted(c) => assert!(c.requires_benign_check),
            _ => panic!("正常依据应被准入，只是要求良性回归集验证"),
        }
        assert_eq!(after_benign_check(o.clone(), 0), o, "0 命中不该改变结论");
        assert_eq!(
            after_benign_check(o, 1),
            BasisOutcome::Rejected(BasisReject::FalsePositiveHit)
        );
    }

    /// 最关键的不变量：映射层**不产生档位**，档位仍只由 `fuse()` 决定。
    /// 同样的分数与证据，只有 `strength` 变化时，档位按 `fuse()` 的
    /// `has_definitive` 规则从 V3 掉到 V2 —— 没有任何外部字段能绕过它。
    #[test]
    fn tier_is_still_decided_only_by_fuse() {
        let evidence = || {
            vec![Evidence::new(EvidenceKind::HashMatch {
                source: "s1-known-malicious".to_string(),
            })]
        };
        let tier_for = |strength: Strength| {
            let c = Contribution::new(
                Layer::Signature,
                strength,
                Score::from_permille(600),
                None,
                evidence(),
            );
            fuse(&[c], &Admission::default(), &FusePolicy::default()).tier
        };

        let admitted = map_declaration(&basis());
        let indicative = {
            let mut d = basis();
            d.confidence = None;
            map_declaration(&d)
        };

        let t_def = tier_for(contribution_strength(match &admitted {
            BasisOutcome::Admitted(c) => c,
            _ => panic!("应为 Admitted"),
        }));
        let t_ind = tier_for(contribution_strength(match &indicative {
            BasisOutcome::IndicativeOnly(c) => c,
            _ => panic!("应为 IndicativeOnly"),
        }));

        assert_eq!(t_def, r6_types::ActionTier::Block, "精确级应到 V3");
        assert_eq!(t_ind, r6_types::ActionTier::Prompt, "概率级只到 V2");
        assert_ne!(t_def, t_ind, "强度必须由 fuse() 决定档位，而不是映射层");
    }
}
