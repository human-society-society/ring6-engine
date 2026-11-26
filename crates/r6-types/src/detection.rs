//! 检测对象与其组成：内容版本、文件指纹、证据、ATT&CK 引用（报告 §10）。

use std::fmt::{self, Display};
use std::str::FromStr;

use crate::verdict::{ActionTier, Layer, Score, Verdict};
use r6_hash::Sha256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionError {
    InvalidTechId(String),
    ContentVersion(String),
    InconsistentVerdict(&'static str),
}

impl Display for DetectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTechId(s) => write!(f, "非法的 ATT&CK/ATLAS 技术号 {s:?}"),
            Self::ContentVersion(s) => write!(f, "非法的内容版本 {s:?}"),
            Self::InconsistentVerdict(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for DetectionError {}

/// 三通道独立版本 pinning（I9）：任何判决都要能回答"是哪套 platform/engine/content 给的"，
/// 否则 §11 的回滚与 §7.10 的回溯重放都无法定位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ContentVersion {
    pub platform: u32,
    pub engine: u32,
    pub content: u32,
}

impl ContentVersion {
    pub const fn new(platform: u32, engine: u32, content: u32) -> Self {
        Self {
            platform,
            engine,
            content,
        }
    }
}

impl Display for ContentVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.platform, self.engine, self.content)
    }
}

impl FromStr for ContentVersion {
    type Err = DetectionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return Err(DetectionError::ContentVersion(s.to_owned()));
        }
        let nums: Result<Vec<u32>, _> = parts.iter().map(|p| p.parse::<u32>()).collect();
        let nums = nums.map_err(|_| DetectionError::ContentVersion(s.to_owned()))?;
        Ok(Self::new(nums[0], nums[1], nums[2]))
    }
}

/// 文件指纹。路径一律不落进检测对象 —— 取证包与日志会带路径，但那是 EvidenceLedger 的事，
/// 判决对象本身可可携带者必须是哈希（I8：最小化）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub sha256: Sha256,
    pub size: u64,
    /// 该文件在容器/归档内的内部路径（仅当来源是嵌套容器时存在），用于 §7.6 的 S5 特征。
    pub container_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceKind {
    /// 精确哈希命中（S1 / 云轨）
    HashMatch { source: String },
    /// 字面串/正则命中锚点（S2/S3）
    Literal { offset: u64, len: u32 },
    /// 结构化锚点（S4）
    StructAnchor { section: String, rva: u32, len: u32 },
    /// 结构特征命中（S4 的泛化锚点）：`feature` 是算子名（如 `impash.func`），
    /// `digest` 是算出来的键。给人看的证据必须是这两个字符串，不是文件内容（I1）。
    FeatureMatch { feature: String, digest: String },
    /// 容器成员来源标记：这条结论来自归档内的哪个成员（§7.1 的两跳展开）。
    ContainerMember { path: String },
    /// 规则/WASM 模块命中
    RuleHit {
        rule_id: String,
        module_version: ContentVersion,
    },
    /// 泛化签名/家族相似度（S6）
    GeneticMatch { similarity: u16 },
    /// ML 特征贡献度 Top-K（§7.9.2：黑箱判决不得进阻断档）
    ModelFeatures {
        model: String,
        top_features: Vec<(String, i32)>,
    },
    /// **模型确证**（§4.6 三关全过）。与 `ModelFeatures` 故意分成两个变体：
    /// "模型有分数、也给了解释"与"这个模型够格当确证依据"是两件事，
    /// 合并成一个变体就等于把三关写成注释 —— 而 §1.3 的验收线 1 全靠这三关成立。
    ///
    /// 字段全都是**发布物与测量的快照**，不是本次扫描能临时改的东西：
    /// 审计要能在只看账本的情况下回答"当时凭什么算确证"。
    ModelDefinitive {
        model: String,
        /// 第一关：**可判定带（51–949‰）**里"分数差 ≤5‰"的对数比例（千分制）。
        /// 不是全体比例 —— 全体里混着"原读数本来就是 0、变完还是 0"与"1000 变成 1000"的对，
        /// 那些是饱和而不是证据（§8.1zb 的 floor、§8.1abt 的天花板）。M9-23 起判据只看这一段。
        invariance_ratio_permille: u32,
        /// 第一关的分母（全部成对数）。0 表示没测过 —— 没测过不可能走到这个变体，写在这里是为了
        /// 让"0 对"在账本里显眼，而不是被一个高比例掩盖。
        invariance_pairs: usize,
        /// 第一关判据实际用的那个分母：原读数落在 51–949‰ 的对数。
        invariance_decisive: usize,
        /// 第二关：随版本发布的确证阈值与固定回归集上量出的 FPR 上界（千分制）。
        threshold_permille: u16,
        fpr_permille: u16,
        /// 第三关：本次判决的归因。
        top_features: Vec<(String, i32)>,
    },
    /// 脱壳后内存特征（L4）
    EmulatedAnchor { offset: u64, len: u32 },
    /// 行为轨迹引用（L5/L6）—— 轨迹本体在 EvidenceLedger，这里只放引用
    BehaviorTrace { trace_seq: u64, from_seq: u64 },
    /// 结构/启发异常信号（§7.7.1），`mutable` 标记该信号依赖攻击者可改的字段
    Anomaly { code: String, mutable: bool },
    /// 诱捕命中（§6.6.2 D3-DF）：我方放置的诱饵被改/被删/不可读。`status` 是诱捕模块的
    /// 状态标签（modified / removed / unreadable），`registry_digest` 是命中当时**登记表**的
    /// sha256 —— 有它才能事后核对"当时看到的钩子集合是不是同一份"（静默拆钩子那条路）。
    ///
    /// 它**不能写成 `Anomaly{code:"canary.…"}`**：§7.11② 要禁止"把蜜标命中一键加白"，
    /// 而按字符串前缀判定的禁令会被任何一次改名静默解除 —— 变体本身就是那条隔离的判据。
    DeceptionHit {
        status: String,
        registry_digest: String,
    },
    /// 云轨条目（第三方 API 命中，只记录家族/标签，不留存原文）
    CloudEntry {
        source: String,
        signature: Option<String>,
        tags: Vec<String>,
    },
    /// 用户许可记忆（§7.11.1 ②）
    UserConsent { scope: String, granted_at_ms: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub kind: EvidenceKind,
    /// 人可读的一行说明。V3/V4 必须至少有一条证据（§7.10 硬约束）。
    pub note: Option<String>,
}

impl Evidence {
    pub fn new(kind: EvidenceKind) -> Self {
        Self { kind, note: None }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Matrix {
    /// MITRE ATT&CK Enterprise
    Enterprise,
    /// ATT&CK for Industrial Control Systems（v1 仅保留元数据位，不做 ICS 覆盖）
    Ics,
    /// MITRE ATLAS（AI 系统攻击面，§7.4）
    Atlas,
}

impl Matrix {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "ATT&CK",
            Self::Ics => "ATT&CK-ICS",
            Self::Atlas => "ATLAS",
        }
    }
}

/// ATT&CK 技术引用。ID 形态：`T1055` / `T1055.002`；ATLAS 为 `AML.T0051`。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TechRef {
    pub matrix: Matrix,
    pub id: String,
}

fn all_digit(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(u8::is_ascii_digit)
}

/// `T####` / `T####.###` / `AML.T####` / `AML.T####.###`
fn is_tech_id(s: &str) -> bool {
    fn valid_tail(body: &str) -> bool {
        match body.split_once('.') {
            Some((base, sub)) => {
                base.len() == 4
                    && all_digit(base.as_bytes())
                    && sub.len() == 3
                    && all_digit(sub.as_bytes())
            }
            None => body.len() == 4 && all_digit(body.as_bytes()),
        }
    }

    if let Some(body) = s.strip_prefix("AML.T") {
        valid_tail(body)
    } else {
        s.strip_prefix('T').is_some_and(valid_tail)
    }
}

impl TechRef {
    /// ID 形态必须与矩阵一致：Enterprise/ICS 用 `T####[.###]`，ATLAS 用 `AML.T####[.###]`。
    pub fn parse(matrix: Matrix, id: &str) -> Result<Self, DetectionError> {
        let prefix_ok = match matrix {
            Matrix::Atlas => id.starts_with("AML.T"),
            Matrix::Enterprise | Matrix::Ics => id.starts_with('T') && !id.starts_with("AML."),
        };
        if !prefix_ok || !is_tech_id(id) {
            return Err(DetectionError::InvalidTechId(id.to_owned()));
        }
        Ok(Self {
            matrix,
            id: id.to_owned(),
        })
    }
}

/// 一次判决的完整产物。融合层（§7.10）唯一对外输出的结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// 单调序号，由 EvidenceLedger 分配；判决可重放、可引用。
    pub seq: u64,
    /// Unix 毫秒时间戳。
    pub ts_ms: i64,
    pub verdict: Verdict,
    pub tier: ActionTier,
    /// 产生判决的主层（融合后的最终归属）。
    pub layer: Layer,
    pub score: Score,
    pub file: Option<FileRef>,
    pub evidence: Vec<Evidence>,
    pub attck: Vec<TechRef>,
    /// 0..=4，越高越适合自动处置（§6.4 的自动处置边界）。
    pub actionability: u8,
    pub reversible: bool,
    /// 本地结论与放行裁决（S1 良性 / S7 白名单）冲突 —— 进复核队列而不是静默放行（§8.1）。
    pub needs_review: bool,
    pub content: ContentVersion,
}

impl Detection {
    /// 构造并做一致性检查：`Malicious` 必须带名与证据，`Block/Contain` 必须可逆。
    pub fn new(
        seq: u64,
        ts_ms: i64,
        verdict: Verdict,
        layer: Layer,
        tier: ActionTier,
        evidence: Vec<Evidence>,
        content: ContentVersion,
    ) -> Result<Self, DetectionError> {
        let score = verdict.score();
        if let Verdict::Malicious { name, .. } = &verdict {
            if name.is_empty() {
                return Err(DetectionError::InconsistentVerdict(
                    "Malicious 判决必须给出威胁名（无家族证据请用 Heuristic）",
                ));
            }
        }
        if tier.must_be_reversible() && evidence.is_empty() {
            return Err(DetectionError::InconsistentVerdict(
                "V3/V4 动作必须至少携带一条人可读证据",
            ));
        }
        if tier.must_be_reversible() && matches!(verdict, Verdict::Benign) {
            return Err(DetectionError::InconsistentVerdict(
                "良性判决不得进入阻断档",
            ));
        }
        Ok(Self {
            seq,
            ts_ms,
            score,
            tier,
            layer,
            verdict,
            file: None,
            evidence,
            attck: Vec::new(),
            actionability: if layer == Layer::Cloud { 3 } else { 2 },
            reversible: true,
            needs_review: false,
            content,
        })
    }

    pub fn with_file(mut self, file: FileRef) -> Self {
        self.file = Some(file);
        self
    }

    pub fn with_review(mut self, v: bool) -> Self {
        self.needs_review = v;
        self
    }

    pub fn with_attck(mut self, refs: Vec<TechRef>) -> Self {
        self.attck = refs;
        self
    }

    pub fn set_actionability(mut self, v: u8) -> Self {
        self.actionability = v.min(4);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_evidence() -> Vec<Evidence> {
        vec![Evidence::new(EvidenceKind::HashMatch {
            source: "s1".into(),
        })]
    }

    #[test]
    fn content_version_round_trip() {
        let cv = ContentVersion::new(4, 18, 25050);
        assert_eq!(cv.to_string(), "4.18.25050");
        assert_eq!("4.18.25050".parse::<ContentVersion>().unwrap(), cv);
        assert!("4.18".parse::<ContentVersion>().is_err());
        assert!("a.b.c".parse::<ContentVersion>().is_err());
    }

    #[test]
    fn tech_id_shape_rules() {
        for good in ["T1055", "T1055.002", "AML.T0051", "T1490"] {
            assert!(is_tech_id(good), "{good} should be valid");
        }
        for bad in [
            "", "T105", "T10555", "1055", "T1055.", "T1055.02", "AML.T005",
        ] {
            assert!(!is_tech_id(bad), "{bad:?} should be invalid");
        }
        assert!(TechRef::parse(Matrix::Enterprise, "T1055.002").is_ok());
        assert!(TechRef::parse(Matrix::Atlas, "AML.T0051").is_ok());
        // ID 形态必须与矩阵匹配
        assert!(TechRef::parse(Matrix::Atlas, "T1055").is_err());
        assert!(TechRef::parse(Matrix::Enterprise, "AML.T0051").is_err());
    }

    #[test]
    fn malicious_requires_name() {
        let v = Verdict::Malicious {
            score: Score::from_permille(900),
            name: String::new(),
        };
        let err = Detection::new(
            1,
            0,
            v,
            Layer::Signature,
            ActionTier::Block,
            dummy_evidence(),
            ContentVersion::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DetectionError::InconsistentVerdict(_)));
    }

    #[test]
    fn blocking_without_evidence_is_rejected() {
        let v = Verdict::Suspicious(Score::from_permille(800));
        let err = Detection::new(
            1,
            0,
            v,
            Layer::Behavior,
            ActionTier::Block,
            Vec::new(),
            ContentVersion::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DetectionError::InconsistentVerdict(_)));
    }

    #[test]
    fn benign_cannot_block() {
        let err = Detection::new(
            1,
            0,
            Verdict::Benign,
            Layer::AllowList,
            ActionTier::Block,
            dummy_evidence(),
            ContentVersion::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DetectionError::InconsistentVerdict(_)));
    }

    #[test]
    fn well_formed_detection_builds() {
        let v = Verdict::Malicious {
            score: Score::from_permille(950),
            name: "Ransom:Win32/Test.A".into(),
        };
        let d = Detection::new(
            7,
            1_700_000_000_000,
            v.clone(),
            Layer::Fusion,
            ActionTier::Block,
            dummy_evidence(),
            ContentVersion::new(1, 1, 1),
        )
        .unwrap()
        .with_attck(vec![TechRef::parse(Matrix::Enterprise, "T1486").unwrap()])
        .set_actionability(6);
        assert_eq!(d.score.value(), 950);
        assert_eq!(d.actionability, 4);
        assert_eq!(d.attck.len(), 1);
    }
}
