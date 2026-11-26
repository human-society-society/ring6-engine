//! 判决值域：`Layer` / `Score` / `Verdict` / `ActionTier`（报告 §7.1、§7.10）。

use std::fmt;

/// 可控依据（攻击者可单方修改的字段、纯靠改名/清零就能刷分的信号）在**任何一层**
/// 能贡献的分数上限，千分制。
///
/// 这个数有三个执行点，必须共用同一个定义：
/// - `r6-pe::signal::fold_score` —— PE 结构信号折叠；
/// - `r6-engine::fuse` —— 跨层融合时 `mutable_only` 贡献的合计上限；
/// - `r6-ml::Model::contributions` —— 推理期特征贡献上限。
///
/// 分开放就会漂；漂了之后"只改可控字段刷不动分"这句承诺只对其中一层成立，
/// 而那句话是要写进判决纪律的，不是性能调参。
pub const MUTABLE_ONLY_CAP: u16 = 60;

/// 检测管线的层，对应报告 §7.1 的 L0–L10。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Layer {
    /// L0 文件识别与容器展开
    Identify,
    /// L1 白名单分级裁决
    AllowList,
    /// L2 特征码与泛化签名
    Signature,
    /// L3 端侧机器学习
    MachineLearning,
    /// L4 脱壳与仿真
    Emulation,
    /// L5 本地动态沙箱
    Sandbox,
    /// L6 行为与启发式关联
    Behavior,
    /// L7 云端轨（第三方 API）
    Cloud,
    /// L8 内存与注入
    Memory,
    /// L9 专项（勒索/引导/驱动/maldoc）
    Specialized,
    /// L10 判决融合
    Fusion,
}

impl Layer {
    pub const fn tag(self) -> &'static str {
        match self {
            Layer::Identify => "L0",
            Layer::AllowList => "L1",
            Layer::Signature => "L2",
            Layer::MachineLearning => "L3",
            Layer::Emulation => "L4",
            Layer::Sandbox => "L5",
            Layer::Behavior => "L6",
            Layer::Cloud => "L7",
            Layer::Memory => "L8",
            Layer::Specialized => "L9",
            Layer::Fusion => "L10",
        }
    }

    /// 该层是否可以被单独 kill switch（I1：内容不在 TCB 内，层也必须可独立关停）。
    pub const fn independently_disableable(self) -> bool {
        !matches!(self, Layer::Identify | Layer::AllowList | Layer::Fusion)
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tag())
    }
}

/// 千分制置信度。用定点整数而非浮点，保证跨版本判决可复现（浮点求和顺序会改变结果，
/// 而 §7.10 的回溯重放要求同一输入永远得到同一分数）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Score(u16);

impl Score {
    pub const MAX: u16 = 1000;

    /// `0..=1000` 之外的值一律拒绝，避免各层把未经归一化的原始分直接塞进融合层。
    pub const fn new(v: u16) -> Option<Self> {
        if v <= Self::MAX {
            Some(Self(v))
        } else {
            None
        }
    }

    pub const fn zero() -> Self {
        Self(0)
    }

    pub const fn certain() -> Self {
        Self(Self::MAX)
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    /// 取两者较大值。融合层用它做"同层多规则"的合并。
    pub const fn max(self, other: Self) -> Self {
        if self.0 >= other.0 {
            self
        } else {
            other
        }
    }

    /// 有界相加：上限 `MAX`，永不溢出。启发式多信号叠加走这条路，
    /// 防止"堆信号"绕过上限。
    pub const fn saturating_add(self, other: Self) -> Self {
        let sum = self.0 as u32 + other.0 as u32;
        if sum > Self::MAX as u32 {
            Self(Self::MAX)
        } else {
            Self(sum as u16)
        }
    }

    pub fn from_permille(v: u16) -> Self {
        Self(v.min(Self::MAX))
    }
}

impl fmt::Debug for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Score({}/1000)", self.0)
    }
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03}", self.0)
    }
}

/// 判决结论。`Malicious` 必须带可命名的威胁，否则只能出 `Suspicious`
/// （报告 §7.7.3：无家族证据不冒充具体家族）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// 已确认良性（白名单/签名信任命中）
    Benign,
    /// 各层都没结论
    Unknown,
    /// 可疑，带分数
    Suspicious(Score),
    /// 恶意，带分数与威胁名
    Malicious { score: Score, name: String },
}

impl Verdict {
    pub fn score(&self) -> Score {
        match self {
            Verdict::Benign | Verdict::Unknown => Score::zero(),
            Verdict::Suspicious(s) | Verdict::Malicious { score: s, .. } => *s,
        }
    }

    pub fn is_malicious(&self) -> bool {
        matches!(self, Verdict::Malicious { .. })
    }
}

/// 五档动作（报告 §7.10）。档位由融合层根据判决 + 证据 + 策略决定，
/// 端侧自适应不得影响 `Block`/`Contain`（不变量 I13）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionTier {
    /// V0 放行（静默）
    Allow,
    /// V1 只记录，不打扰用户
    Record,
    /// V2 询问用户
    Prompt,
    /// V3 阻断 + 建议隔离
    Block,
    /// V4 应急遏制（多轴同时命中才允许进入）
    Contain,
}

impl ActionTier {
    /// 该档动作是否必须可逆（I2）。
    pub const fn must_be_reversible(self) -> bool {
        matches!(self, ActionTier::Block | ActionTier::Contain)
    }

    pub const fn tag(self) -> &'static str {
        match self {
            ActionTier::Allow => "V0",
            ActionTier::Record => "V1",
            ActionTier::Prompt => "V2",
            ActionTier::Block => "V3",
            ActionTier::Contain => "V4",
        }
    }

    /// `tag()` 的**唯一**反函数。写在这里而不是各调用点各写一份 `match`：
    /// 档位字符串是要跨进程持久化的（画像文件、账本行），一份手写映射漂移的症状
    /// 是"读回来的档位与写出去的不是同一个"，而那正好是回溯补正的判据输入。
    pub fn from_tag(s: &str) -> Option<Self> {
        Some(match s {
            "V0" => ActionTier::Allow,
            "V1" => ActionTier::Record,
            "V2" => ActionTier::Prompt,
            "V3" => ActionTier::Block,
            "V4" => ActionTier::Contain,
            _ => return None,
        })
    }
}

impl fmt::Display for ActionTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tag())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_rejects_out_of_range_and_saturates() {
        assert_eq!(Score::new(1001), None);
        assert_eq!(Score::new(1000).unwrap().value(), 1000);
        let a = Score::from_permille(700);
        let b = Score::from_permille(500);
        assert_eq!(a.saturating_add(b).value(), 1000);
        assert_eq!(a.max(b), a);
    }

    #[test]
    fn score_is_deterministic_regardless_of_addition_order() {
        let parts = [100u16, 250, 300, 40];
        let forward = parts.iter().fold(Score::zero(), |acc, p| {
            acc.saturating_add(Score::from_permille(*p))
        });
        let backward = parts.iter().rev().fold(Score::zero(), |acc, p| {
            acc.saturating_add(Score::from_permille(*p))
        });
        assert_eq!(forward, backward);
    }

    #[test]
    fn layer_tag_and_disable_flags() {
        assert_eq!(Layer::MachineLearning.tag(), "L3");
        assert!(!Layer::AllowList.independently_disableable());
        assert!(Layer::Cloud.independently_disableable());
    }

    #[test]
    fn verdict_score_projection() {
        let v = Verdict::Malicious {
            score: Score::from_permille(900),
            name: "Trojan:Win32/Test.A".into(),
        };
        assert_eq!(v.score().value(), 900);
        assert!(v.is_malicious());
        assert_eq!(Verdict::Benign.score(), Score::zero());
    }

    #[test]
    fn blocking_tiers_require_reversibility() {
        assert!(ActionTier::Block.must_be_reversible());
        assert!(!ActionTier::Prompt.must_be_reversible());
        assert!(ActionTier::Contain > ActionTier::Block);
    }
}
