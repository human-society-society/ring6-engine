//! 端侧可学习量（§7.11）：**用户许可记忆**（②，本文件 + [`persist`]）与
//! **本机流行度/年龄**（①，[`prevalence`]）。
//!
//! # 两块是反方向的，所以合成顺序必须只有一个实现
//!
//! ② 是**放松**方向：人点一次，本机以后对同一件事少问一次，它的落点只能是 `Record`（V1）。
//! ① 是**收紧**方向：一份"从没见过、又落在下载/可移动介质/临时目录"的内容值得**多问一次**，
//! 它的落点只能是 `Prompt`（V2）。
//!
//! 两者的**定义域不相交**（② 只改 `Prompt`，① 只改 `Allow / Record`），但这不等于
//! "一次判决只会被改一遍"：① 把 `Allow` 抬成 `Prompt` 之后，② 就看到了一个 `Prompt`。
//! 所以顺序写成 [`adapt`] 这一个函数而不是两处 `match` —— **先抬后落**，于是
//! ② 总是最后一步：**用户那一次点击永远压得过计数器**。顺序写反的那天，会出现
//! "计数器把用户明确点过的许可顶回去"这种事，而账上两行都写得头头是道。
//! [`adapt`] 的地板同时保证：除 ② 那一级 `V2 → V1` 之外，处置不会低于判决自己那一档。
//!
//! # 这块东西天生是危险的，所以它的 API 形状本身就是防线
//!
//! 四类可学习量里只有它是**放松方向**：人点一次"允许并记住"，本机以后对同一件事少问一次。
//! §7.11.1 把投毒路径写得很具体 —— 先小规模触发弹窗骗到许可，再放大。所以这里不接受
//! "代码里小心一点"的写法，而是把三件事各自做成类型：
//!
//! 1. **没有"放行"这个返回值**。`Effect` 只有 `Nothing / StepDown / Review / Overridden` 四个变体，
//!    想返回 V0 就没有那个值可返回。唯一合法的降档是 `Prompt → Record`（V2 询问 → V1 记录），
//!    而 `Block / Contain` 一律只能 `Review`（转人工复核）—— 这就是 I13 的落点：
//!    端侧自适应不得放松任何 V3/V4 判决。
//! 2. **确证类依据一票否决，而且两侧都判**：授予时（`prepare_grant` 直接拒）与每次查阅时
//!    （`consult` 返回 `Overridden`）。查阅那一次不是重复 —— 许可之后的第二天云端说这是
//!    ZeuS，那条许可必须**当场**不再压制，而"当场"就是这一次 `consult`。只判授予侧等于
//!    "放行过一次就永久免疫"，那正是投毒路径要的东西。
//! 3. **可审计、可撤销、可整体关掉**（I13 的"有界、可导出、可关"）。授予与撤销都走账本收据
//!    （`prepare_* → 真账本 append → apply`），所以【状态改了而账上查无此事】在类型上走不通
//!    （与 M3-4 同一纪律）。
//!
//! # 为什么蜜标命中也在否决名单里
//!
//! §6.6.2 要求"诱捕命中不允许一键加白"。M3-3 那一轮这句话是**空对空**的（许可记忆只有类型占位、
//! 全仓没有产出点），本轮把它做实：诱捕命中带的是 `EvidenceKind::DeceptionHit`，那是个**变体**
//! 而不是 `Anomaly{code:"canary.…"}` 那种字符串 —— 按字符串前缀判定的禁令会被任何一次改名静默
//! 解除，按变体判定的禁令会随枚举一起编译（`veto_label` 里没有 `_ =>` 分支，新增证据类型时编译
//! 失败就是这条隔离的守卫）。
//!
//! # 时间一律由调用方注入
//!
//! 与账本、预警台账同一口径：本模块不读时钟（不出现 `SystemTime` / `Instant`），也不碰文件系统。
//! "第 30 天仍在有效期内、第 31 天失效"这种边界必须能用同一个输入重放出同一个结果。
//!
//! # 记录里不许出现路径
//!
//! §7.11.2 的隐私线写的是"导出前必须脱敏"。这里做得更硬一点：许可记录**结构上就没有**路径字段 ——
//! 作用域是 `内容 sha256 / 签名主体 / 产品标签` 三种键之一（见 `Scope`），于是"许可记忆过几年
//! 变成一份本机路径清单"这件事不是靠约定避免的，是靠字段不存在避免的。

#![forbid(unsafe_code)]

pub mod persist;
pub mod prevalence;

use r6_evidence::{Action, Entry, Sealed};
use r6_hash::sha256;
use r6_types::detection::EvidenceKind;
use r6_types::json::JsonValue;
use r6_types::verdict::ActionTier;

/// 许可条目上限。超限说明有人在把许可记忆当白名单库用 —— 那是 §7.11 之外的东西
/// （内容通道才是规则库的归宿，I1）。
pub const MAX_GRANTS: usize = 1024;

/// 两个常数必须是这个方向，否则下面所有的界都是空的 —— 搬到编译期，不靠测试记得跑。
const _: () = assert!(MIN_TTL_MS < MAX_TTL_MS && MIN_TTL_MS > 0);

/// 一条许可的最长寿命。§7.11 没给数，这里给一个并写死：一次"允许并记住"保护的是**当时那个
/// 版本的东西** —— 签名主体会被盗用、产品标签会被复用、内容会被替换。一年后重新问一次，
/// 成本是一个弹窗；不重问的成本是一条永久有效的绕过。
pub const MAX_TTL_MS: i64 = 365 * 24 * 3600 * 1000;

/// 最短寿命：**"记住 30 秒"不是许可，是给这一次动作披一件"用户同意过"的外衣。**
/// 拒绝它，是因为报表里 `记住` 与 `这一次` 必须是两件事。
pub const MIN_TTL_MS: i64 = 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptError {
    /// 必填字段为空/全空白
    EmptyField(&'static str),
    /// 作用域需要的键不存在（例如 `Scope::Signer` 但没有签名主体）
    ScopeWithoutKey(Scope),
    /// 键的形状不对：`Exact` 要 64 位十六进制
    BadKey {
        scope: Scope,
        value: String,
    },
    TooManyGrants {
        limit: usize,
        actual: usize,
    },
    DuplicateId(String),
    UnknownId(String),
    /// 流行度存储里没有这份内容的观测。**不是** `UnknownId`：那个说的是许可 id，处置是"去查许可"；
    /// 这个说的是内容摘要，处置是"先 observe 这一次，再来问它新不新"。两种说法混用一个变体，
    /// 一线就会拿着"没有 id=…"去翻许可列表，而问题根本不在许可上。
    NoObservation(String),
    /// 观测键不是 64 位十六进制的 sha256。**不是** `BadKey`：那个说的是许可作用域的键
    /// （还可以是签名主体、产品标签），这里的键只能是内容摘要，根本没有"作用域"这回事。
    BadSha(String),
    /// 自由文本字段的形状像路径。§7.11.2 的隐私线原话是"导出前必须脱敏"，这里改成**收进来就拒**：
    /// 靠"记得脱敏"维持的规矩，会在第一次有人忘记的那一行失效，而事后看不出少脱了什么。
    PathShapedField(&'static str),
    /// 观测已到上限且**没有一条够格淘汰**（都在 `EVICT_AFTER_MS` 内，或命中都 >1）。
    /// 拒绝新增，而不是悄悄挤掉一条有用的 —— 挤掉谁必须是一个说得出名字、进得了账的决定。
    StoreFull {
        limit: usize,
        actual: usize,
    },
    /// 寿命不在 `MIN_TTL_MS..=MAX_TTL_MS` 内。**不是** `ClockParadox`：那是先后顺序错，
    /// 这是长度不合 —— 处置动作不同（一个改时间戳，一个改到期策略）。
    TtlOutOfRange {
        ttl_ms: i64,
    },
    /// 到期时刻不晚于授予时刻
    ClockParadox {
        granted_at_ms: i64,
        expires_at_ms: i64,
    },
    /// 授予被确证类依据否决。`kinds` 是哪几类 —— 这句话必须说得出名字，
    /// 否则一线的观感是"用户明明点过允许，产品为什么不干活"。
    Vetoed {
        kinds: Vec<&'static str>,
    },
    /// 收据与待提交的那笔对不上
    BadReceipt {
        id: String,
        why: String,
    },
    /// 开关本来就是那个状态。**不是**静默成功：一次什么都没改的"变更"多占一行账，
    /// 会让"这个开关被动过几次"这个数变成噪音。
    NoChange {
        enabled: bool,
    },
    /// 已经撤销过的许可不得二次撤销（二次撤销会把第一次的留痕覆盖成"从没发生过"的形态）
    AlreadyRevoked(String),
    /// 许可整体关闭时不允许写新许可（否则"关掉"是假的：写进去的条目下次打开就生效）
    Disabled,
    /// 落盘格式不合本模块写出的形态
    Malformed {
        line: usize,
        why: String,
    },
}

impl std::error::Error for AdaptError {}

impl std::fmt::Display for AdaptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdaptError::EmptyField(name) => write!(f, "{name} 不能为空"),
            AdaptError::ScopeWithoutKey(s) => write!(
                f,
                "作用域 {} 需要对应的键（内容摘要／签名主体／产品标签），而现在一个都没有",
                s.tag()
            ),
            AdaptError::BadKey { scope, value } => write!(
                f,
                "作用域 {} 的键 {:?} 形状不对：精确内容许可要 64 位十六进制的 sha256",
                scope.tag(),
                value
            ),
            AdaptError::TooManyGrants { limit, actual } => write!(
                f,
                "许可条目已达上限 {limit}（现有 {actual}）—— 许可记忆不是白名单库，超限说明用法错了"
            ),
            AdaptError::DuplicateId(id) => write!(f, "已存在同 id 的许可 {id}：要改就撤销再新建"),
            AdaptError::UnknownId(id) => write!(f, "没有 id={id} 的许可（不会顺手建一条出来）"),
            AdaptError::NoObservation(sha) => write!(
                f,
                "流行度存储里没有 {sha} 的观测：先 observe 这一次，再来问它新不新"
            ),
            AdaptError::BadSha(value) => write!(
                f,
                "观测键 {value:?} 不是 64 位十六进制的 sha256：流行度按内容计数，键只能是内容摘要"
            ),
            AdaptError::PathShapedField(name) => write!(
                f,
                "字段 {name} 的形状像路径（含反斜杠或正斜杠）：本模块的结构里没有路径这一项，签名主体只能是主体名"
            ),
            AdaptError::StoreFull { limit, actual } => write!(
                f,
                "观测已达上限 {limit}（现有 {actual}）且没有一条够格淘汰 —— 拒绝新增，不挤掉旧数据"
            ),
            AdaptError::TtlOutOfRange { ttl_ms } => write!(
                f,
                "寿命 {ttl_ms} ms 不在 {MIN_TTL_MS}..={MAX_TTL_MS} 内：太短的不是许可，是伪装成许可的一次性放行"
            ),
            AdaptError::ClockParadox {
                granted_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "expires_at_ms={expires_at_ms} 不晚于 granted_at_ms={granted_at_ms}：这条许可一出生就已过期"
            ),
            AdaptError::Vetoed { kinds } => write!(
                f,
                "拒绝记录这条许可：本次判决里有**确证类**依据 {} —— §7.11② 禁止对云已判恶意／沙箱确证／诱捕命中的东西自动加白",
                kinds.join("、")
            ),
            AdaptError::BadReceipt { id, why } => {
                write!(f, "许可 {id} 的账本收据不可用：{why}")
            }
            AdaptError::AlreadyRevoked(id) => write!(
                f,
                "许可 {id} 已经撤销过了；撤销记录不可覆盖（要恢复就新开一条，保留这条为什么被撤）"
            ),
            AdaptError::NoChange { enabled } => write!(
                f,
                "许可记忆已经是{}状态，这次什么都没改（不写这一行账）",
                if *enabled { "开启" } else { "关闭" }
            ),
            AdaptError::Disabled => write!(
                f,
                "这一类端侧自适应已整体关闭（I13 的【可关】）：关闭状态下不接受任何新的写入 ——
                 否则偷偷记下的那些会在重新打开的那一刻立刻生效，那【关】就不是关"
            ),
            AdaptError::Malformed { line, why } => write!(
                f,
                "第 {line} 行不是本模块写出的形态：{why} —— 端侧台账只认自己写出的字节"
            ),
        }
    }
}

/// 许可的作用域分级（§7.11② 的"带范围分级"）。**每一级都对应一个键，宽度是可说的**：
/// `Exact` 一个内容，`Signer` 一个签名主体下的所有二进制，`Product` 一个产品标签下的所有条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// 只覆盖这一份内容（sha256 精确匹配）
    Exact,
    /// 覆盖同一 Authenticode 签名主体
    Signer,
    /// 覆盖同一产品标签（调用方给的家族/产品名，不是路径）
    Product,
}

impl Scope {
    pub fn tag(self) -> &'static str {
        match self {
            Scope::Exact => "exact",
            Scope::Signer => "signer",
            Scope::Product => "product",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "exact" => Scope::Exact,
            "signer" => Scope::Signer,
            "product" => Scope::Product,
            _ => return None,
        })
    }

    /// 这一级有多宽。**报表必须带上它**：三条并排印成"许可 3 条"会把"只放过这一个文件"与
    /// "放过某个厂商的全部二进制"说成同一件事，而后者的投毒面大三个量级。
    pub fn breadth(self) -> &'static str {
        match self {
            Scope::Exact => "这一份内容",
            Scope::Signer => "该签名主体的所有二进制",
            Scope::Product => "该产品标签下的所有条目",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub scope: Scope,
    /// `Exact` 时是内容 sha256；`Signer` 时是签名主体名；`Product` 时是产品标签。
    pub key: String,
    pub granted_at_ms: i64,
    pub expires_at_ms: i64,
    /// 授予当时是哪一档。**记下来**是为了"当初为什么放行"能被审，也为了导出后能重放。
    pub tier_at_grant: ActionTier,
    /// 授予当时判决携带的证据标签（排序去重后写入 —— 键序即规范化字节）。
    pub kinds_at_grant: Vec<&'static str>,
    pub by: String,
    /// 生效那笔的账本行号。撤销那笔记的是**同一个**号，两条因此互相指得回。
    pub ledger_seq: Option<u64>,
    pub status: GrantStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantStatus {
    Active,
    Revoked {
        at_ms: i64,
        by: String,
        ledger_seq: Option<u64>,
    },
}

impl Grant {
    pub fn expired_at(&self, now_ms: i64) -> bool {
        now_ms >= self.expires_at_ms
    }

    pub fn live(&self, now_ms: i64) -> bool {
        matches!(self.status, GrantStatus::Active) && !self.expired_at(now_ms)
    }

    fn covers(&self, q: &Query<'_>) -> bool {
        match self.scope {
            Scope::Exact => q.sha256 == self.key,
            // 没有对应键的查询**不匹配任何**作用域许可：把 None 当成"匹配全部"会一次放行整类。
            Scope::Signer => q.signer == Some(self.key.as_str()),
            Scope::Product => q.label == Some(self.key.as_str()),
        }
    }
}

/// 查阅时给的事实。刻意是**引用**而不是所有权：consult 是每次判决都要走的热路径。
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub sha256: &'a str,
    pub signer: Option<&'a str>,
    pub label: Option<&'a str>,
}

/// 许可记忆对一次判决的全部影响空间。**没有 `Release` 这个变体**，这是本模块最重要的一行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// 没有任何许可适用（含"整体关闭"与"全部过期/已撤销"）
    Nothing,
    /// 唯一合法的降档：V2 询问 → V1 记录。打扰降低，判决与证据一个字不动。
    /// 带 `id` 与另外两个变体对齐 —— 否则账上能答出【哪条许可拦下了用户的放行】
    /// 却答不出【哪条许可让用户少挨了一次弹窗】，而后者恰恰是被投诉的那一个。
    StepDown {
        id: String,
        from: ActionTier,
        to: ActionTier,
    },
    /// V3/V4 上有许可 ⇒ 转人工复核。**不是放行**：调用方必须把它呈现为"仍需人判"。
    Review { id: String },
    /// 有许可，但本次判决带确证类依据 ⇒ 许可当场不生效。
    /// 这条必须原样说给对方听：不说，一线的结论就是"产品无视用户"。
    Overridden {
        id: String,
        kinds: Vec<&'static str>,
    },
}

impl Effect {
    pub fn describes_itself(&self) -> String {
        match self {
            Effect::Nothing => "无许可适用".to_string(),
            Effect::StepDown { id, from, to } => {
                format!("许可 {id} 生效方式=降打扰：{from} → {to}（判决与证据不变）")
            }
            Effect::Review { id } => {
                format!("许可 {id} 不放松 V3/V4：处置照原判，只留下一行【仍需人判】的记录")
            }
            Effect::Overridden { id, kinds } => {
                format!("许可 {id} 被确证类依据否决：{}", kinds.join("、"))
            }
        }
    }
}

/// 把"许可今天确实改变了这台机器的行为"写成一行账。
///
/// **`Nothing` 没有行**：一次什么都没改变的查阅不是一件事，给它写行会把
/// 【许可改写过行为几次】这个数变成扫描次数。主键用的是**被判决那份内容**的 sha256
/// （不是许可 id —— 查账的人手里先有的是文件哈希），许可 id 放进 `detail`。
/// 键序固定：`id`、`effect`、`tier`、按类别补的字段、`by`。
pub fn apply_entry(
    effect: &Effect,
    file_sha: impl Into<String>,
    tier_at_consult: ActionTier,
    now_ms: i64,
    by: impl Into<String>,
) -> Option<Entry> {
    let by = by.into();
    let (id, tag, extra): (&str, &'static str, Vec<(&str, JsonValue)>) = match effect {
        Effect::Nothing => return None,
        Effect::StepDown { id, from, to } => (
            id,
            "step-down",
            vec![
                ("from", JsonValue::str(from.tag())),
                ("to", JsonValue::str(to.tag())),
            ],
        ),
        // Review 不写"放行了没有"这种字段：这个类型里根本没有那个值，
        // 写一个恒为 false 的布尔反而像是"哪天可以改成 true"的接口。
        Effect::Review { id } => (id, "review", vec![]),
        Effect::Overridden { id, kinds } => (
            id,
            "overridden",
            vec![(
                "kinds",
                JsonValue::Array(kinds.iter().map(|k| JsonValue::str(*k)).collect()),
            )],
        ),
    };
    let mut pairs = vec![
        ("id", JsonValue::str(id.to_string())),
        ("effect", JsonValue::str(tag)),
        ("tier", JsonValue::str(tier_at_consult.tag())),
    ];
    pairs.extend(extra);
    pairs.push(("by", JsonValue::str(by.clone())));
    Some(
        Entry::new(
            Action::ConsentApply,
            now_ms,
            file_sha.into(),
            JsonValue::obj(pairs),
        )
        .by(by),
    )
}

/// 两个可学习量在一次处置上的**合成结果**。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// 判决自己那一档（地板，任何端侧统计量都不许把处置压到它之下，
    /// 唯一被赦免的是 ② 的那一级 `V2 → V1`）。
    pub verdict_tier: ActionTier,
    /// 最终处置档位。
    pub tier: ActionTier,
    /// ①（流行度）这次抬没抬 —— 抬了才有一行 `prevalence-escalate`。
    pub raised: bool,
    /// ② 实际被查阅时那一档 = ① 抬完之后的档位。**记进账本的就是这个数**：
    /// 查账的人据此才知道"用户那次点击做的是【V2 别问了】这个决定"，而不是【V0 放过】。
    pub consulted: ActionTier,
    /// ②（许可）这次 consult 的结果 —— 它的落点决定要不要写 `consent-apply`。
    pub consent: Effect,
}

/// 把 ① 与 ② 合成成一次处置，**顺序只在这里定一次**。
///
/// 为什么需要这个函数而不是让调用方自己写两个 `match`：这两块东西的方向相反，
/// 先后顺序写反就会出现"计数器把用户明确点过的许可顶回去"这种事 —— 而账上两行都写得
/// 头头是道，查账的人只看得到【流行度抬过一次】和【许可降过一次】，看不出它们抢的是同一档。
///
/// 定下来的顺序是 **先抬后落**：
/// 1. ① 只看**判决那一档**（`Allow / Record`），抬到 `Prompt`；
/// 2. ② 在**抬完之后那一档**上查阅，所以用户能对一次"本来就是计数器建议的弹窗"说"别再问了"；
/// 3. 于是**人的那一次点击永远是最后一步**，而 ① 永远不可能推翻它。
///
/// 地板写在这里而不是写在散文里：`V3/V4` 既不在 ① 的定义域也不在 ② 的落点里
/// （见 [`prevalence::Pressure`] 与 [`Effect`]），所以它们只可能原样传出 —— 这就是 I13。
pub fn adapt(
    consent: &Memory,
    pressure: &prevalence::Pressure,
    query: &Query,
    kinds: &[EvidenceKind],
    tier0: ActionTier,
    now_ms: i64,
) -> Outcome {
    let raised_tier = pressure.applied(tier0);
    let eff = consent.consult(query, raised_tier, kinds, now_ms);
    let tier = match &eff {
        Effect::StepDown { to, .. } => *to,
        // Review / Overridden / Nothing：档位一个字不动
        _ => raised_tier,
    };
    Outcome {
        verdict_tier: tier0,
        tier,
        raised: raised_tier != tier0,
        consulted: raised_tier,
        consent: eff,
    }
}

/// 哪一类依据**否决**许可。返回 `Some(标签)` 就是确证类。
///
/// **这里没有 `_ =>` 分支。**新增一个 `EvidenceKind` 变体时这个函数编译失败，逼作者回答
/// "这一类能不能被用户的一次点击压掉" —— 有 `_ => None` 的那天，这条隔离就变成默认放行。
///
/// 名单来自 §7.11② 的两句"明确禁止"（云已判恶意、沙箱确证）+ §6.6.2 的"诱捕命中不得一键加白"
/// + 精确哈希命中（那是"已知这份内容"，不是"这份内容像恶意"）。
///
/// 反过来说明不否决的那几类：`Literal`、`StructAnchor`、`FeatureMatch`、`RuleHit`、
/// `GeneticMatch`、`ModelFeatures`、`ContainerMember`、`Anomaly` 都是**内容通道**的结论，
/// 许可记忆的本职正是"这类命中在本机不再弹窗"；而且它们到不了 V3 之外
/// —— 真正的 V3/V4 在这里只会得到 `Review`。
pub fn veto_label(kind: &EvidenceKind) -> Option<&'static str> {
    match kind {
        EvidenceKind::HashMatch { .. } => Some("hash-match"),
        EvidenceKind::CloudEntry { .. } => Some("cloud-entry"),
        EvidenceKind::BehaviorTrace { .. } => Some("behavior-trace"),
        EvidenceKind::EmulatedAnchor { .. } => Some("emulated-anchor"),
        EvidenceKind::DeceptionHit { .. } => Some("deception-hit"),
        // 过了 §4.6 三关的模型确证与另外五类同权：**不得被端侧放松**。
        // 它必须单独列在这里而不是并进下面那组 `None` —— 否则"模型够格当确证"这件事
        // 反而成了唯一可以被 consent/prevalence 压下去的确证来源，正好把 §4.6 的意义抵消掉。
        EvidenceKind::ModelDefinitive { .. } => Some("model-definitive"),
        EvidenceKind::Literal { .. }
        | EvidenceKind::StructAnchor { .. }
        | EvidenceKind::FeatureMatch { .. }
        | EvidenceKind::ContainerMember { .. }
        | EvidenceKind::RuleHit { .. }
        | EvidenceKind::GeneticMatch { .. }
        | EvidenceKind::ModelFeatures { .. }
        | EvidenceKind::Anomaly { .. }
        | EvidenceKind::UserConsent { .. } => None,
    }
}

fn vetoed_kinds(kinds: &[EvidenceKind]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = kinds.iter().filter_map(veto_label).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// 证据标签全集（含非确证类），只为把"当时看到了什么"写进账。排序后写入：
/// 键序即规范化字节，同一份判决必须重放出同一行。
fn kind_labels(kinds: &[EvidenceKind]) -> Vec<&'static str> {
    let mut labels = kinds
        .iter()
        .map(|k| veto_label(k).unwrap_or(class_of(k)))
        .collect::<Vec<_>>();
    labels.sort_unstable();
    labels.dedup();
    labels
}

fn class_of(kind: &EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Literal { .. } => "literal",
        EvidenceKind::StructAnchor { .. } => "struct-anchor",
        EvidenceKind::FeatureMatch { .. } => "feature-match",
        EvidenceKind::ContainerMember { .. } => "container-member",
        EvidenceKind::RuleHit { .. } => "rule-hit",
        EvidenceKind::GeneticMatch { .. } => "genetic-match",
        EvidenceKind::ModelFeatures { .. } => "model-features",
        EvidenceKind::ModelDefinitive { .. } => "model-definitive",
        EvidenceKind::Anomaly { .. } => "anomaly",
        EvidenceKind::UserConsent { .. } => "user-consent",
        EvidenceKind::HashMatch { .. }
        | EvidenceKind::CloudEntry { .. }
        | EvidenceKind::BehaviorTrace { .. }
        | EvidenceKind::EmulatedAnchor { .. }
        | EvidenceKind::DeceptionHit { .. } => "confirmed",
    }
}

/// 授予当时那次判决的样子。**档位与依据必须成对传**：分开传就会写出
/// "档位记的是 V2、依据是另一次判决"这种在账上看不出矛盾的组 -- 而报表审的正是这个组合。
#[derive(Debug, Clone, Copy)]
pub struct AtGrant<'a> {
    pub tier: ActionTier,
    pub kinds: &'a [EvidenceKind],
}

/// 授予时刻与到期时刻成对出现才有意义：寿命（`ttl`）与"一出生就已过期"这两条判据
/// 看的都只是这一对，散着传等于把两条判据的输入拆成两个来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub granted_at_ms: i64,
    pub expires_at_ms: i64,
}

impl Span {
    pub fn new(granted_at_ms: i64, expires_at_ms: i64) -> Self {
        Self {
            granted_at_ms,
            expires_at_ms,
        }
    }
}

#[derive(Debug)]
/// 一笔待提交的授予。`entry` 是给账本的那行，`grant` 是待生效的条目。
pub struct PendingGrant {
    pub entry: Entry,
    pub grant: Grant,
}

#[derive(Debug)]
/// 一次全局开关改动待提交的那笔。开关也要收据：**账上查无此事的开关改动不算发生过**，
/// 而 C 环查账时最想问的就是"这个整类能力是谁在什么时候动的"。
pub struct PendingConfig {
    pub entry: Entry,
    pub enabled: bool,
}

#[derive(Debug)]
pub struct PendingRevoke {
    pub entry: Entry,
    pub id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory {
    grants: Vec<Grant>,
    enabled: bool,
}

/// 度量。全部是**计数**，没有百分比 —— 许可记忆没有"命中率"这种分母可说的东西。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub enabled: bool,
    pub total: usize,
    pub active: usize,
    pub revoked: usize,
    /// 状态还是 Active 但已过期的条数。它们不参与任何压制，但**仍在账上**：
    /// "过期"不是一次动作，没有留痕可写。
    pub lapsed: usize,
    pub exact: usize,
    pub signer: usize,
    pub product: usize,
}

/// 许可记录的主键（账本 subject）。与 M3-4 同一口径：账本要 64 位十六进制的内容主键，
/// 人写的 `C-01` 不是摘要形态，所以对它取 sha256 当主键，**原样 id 放进 detail**。
pub fn subject_of(id: &str) -> String {
    sha256(id.as_bytes()).hex()
}

/// 收据核验的**唯一实现**：动作对、主键是那个 id 的摘要、行哈希是十六进制 64 位。
///
/// 两块可学习量（[`Memory`] 与 [`prevalence::Store`]）共用这一条纪律，所以共用这一个函数 ——
/// 各抄一遍的下场是两边慢慢漂移，最后"许可必须先落账"和"画像重置必须先落账"变成两件事，
/// 而账本查询者看不出区别。
pub(crate) fn check_receipt(id: &str, want: Action, sealed: &Sealed) -> Result<(), AdaptError> {
    if sealed.entry.action != want {
        return Err(AdaptError::BadReceipt {
            id: id.to_string(),
            why: format!("收据的动作是 {:?}，不是 {:?}", sealed.entry.action, want),
        });
    }
    if sealed.entry.subject != subject_of(id) {
        return Err(AdaptError::BadReceipt {
            id: id.to_string(),
            why: "收据的主键不是这条记录 id 的摘要".to_string(),
        });
    }
    if !r6_evidence::is_hex64(&sealed.hash) {
        return Err(AdaptError::BadReceipt {
            id: id.to_string(),
            why: "收据没有合法的行哈希（那说明它不是从账本里出来的）".to_string(),
        });
    }
    Ok(())
}

impl Memory {
    pub fn new() -> Self {
        Self {
            grants: Vec::new(),
            enabled: true,
        }
    }

    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// 整体开关（I13 的"可关"）。关掉之后：`consult` 一律 `Nothing`，`prepare_grant` 直接拒 ——
    /// 否则"关"是假的：写进去的条目下次打开就生效。
    pub fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
    }

    pub fn get(&self, id: &str) -> Option<&Grant> {
        self.grants.iter().find(|g| g.id == id)
    }

    /// 校验 + 造账本行，**不改任何状态**。拒绝都发生在这里，也就是发生在账本写入之前。
    pub fn prepare_grant(
        &self,
        id: impl Into<String>,
        scope: Scope,
        key: impl Into<String>,
        at: AtGrant<'_>,
        span: Span,
        by: impl Into<String>,
    ) -> Result<PendingGrant, AdaptError> {
        if !self.enabled {
            return Err(AdaptError::Disabled);
        }
        let id = id.into();
        let key = key.into();
        let by = by.into();
        let AtGrant { tier, kinds } = at;
        let Span {
            granted_at_ms,
            expires_at_ms,
        } = span;
        for (name, v) in [("id", &id), ("key", &key), ("by", &by)] {
            if v.trim().is_empty() {
                return Err(AdaptError::EmptyField(name));
            }
        }
        match scope {
            Scope::Signer | Scope::Product => {}
            Scope::Exact => {
                if !r6_evidence::is_hex64(&key) {
                    return Err(AdaptError::BadKey { scope, value: key });
                }
            }
        }
        if self.grants.len() >= MAX_GRANTS {
            return Err(AdaptError::TooManyGrants {
                limit: MAX_GRANTS,
                actual: self.grants.len(),
            });
        }
        if self.grants.iter().any(|g| g.id == id) {
            return Err(AdaptError::DuplicateId(id));
        }
        if expires_at_ms <= granted_at_ms {
            return Err(AdaptError::ClockParadox {
                granted_at_ms,
                expires_at_ms,
            });
        }
        let ttl = expires_at_ms.saturating_sub(granted_at_ms);
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl) {
            return Err(AdaptError::TtlOutOfRange { ttl_ms: ttl });
        }
        // 确证类一票否决：这是授予侧那一次。查阅侧还有第二次，两者不是重复（见模块头）。
        let veto = vetoed_kinds(kinds);
        if !veto.is_empty() {
            return Err(AdaptError::Vetoed { kinds: veto });
        }
        let kinds_label = kind_labels(kinds);
        let grant = Grant {
            id: id.clone(),
            scope,
            key: key.clone(),
            granted_at_ms,
            expires_at_ms,
            tier_at_grant: tier,
            kinds_at_grant: kinds_label.clone(),
            by: by.clone(),
            ledger_seq: None,
            status: GrantStatus::Active,
        };
        // detail 的键序是规范化的定义的一部分，写死在这里。
        let detail = JsonValue::obj(vec![
            ("id", JsonValue::str(id.clone())),
            ("to", JsonValue::str("granted")),
            ("scope", JsonValue::str(scope.tag())),
            ("key", JsonValue::str(key.clone())),
            ("tier", JsonValue::str(tier.tag())),
            ("granted_at_ms", JsonValue::int(granted_at_ms)),
            ("expires_at_ms", JsonValue::int(expires_at_ms)),
            ("ttl_ms", JsonValue::int(ttl)),
            ("breadth", JsonValue::str(scope.breadth())),
            (
                "kinds",
                JsonValue::Array(kinds_label.iter().map(|s| JsonValue::str(*s)).collect()),
            ),
            ("by", JsonValue::str(by.clone())),
        ]);
        let entry = Entry::new(Action::ConsentGrant, granted_at_ms, subject_of(&id), detail).by(by);
        Ok(PendingGrant { entry, grant })
    }

    /// 收据核对通过才让许可生效。与 M3-4 同四条核对：动作、主键、detail 里的 id、行哈希形状。
    pub fn apply_grant(&mut self, p: &PendingGrant, sealed: &Sealed) -> Result<(), AdaptError> {
        let id = p.grant.id.clone();
        self.check_receipt(&id, Action::ConsentGrant, sealed)?;
        if sealed.entry.detail.opt_str("id") != Some(id.as_str()) {
            return Err(AdaptError::BadReceipt {
                id,
                why: "收据里的 id 与待生效那条不是同一条".to_string(),
            });
        }
        if self.grants.iter().any(|g| g.id == id) {
            return Err(AdaptError::DuplicateId(id));
        }
        let mut grant = p.grant.clone();
        grant.ledger_seq = Some(sealed.seq);
        self.grants.push(grant);
        Ok(())
    }

    /// 造一行开关变更的账（不改状态）。
    pub fn prepare_config(
        &self,
        enabled: bool,
        by: impl Into<String>,
        now_ms: i64,
    ) -> Result<PendingConfig, AdaptError> {
        let by = by.into();
        if by.trim().is_empty() {
            return Err(AdaptError::EmptyField("by"));
        }
        if enabled == self.enabled {
            // 幂等的开关变更不该多占一行账：那会让"改了几次"这个数变成噪音。
            return Err(AdaptError::NoChange { enabled });
        }
        let detail = JsonValue::obj(vec![
            (
                "to",
                JsonValue::str(if enabled { "enabled" } else { "disabled" }),
            ),
            ("enabled", JsonValue::Bool(enabled)),
            ("grants_at_change", JsonValue::int(self.grants.len() as i64)),
            ("by", JsonValue::str(by.clone())),
        ]);
        // 主键：开关变更不针对某一条许可，所以摘要对象是"这一类动作本身"。
        let entry = Entry::new(
            Action::ConsentConfig,
            now_ms,
            subject_of("consent:config"),
            detail,
        )
        .by(by);
        Ok(PendingConfig { entry, enabled })
    }

    pub fn apply_config(&mut self, p: &PendingConfig, sealed: &Sealed) -> Result<(), AdaptError> {
        if sealed.entry.action != Action::ConsentConfig {
            return Err(AdaptError::BadReceipt {
                id: "consent:config".to_string(),
                why: format!("收据的动作是 {:?}", sealed.entry.action),
            });
        }
        if sealed.entry.subject != subject_of("consent:config") {
            return Err(AdaptError::BadReceipt {
                id: "consent:config".to_string(),
                why: "收据的主键不是开关变更那一条".to_string(),
            });
        }
        if !r6_evidence::is_hex64(&sealed.hash) {
            return Err(AdaptError::BadReceipt {
                id: "consent:config".to_string(),
                why: "收据没有合法的行哈希（那说明它不是从账本里出来的）".to_string(),
            });
        }
        let want = if p.enabled { "enabled" } else { "disabled" };
        if sealed.entry.detail.opt_str("to") != Some(want) {
            return Err(AdaptError::BadReceipt {
                id: "consent:config".to_string(),
                why: "收据里的目标状态与待生效那个不一致".to_string(),
            });
        }
        self.enabled = p.enabled;
        Ok(())
    }

    pub fn prepare_revoke(
        &self,
        id: impl Into<String>,
        by: impl Into<String>,
        now_ms: i64,
    ) -> Result<PendingRevoke, AdaptError> {
        let id = id.into();
        let by = by.into();
        if by.trim().is_empty() {
            return Err(AdaptError::EmptyField("by"));
        }
        let g = self
            .get(&id)
            .ok_or_else(|| AdaptError::UnknownId(id.clone()))?
            .clone();
        if !matches!(g.status, GrantStatus::Active) {
            return Err(AdaptError::AlreadyRevoked(id.clone()));
        }
        let detail = JsonValue::obj(vec![
            ("id", JsonValue::str(id.clone())),
            ("to", JsonValue::str("revoked")),
            ("scope", JsonValue::str(g.scope.tag())),
            ("key", JsonValue::str(g.key.clone())),
            (
                "granted_seq",
                JsonValue::int(g.ledger_seq.unwrap_or(0) as i64),
            ),
            ("expired", JsonValue::Bool(g.expired_at(now_ms))),
            ("by", JsonValue::str(by.clone())),
        ]);
        let entry = Entry::new(Action::ConsentRevoke, now_ms, subject_of(&id), detail).by(by);
        Ok(PendingRevoke { entry, id })
    }

    pub fn apply_revoke(&mut self, p: &PendingRevoke, sealed: &Sealed) -> Result<(), AdaptError> {
        self.check_receipt(&p.id, Action::ConsentRevoke, sealed)?;
        if sealed.entry.detail.opt_str("id") != Some(p.id.as_str()) {
            return Err(AdaptError::BadReceipt {
                id: p.id.clone(),
                why: "收据里的 id 与要撤销的那条不是同一条".to_string(),
            });
        }
        let g = self
            .grants
            .iter_mut()
            .find(|g| g.id == p.id)
            .ok_or_else(|| AdaptError::UnknownId(p.id.clone()))?;
        match &g.status {
            GrantStatus::Active => {
                g.status = GrantStatus::Revoked {
                    at_ms: sealed.entry.ts_ms,
                    by: sealed.entry.actor.clone(),
                    ledger_seq: Some(sealed.seq),
                };
            }
            GrantStatus::Revoked { .. } => return Err(AdaptError::AlreadyRevoked(p.id.clone())),
        }
        Ok(())
    }

    fn check_receipt(&self, id: &str, want: Action, sealed: &Sealed) -> Result<(), AdaptError> {
        check_receipt(id, want, sealed)
    }

    /// 每次判决都走这里。`kinds` 是**本次**判决携带的证据 —— 否决判的是这一次，
    /// 不是授予那一次（否则一次点击永久免疫，正是 §7.11.1 的投毒路径）。
    pub fn consult(
        &self,
        q: &Query,
        tier: ActionTier,
        kinds: &[EvidenceKind],
        now_ms: i64,
    ) -> Effect {
        if !self.enabled {
            return Effect::Nothing;
        }
        let Some(g) = self.grants.iter().find(|g| g.live(now_ms) && g.covers(q)) else {
            return Effect::Nothing;
        };
        let veto = vetoed_kinds(kinds);
        if !veto.is_empty() {
            return Effect::Overridden {
                id: g.id.clone(),
                kinds: veto,
            };
        }
        match tier {
            // 唯一合法的降档。V0/V1 再降就降到"没有记录"，那是删证据，不在许可的权限里。
            ActionTier::Prompt => Effect::StepDown {
                id: g.id.clone(),
                from: ActionTier::Prompt,
                to: ActionTier::Record,
            },
            ActionTier::Block | ActionTier::Contain => Effect::Review { id: g.id.clone() },
            ActionTier::Allow | ActionTier::Record => Effect::Nothing,
        }
    }

    pub fn stats(&self, now_ms: i64) -> Stats {
        let mut s = Stats {
            enabled: self.enabled,
            total: self.grants.len(),
            ..Default::default()
        };
        for g in &self.grants {
            match &g.status {
                GrantStatus::Active if g.expired_at(now_ms) => s.lapsed += 1,
                GrantStatus::Active => s.active += 1,
                GrantStatus::Revoked { .. } => s.revoked += 1,
            }
            match g.scope {
                Scope::Exact => s.exact += 1,
                Scope::Signer => s.signer += 1,
                Scope::Product => s.product += 1,
            }
        }
        s
    }
}

#[cfg(test)]
mod tests;
