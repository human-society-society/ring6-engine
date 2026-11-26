//! 判决融合（报告 §7.10）—— 全项目**唯一**有权决定动作档的地方。
//!
//! 其它层只产出 [`Contribution`]（分数 + 强度 + 证据 + 归属层），不产出判决。
//! 把"要不要阻断"收敛到这一个函数，§7.10 的四条硬约束才有可测的单点：
//!
//! 1. **精确级**结论（已知恶意哈希、权重 ≥ [`STRONG_LITERAL_WEIGHT`] 的字面串）才够资格进 V3；
//! 2. **概率级**结论（PE 结构启发、ML、弱字面串）单独最高只到 V2（询问），永不单独阻断；
//! 3. 只靠攻击者可改字段（mutable：段名/时间戳/校验和…）撑起来的分数合计封在
//!    [`MUTABLE_ONLY_CAP`]‰ 以下，够不到任何处置 —— 这是"改个段名就刷分/降分"的正面防御；
//! 4. V4（应急遏制）要求**两个不同层**各自给出精确级结论。本地轨自己几乎到不了 V4，
//!    这是刻意的：遏制动作影响面大，必须跨轨（本地 + 云 / 内存 / 行为）同时命中才允许出手。
//!
//! 另外两条从 §8.1 继承的规矩：白名单（S7）只压制弱结论，**不得掩盖精确级**；
//! 精确级结论若拿不出一条人可读证据，宁可降级为 V2 也不阻断（I2、I6）。

#![allow(clippy::module_name_repetitions)]

use std::collections::BTreeMap;

use r6_types::name::Platform;
use r6_types::verdict::{ActionTier, Layer, Score, Verdict, MUTABLE_ONLY_CAP};
use r6_types::{ContentVersion, Detection, Evidence, FileRef, ThreatName};

/// 字面串权重的"精确级"门槛。同时也作阻断档下限，二者必须一致，
/// 否则会出现"精确级结论但因分数不够而落不到 V3"的空档。
///
/// 与 LLR 的对账（`tools/control_audit.py` 可复算，两边常量必须同改）：
/// 权重按 `w = clamp(round(90 * LLR), 0, 600)` 定（`tools/llr.py`），所以
/// `500 ⇔ LLR = 500/90 ≈ 5.56 bit`，`600 ⇔ LLR ≈ 6.67 bit`。
/// 而决策论要求单源证据 `LLR* = log2(C_FP/C_FN) - log2(π/(1-π)) ≈ 17.1 bit`
/// （π=7e-4、C_FP/C_FN=100）才够阻断。**二者相差 11.5 bit ≈ 3000 倍证据不足。**
///
/// 这意味着"单条 Definitive 规则就阻断"是**有意的高召回取舍**，不是数学上成立的
/// 判决：一条 5.56 bit 的证据在决策论上只够"询问档"。要把它改成数学成立的判决
/// （单规则只到 V2、跨层或 ≥3 条独立证据才 V3），非 PE 检出会掉 ~18 个百分点。
/// 这是产品决策，不是这里改一个数字的事；此处只把事实钉进代码，防止未来
/// 把 500 当成"经过数学论证的精确阈值"。
pub const STRONG_LITERAL_WEIGHT: u16 = 500;

/// 结论强度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// 精确匹配：已知恶意哈希、高权重字面串、云轨精确命中。够资格阻断。
    Definitive,
    /// 概率/启发：结构异常、模型输出、弱字面串。只够记录与询问。
    Indicative,
}

/// 一条来自某层的结论。`score` 必须是该层自己已经归一化过的千分制。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contribution {
    pub layer: Layer,
    pub strength: Strength,
    pub score: Score,
    /// 精确级结论必须可命名（§7.7.3：无家族证据只能用 Heuristic 兜底名）。
    pub name: Option<String>,
    pub evidence: Vec<Evidence>,
    /// 该结论是否**完全**建立在攻击者可改字段上。
    pub mutable_only: bool,
    /// 只记录、不参与计分与强度归类（观察期规则用）。
    ///
    /// 和"分数给 0"不是一回事：证据仍会进入 `Detection.evidence`，但它在融合前就被排除，
    /// 因此不可能改变分数、档位、主责层，也不能替别的贡献补上"阻断必须有证据"那一关。
    pub record_only: bool,
    /// **不得作为「共识阻断」的第二层**（2026-11-21 L9 结构层引入）。
    ///
    /// 一条 3 bit 的弱结构观测本身只值 `weight≈120‰`，可 `consensus_block` 只要
    /// `explainable_layers >= 2` 就会放行 V3 —— 于是「多一个可解释层」这件事本身
    /// 被当成 17 bit 的证据：`tools/control_audit.py` 量出 LLR*≈17.1 bit，
    /// 一条 3.06 bit 的观测当决定性第二层在数学上不成立。
    /// 标了这条的贡献**仍进总分、仍进证据表**，只是不参与 `explainable_*` 的计层与累计；
    /// 它因此能把 V0 抬到 V1/V2（记录/询问），但永远不能靠"多一层"制造 V3。
    pub consensus_ineligible: bool,
    /// 这条贡献如果是 ML 模型给的，这里是模型的**原始概率**（千分制，未经校准表压到 400）。
    ///
    /// 为什么需要它：校准贡献被封顶 400‰ 是为了"不让模型单独顶到阻断档"，
    /// 但 400‰ 把"模型 1000‰ 满置信"和"模型 420‰ 勉强过锚点"压成了同一个数。
    /// 高置信阻断路径（`FusePolicy::model_conf_block_min`）必须看原始概率才判得准。
    /// `None` = 这不是模型贡献 / 模型没给分。
    pub model_confidence: Option<u16>,
}

impl Contribution {
    pub fn new(
        layer: Layer,
        strength: Strength,
        score: Score,
        name: Option<String>,
        evidence: Vec<Evidence>,
    ) -> Self {
        Self {
            layer,
            strength,
            score,
            name,
            evidence,
            mutable_only: false,
            record_only: false,
            consensus_ineligible: false,
            model_confidence: None,
        }
    }

    /// 标注"这条不得充当共识阻断的第二层"（L9 弱结构观测专用）。
    pub fn consensus_ineligible(mut self) -> Self {
        self.consensus_ineligible = true;
        self
    }

    /// 标注"这条是模型给的、原始概率 N‰"。
    pub fn with_model_confidence(mut self, permille: u16) -> Self {
        self.model_confidence = Some(permille);
        self
    }

    pub fn mutable_only(mut self) -> Self {
        self.mutable_only = true;
        self
    }

    pub fn record_only(mut self) -> Self {
        self.record_only = true;
        self
    }

    /// 无家族证据时的兜底名。
    pub fn heuristic_name() -> String {
        ThreatName::heuristic(Platform::Win32).to_string()
    }
}

/// 放行向的裁决输入（S1 良性哈希 / S7 白名单）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Admission {
    /// S7 命中的理由；`None` 表示未命中白名单。
    pub allow_reason: Option<String>,
    /// S1 命中"已知良性"哈希。
    pub known_benign: bool,
    /// 发布者签名链可信（`Context::publisher_trust == Trusted`）。
    ///
    /// 它**不**直接放行（签名可信的程序也可能是加壳/被滥用的），但会把
    /// "纯概率级证据的共识阻断"降回询问档 —— 与 `solo_strength` 对单串规则的
    /// 处理是同一条哲学：签名可信时，概率级证据不足以直接剥夺执行权。
    /// 精确级依据（已知恶意哈希 / 强字面串）不受影响。
    pub trusted_publisher: bool,
}

impl Admission {
    pub fn is_admitted(&self) -> bool {
        self.allow_reason.is_some() || self.known_benign
    }
}

/// 融合阈值。全部是千分制，且**必须**满足 `record_min < prompt_min <= block_min`
/// （[`FusePolicy::check`] 会拒绝不满足的配置，避免把阈值配反后静默失效）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FusePolicy {
    pub record_min: u16,
    pub prompt_min: u16,
    /// 精确级结论进入 V3 的分数下限。
    pub block_min: u16,
    /// V4 的分数下限（另需两个不同层的精确级结论）。
    pub contain_min: u16,
    /// **共识阻断门槛**：无精确级依据（Definitive）时，仅靠概率级证据的一致共识
    /// 也允许进 V3 的分数下限。
    ///
    /// 为什么需要它：旧口径下 V3 硬性要求 `has_definitive`，而启发式与 ML 永远发
    /// `Indicative` —— 结果是这台引擎里"机器学习和启发式查杀"再强也只能到 V2，
    /// 等于把两条主力检测路径废掉（域外样本几乎全靠它们）。
    ///
    /// 防误报靠三件事，而不是靠把门槛设成 1000：① 门槛远高于 `prompt_min`（宁可留在
    /// V2 多问一次，也不静默放行）；② 必须有不可变依据（`no_immutable_basis` 一律压回）；
    /// ③ 必须至少携带一条人可读证据。0 表示关闭这条路径（可回滚）。
    pub consensus_block_min: u16,
    /// 高置信模型**单独**阻断的门槛（千分制）。低于它时，模型路径必须另有可解释证据佐证。
    pub model_conf_block_alone_min: u16,
    /// **高置信模型阻断门槛**（模型概率千分制；0 = 关闭这条路径）。
    ///
    /// 2026-11-17 新增，是**架构层变更**，改的是"模型能不能有处置权"这条老规矩：
    /// 旧口径下 L3 永远只出 `Indicative` + 校准贡献封顶 400‰，于是"模型 1000‰ 满置信、
    /// 但结构信号只有一条人人都有的 missing_guard_cf"的样本只能停在询问档。
    ///
    /// 域外实测（2026-11-16/17，冻结集 10,410 + 新 OOD 1,872）：
    /// - 恶意侧：2,687/2,694 (99.7%) 模型给 ≥950‰；
    /// - 良性侧：6,553 件里只有 **3 件** ≥950‰（其中 2 件本来就已被判 V3 误报）；
    /// - OOD 白 1,595 件：**0 件** ≥950‰；OOD 黑 277 件：196 件 ≥950‰。
    /// 也就是说这个门槛在两组独立数据上都是"几乎只切恶意"。
    ///
    /// 防误报靠四道闸（缺一不可，不是单靠门槛高）：
    /// ① 模型概率 ≥ 本门槛；
    /// ② 必须有至少一条**不可变依据**（`no_immutable_basis` 一律压回）；
    /// ③ 发布者签名不可信（受信签名仍降为询问）；
    /// ④ 必须携带人可读证据。
    /// 它把"满置信模型"升格为**受限精确级**，但**不改变**：单条弱信号 + 模型 900 仍不能阻断
    /// （那由 `explainable_score >= prompt_min` 那条守，本字段不碰它）。
    pub model_conf_block_min: u16,
    /// **签名可信时**仍允许模型阻断的更高门槛（千分制；0 = 关闭，旧行为）。
    ///
    /// 为什么需要：`model_conf_block` 有一条硬条件 `!admission.trusted_publisher` ——
    /// 签名链可信时概率级证据不足以剥夺执行权。这条纪律挡住了绝大多数误杀（正规软件
    /// 几乎都签名），但也放过了**签名滥用**：攻击者用盗来的证书签恶意样本，
    /// 静态上就获得了免罪符。实测里漏检的那件样本就是这种 —— 模型给满置信，
    /// 却因 `publisher_trust=trusted` 停在记录档。
    ///
    /// 门槛取 990 是数据定的：真实白样本上模型原始概率的上限远低于它，留了充足余量。
    ///
    /// 0 表示关闭这条路径（正式档默认 0，逐字节不变）。
    pub trusted_model_min: u16,
    /// **模型路径的分数底座**（千分制；0 = 沿用 `prompt_min`，即旧口径）。
    ///
    /// 为什么需要它：`model_conf_block` 原来要求 `total >= prompt_min`，把
    /// "模型有多可信"和"结构证据够不够打扰用户"绑成同一条线。特调档要把中间态
    /// 压掉（抬高 `prompt_min`，让只有模糊结构证据的样本直接落到 V1 而不是 V2），
    /// 那条线就会连带把"模型 1000‰、但结构分只有 469"的样本挤出阻断档 ——
    /// 这是拿真检出换报表整洁。
    ///
    /// 拆开后：`prompt_min` 只回答"结构证据够不够格打扰用户"，
    /// `model_floor` 只回答"模型路径的准入底座有多低"。两者互不牵连。
    ///
    /// 默认 0 表示沿用 `prompt_min`，正式档逐字节不变。
    pub model_floor: u16,
    /// 白名单压制后的分数上限。
    pub allow_damp: u16,
    /// 一条判决最多携带多少条证据（敌意输入下的硬上限）。
    pub max_evidence: usize,
}

impl Default for FusePolicy {
    fn default() -> Self {
        Self {
            record_min: 60,
            prompt_min: 300,
            block_min: STRONG_LITERAL_WEIGHT,
            contain_min: 700,
            // 域外标定：Dike 良性最高 669（除 1 个疑似错标的高熵样本），系统良性最高 626。
            // 取 800 让"高共识但不够精确"的样本进阻断档，同时把良性挡在外（留 ≥130 余量）。
            consensus_block_min: 800,
            // 980 的定法（实测标定，不是拍的）：5724 件真实良性（System32 DLL 3740 +
            // Program Files 1984）+ 1600 件 NuGet 白样本里，模型原始概率最高的一件是
            // **7-zip32.dll 的 973‰**。门槛取"观测到的良性最高值 + 余量"= 980，
            // 于是任何被独断阻断的文件，模型概率都高于所有真实良性曾出现过的读数。
            // 代价：域外黑 277 里只有 1 件（mp=974）落在 [950,980) 区间会失去独断资格。
            //
            // 800-949 区间要求另有可解释证据佐证（"模型 900 + 一条人人都有的
            // missing_guard_cf"不该凑出阻断）；≥980 是极高置信，承认模型本身即强证据。
            model_conf_block_alone_min: 980,
            // 2026-11-17：高置信模型阻断路径**默认开启**，门槛 800‰。
            //
            // 为什么设 800 而不是 950：两档在 OOD 白样本上都是 0 新增误报（白样本模型最高
            // <800），但 800 能多救 2 件（940/844‰，结构证据弱的加壳 DLL）。950 档在冻结集
            // 良性上有 3 件、800 档没有新增 —— 因为那 3 件本来就 >950，落在本路径之外由别的
            // 判据决定。所以 800 是"不增加误报前提下的最大召回"。
            //
            // 回滚：把它设 0 即完全恢复旧口径（模型拿不到阻断权），无需改代码。
            model_conf_block_min: 800,
            trusted_model_min: 0,
            model_floor: 0,
            allow_damp: 100,
            max_evidence: 64,
        }
    }
}

impl FusePolicy {
    /// 阈值自洽检查。返回错误而不是断言，因为策略是从配置/云端下发的内容（I1）。
    pub fn check(self) -> Result<(), String> {
        if self.record_min >= self.prompt_min {
            return Err(format!(
                "record_min({}) 必须小于 prompt_min({})",
                self.record_min, self.prompt_min
            ));
        }
        if self.prompt_min > self.block_min {
            return Err(format!(
                "prompt_min({}) 不得高于 block_min({})",
                self.prompt_min, self.block_min
            ));
        }
        if self.block_min < MUTABLE_ONLY_CAP {
            return Err(format!(
                "block_min({}) 低于可控字段上限({MUTABLE_ONLY_CAP})，可控字段将够到阻断档",
                self.block_min
            ));
        }
        // 同一条道理必须覆盖**询问档**：策略是内容通道下发的可配数据（I1），
        // 只卡 block_min 的话，一份 prompt_min ≤ 60 的"合法"策略就能让纯可控分数打扰用户。
        // 运行期那道钳位（`no_immutable_basis`）是这条路的安全余量，不是替代品。
        if self.prompt_min <= MUTABLE_ONLY_CAP {
            return Err(format!(
                "prompt_min({}) 不得低于或等于可控字段合计上限({MUTABLE_ONLY_CAP})，\
                 否则只改可控字段就够到询问档",
                self.prompt_min
            ));
        }
        if self.contain_min < self.block_min {
            return Err(format!(
                "contain_min({}) 不得低于 block_min({})",
                self.contain_min, self.block_min
            ));
        }
        // 共识阻断门槛必须严格高于询问档：否则"共识"会和"多问一次"抢同一段分数，
        // 一份只配到 prompt_min 的策略会静默变成可阻断。0 是显式关闭，允许。
        if self.consensus_block_min > 0 && self.consensus_block_min <= self.prompt_min {
            return Err(format!(
                "consensus_block_min({}) 必须高于 prompt_min({})（或设 0 关闭共识阻断）",
                self.consensus_block_min, self.prompt_min
            ));
        }
        // 模型独断门槛必须 ≥ 模型阻断门槛：否则"独断"这道更严的闸形同虚设，
        // 800-949 区间会被当成独断区，等于把分档写反了。
        if self.model_conf_block_alone_min < self.model_conf_block_min {
            return Err(format!(
                "model_conf_block_alone_min({}) 必须 >= model_conf_block_min({})",
                self.model_conf_block_alone_min, self.model_conf_block_min
            ));
        }
        if self.allow_damp < self.record_min {
            return Err(format!(
                "allow_damp({}) 低于 record_min({})，白名单会给出'有分数却无档位'的判决",
                self.allow_damp, self.record_min
            ));
        }
        if self.max_evidence == 0 {
            return Err("max_evidence 不得为 0：V3/V4 必须至少携带一条证据".into());
        }
        // 高置信模型门槛：0 是显式关闭；非 0 时必须高于询问档，否则"高置信模型"
        // 会和普通询问抢同一段，等于让任意模型分都能阻断。
        if self.model_conf_block_min > 0 && self.model_conf_block_min <= self.prompt_min {
            return Err(format!(
                "model_conf_block_min({}) 必须高于 prompt_min({})（或设 0 关闭该路径）",
                self.model_conf_block_min, self.prompt_min
            ));
        }
        if self.model_conf_block_min > 1000 {
            return Err(format!(
                "model_conf_block_min({}) 超过千分制上限 1000",
                self.model_conf_block_min
            ));
        }
        // 模型路径的分数底座：0 是"沿用 prompt_min"（旧口径）；非 0 时不得低于
        // 可控字段合计上限 —— 否则"一条 missing_guard_cf + 模型 850"就能凑出阻断，
        // 正是 `model_conf_block` 当初要防的那种过桥。
        if self.model_floor != 0 && self.model_floor <= MUTABLE_ONLY_CAP {
            return Err(format!(
                "model_floor({}) 不得低于或等于可控字段合计上限({})；0 表示沿用 prompt_min",
                self.model_floor, MUTABLE_ONLY_CAP
            ));
        }
        // 签名可信时的模型门槛：0 是关闭；非 0 时不得低于通用模型门槛
        // （否则"签名可信"会比"签名不可信"更容易被阻断，次序就倒了）。
        if self.trusted_model_min != 0 && self.trusted_model_min < self.model_conf_block_min {
            return Err(format!(
                "trusted_model_min({}) 不得低于 model_conf_block_min({})",
                self.trusted_model_min, self.model_conf_block_min
            ));
        }
        Ok(())
    }
}

/// 融合结果。`layer` 是主责层（判决归属），不是"融合层"——
/// 归属错了 §12 的分层召回率与 §11 的单层 kill switch 就无从谈起。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fused {
    pub verdict: Verdict,
    pub tier: ActionTier,
    pub score: Score,
    pub layer: Layer,
    /// 给人看的证据：= 决策证据 + 观察期（`record_only`）命中。
    pub evidence: Vec<Evidence>,
    /// **能过动作准入、能向父容器/跨轨传播**的证据；不含观察期命中。
    ///
    /// 拆出来是因为容器成员会把 `as_contribution()` 的证据上传给父对象：若观察期证据
    /// 混在里面，它就能替另一条无证据的精确级结论补上"阻断必须有证据"那一关——
    /// 在同一层 `fuse` 里已经被挡住，但跨容器/跨轨会漏。
    pub decisive_evidence: Vec<Evidence>,
    /// 白名单与特征结论冲突：进复核队列，不静默（§8.1）。
    pub needs_review: bool,
    /// 结论被白名单压制过（报表与取证要能看出来）。
    pub damped: bool,
    pub definitive: Vec<Layer>,
    pub indicative: Vec<Layer>,
    /// 这份分数里**有没有**不可变依据（`false` = 全靠攻击者可单方修改的字段）。
    ///
    /// 它必须是结果的一部分，而不是 `fuse()` 里用完就丢的局部量：容器成员与本地轨都会把
    /// 结论压成一条贡献往上传（`as_contribution` / `as_track_contribution`），那时若不带
    /// 这个位，一份"纯可控 60‰"的成员分就会被父对象当成不可变依据来加，
    /// M2-13 这条规则便在容器与跨轨两条路上静默失效 —— 而两侧单元测试都还是绿的。
    pub immutable_basis: bool,
    /// 本次判决用到的最大模型原始概率（0 = 没有可用模型结论）。
    ///
    /// 必须是结果的一部分：走 `model_conf_block` 到 V3 的成员，分数可能只有 469‰
    /// （远低于 `block_min=600`），单靠分数上抛给父容器永远到不了 V3 —— 实测
    /// svg.exe.zip 四个成员各 V3/469、外层却 V2/469。带上这个概率，父容器才能
    /// 复用同一条 model_conf 路径（与 `immutable_basis` 同一个 bug 模式：
    /// fuse 里用完就丢的局部量，跨容器传播时必须落到结果里）。
    pub model_confidence: u16,
    /// 这份判决**是否完全建立在不得参与共识计层的弱观测上**（L9 结构层）。
    /// 与 `immutable_basis` 同一个 bug 模式：fuse 里用完就丢的局部量，容器成员
    /// 上抛时会丢 —— 于是「弱结构观测当第二层」在成员层被挡住、到父容器又复活。
    /// 实测 2026-11-21：一个 zip 里 `general.bat` 的 3.06 bit 结构观测把根对象
    /// 从 V2/930 顶成 V3/1000，就是这条漏的。
    pub consensus_ineligible_only: bool,
}

impl Fused {
    /// 落成对外唯一的判决对象（报告 §10 的 `Detection`）。
    pub fn to_detection(
        &self,
        seq: u64,
        ts_ms: i64,
        content: ContentVersion,
        file: Option<FileRef>,
    ) -> Result<Detection, r6_types::detection::DetectionError> {
        let mut d = Detection::new(
            seq,
            ts_ms,
            self.verdict.clone(),
            self.layer,
            self.tier,
            self.evidence.clone(),
            content,
        )?
        .with_review(self.needs_review);
        if let Some(f) = file {
            d = d.with_file(f);
        }
        Ok(d)
    }

    /// 本对象级结论压成一条贡献，交给容器父对象。
    ///
    /// 语义是"文件坏到什么程度，取它最坏的成员"：精确级仍是精确级，
    /// 弱结论按分数上传（同层再由 `fuse` 取最大值，不会因成员数量堆到上限）。
    pub fn as_contribution(&self, label: &str) -> Contribution {
        // 2026-11-17 修复：成员已被判 V3/V4（阻断档）且带不可变依据时，
        // 上抛必须保持 Definitive —— "这个成员已经足以阻断"本身就是最硬的证据。
        // 旧逻辑只看 definitive 规则，于是走 consensus/model_conf 到 V3 的成员
        // 上抛后被打成 Indicative，而父容器里已有阻断档成员却只判警示档。
        // 全靠可控字段的成员不提升（immutable_basis 守卫，守住"V3 必须有不可变依据"）。
        let is_definitive = !self.definitive.is_empty()
            || (matches!(self.tier, ActionTier::Block | ActionTier::Contain)
                && self.immutable_basis
                && !self.decisive_evidence.is_empty());
        let name = match &self.verdict {
            Verdict::Malicious { name, .. } => Some(name.clone()),
            _ => None,
        };
        let mut evidence = self.decisive_evidence.clone();
        evidence.push(
            Evidence::new(r6_types::EvidenceKind::ContainerMember {
                path: label.to_string(),
            })
            .with_note(format!(
                "结论来自容器成员 {label}（分数 {self_score}）",
                self_score = self.score
            )),
        );
        Contribution {
            layer: self.layer,
            strength: if is_definitive {
                Strength::Definitive
            } else {
                Strength::Indicative
            },
            score: self.score,
            name,
            evidence,
            // 成员没有不可变依据时，上传的必须是"可控贡献"
            mutable_only: !self.immutable_basis,
            record_only: false,
            consensus_ineligible: self.consensus_ineligible_only,
            // V3/V4 成员靠 model_conf 上来时，分数可能低于 block_min（实测 469‰），
            // 只带上抛分数父容器永远判不到 V3。把原始概率一起传上去，让父容器走
            // 同一条 model_conf_block；概率没过门槛的成员带 0，不产生额外资格。
            model_confidence: if matches!(self.tier, ActionTier::Block | ActionTier::Contain)
                && self.immutable_basis
                && self.model_confidence > 0
            {
                Some(self.model_confidence)
            } else {
                None
            },
        }
    }

    /// 本地轨整体结论压成一条贡献，交给**跨轨融合**（§8.2 并行双轨）。
    ///
    /// 与 `as_contribution` 的区别只在不加"容器成员"那条证据 —— 这里不是嵌套关系，
    /// 而是两条平等的轨各自拿出自己的最强结论，再走同一套 `fuse` 规则。
    /// 正因为走的是同一套规则，联网与断网时同一文件的阈值判定不会分叉。
    pub fn as_track_contribution(&self) -> Contribution {
        let name = match &self.verdict {
            Verdict::Malicious { name, .. } => Some(name.clone()),
            _ => None,
        };
        Contribution {
            layer: self.layer,
            strength: if self.definitive.is_empty() {
                Strength::Indicative
            } else {
                Strength::Definitive
            },
            score: self.score,
            name,
            evidence: self.decisive_evidence.clone(),
            mutable_only: !self.immutable_basis,
            record_only: false,
            consensus_ineligible: self.consensus_ineligible_only,
            model_confidence: None,
        }
    }
}

fn push_unique(vec: &mut Vec<Layer>, layer: Layer) {
    if !vec.contains(&layer) {
        vec.push(layer);
    }
}

/// 融合。输入顺序不影响结果：同层取最大值、跨层用有界相加（`Score::saturating_add`
/// 可交换可结合），命名与主责层按 (分数降序, 层序, 名字序) 取第一个。
pub fn fuse(contributions: &[Contribution], admission: &Admission, policy: &FusePolicy) -> Fused {
    debug_assert!(
        policy.check().is_ok(),
        "融合阈值配置非法：{}",
        policy.check().unwrap_err()
    );

    let by_score = |a: &&Contribution, b: &&Contribution| {
        b.score
            .value()
            .cmp(&a.score.value())
            .then(a.layer.cmp(&b.layer))
            .then(
                a.name
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.name.as_deref().unwrap_or("")),
            )
    };
    // 观察期证据（`record_only`）**在融合前就分出去**：它们只进证据列表，不参与计分、
    // 强度归类、主责层与"阻断必须有证据"的准入判断。
    let mut ordered: Vec<&Contribution> = contributions.iter().filter(|c| !c.record_only).collect();
    let mut observed: Vec<&Contribution> = contributions.iter().filter(|c| c.record_only).collect();
    ordered.sort_by(by_score);
    observed.sort_by(by_score);

    // 同层取最大（一条规则命中两次不该比命中一次更毒），跨层相加（多轴同时命中才是升级的理由）。
    let mut per_layer: BTreeMap<Layer, u16> = BTreeMap::new();
    let mut mutable_sum: u16 = 0;
    let mut any_mutable = false;
    let mut definitive: Vec<Layer> = Vec::new();
    let mut indicative: Vec<Layer> = Vec::new();
    for c in &ordered {
        if c.mutable_only {
            any_mutable = true;
            mutable_sum = mutable_sum
                .saturating_add(c.score.value())
                .min(MUTABLE_ONLY_CAP);
        } else {
            let e = per_layer.entry(c.layer).or_insert(0);
            *e = (*e).max(c.score.value());
        }
        match c.strength {
            Strength::Definitive => push_unique(&mut definitive, c.layer),
            Strength::Indicative => push_unique(&mut indicative, c.layer),
        }
    }
    let mut total = Score::zero();
    for v in per_layer.values() {
        total = total.saturating_add(Score::from_permille(*v));
    }
    if any_mutable {
        total = total.saturating_add(Score::from_permille(mutable_sum));
    }
    // **不可变依据规则**（M2-13）：一条非可控贡献都没有 = 这份判决全靠攻击者可单方修改的字段。
    // 它的表述是"V2 以上必须有至少一条不可变依据"，而不是"所有贡献都恰好被标成 mutable_only"：
    // 前者是判决纪律，后者只是实现巧合。上限保证它本来就够不到处置（60‰ < prompt_min）。
    let no_immutable_basis = any_mutable && per_layer.is_empty();
    // 白名单只压制"没有精确级结论"的情形。签名有效却带恶意字面串，正是合法程序被改写的形态。
    let has_definitive = !definitive.is_empty();
    let damped = admission.is_admitted()
        && !has_definitive
        && total > Score::from_permille(policy.allow_damp);
    if damped {
        total = Score::from_permille(policy.allow_damp);
    }

    let mut evidence: Vec<Evidence> = Vec::new();
    for c in &ordered {
        for e in &c.evidence {
            if evidence.len() >= policy.max_evidence {
                break;
            }
            evidence.push(e.clone());
        }
    }

    // **共识阻断**：没有精确级依据，但概率级证据已经"高共识 + 高分数"。
    // 前提缺一不可：
    //   · 至少一条不可变依据（`!no_immutable_basis`）；
    //   · 没有可用的精确级路径（`!has_definitive`，有则走上面更强的档位）；
    //   · 分数过共识门槛（远高于 prompt_min，宁可多问不可错拦）；
    //   · 发布者签名不可信（可信签名时概率级证据不足以直接阻断，降为询问）；
    //   · **不能是纯黑箱**：至少有一个非 ML 的概率级层参与（§7.10.1 第 1 条不变）。
    //     模型单独永远没有处置权；但启发式/行为这类**可解释、带证据**的判据可以。
    //   · **可解释证据自身必须够强**：把 ML 层的贡献剔掉后，剩余合计仍须 ≥ prompt_min。
    //     否则"模型 900 + 一条 benign 里人人都有的 missing_guard_cf"就能凑出阻断 ——
    //     那不是共识，是让黑箱借一条弱信号过桥。
    //     这条正是"启发式单独能推到 V3"与"模型单独不能阻断"的区分点。
    let (explainable_score, explainable_layers): (u16, usize) = {
        // 非 ML 贡献按层取最大、跨层相加（与主融合同一口径，防止"多层各给一点点"堆出高分）
        let mut per_layer: BTreeMap<Layer, u16> = BTreeMap::new();
        for c in &ordered {
            // ML 不进可解释分（黑箱不得借弱信号过桥）；L9 弱结构观测同样不进：
            // 它只有 3–6 bit，不能靠"多一个层"凑出需要 ~17 bit 的共识阻断。
            if c.layer == Layer::MachineLearning || c.consensus_ineligible {
                continue;
            }
            let e = per_layer.entry(c.layer).or_insert(0);
            *e = (*e).max(c.score.value());
        }
        // 只算真正出了分的层：0 分层（或 record_only 被算成 0）不算共识成员。
        let layers = per_layer.values().filter(|v| **v > 0).count();
        let total: u16 = per_layer.values().fold(0u16, |a, b| a.saturating_add(*b));
        (total, layers)
    };
    // **共识必须是真的"多"层共识**（2026-11-17 修复）：
    // 原条件只看 explainable_score 与 total，于是**单一 Signature 层**的 8 条结构启发
    // 累加到 945 就能同时满足两者、触发阻断 —— 而 scan.rs 的设计纪律明明是
    // "结构信号再多也只够 V2"。实测：合法 mingw 运行库 msys-2.0.dll 就是这样被误判 V3
    // （indicative=[Signature] 单层、0 规则命中、无模型、无 Definitive）。
    // 加这一条后：纯单层结构信号只能停 V2；行为探针（Behavior）+ 结构（Signature）
    // 这类真正跨层的证据仍可阻断；高置信模型走下面独立的 model_conf_block 路径，不受影响。
    let consensus_block = policy.consensus_block_min > 0
        && !has_definitive
        && !no_immutable_basis
        && !admission.trusted_publisher
        && explainable_layers >= 2
        && explainable_score >= policy.prompt_min
        && total.value() >= policy.consensus_block_min;

    // **高置信模型阻断**（2026-11-17 架构变更）：模型满置信时允许它拿到处置权。
    //
    // 与 `consensus_block` 的分工：那条要求"剔掉模型后仍够 prompt_min"（防黑箱借弱信号过桥），
    // 这条恰恰相反——**承认模型本身就是强证据**，但用另外三道闸替代：
    //   · 概率 ≥ `model_conf_block_min`（默认 800‰，实测良性几乎不越线）；
    //   · 必须有不可变依据（模型不能只凭攻击者可改的字段定罪）；
    //   · 发布者签名不可信（受信签名仍降到询问）；
    //   · 证据非空（下面统一的 `evidence_missing` 检查兜底）。
    // 关键：它**不**绕过"全可控信号不能升档"（`no_immutable_basis` 仍生效），
    // 也**不**改 `explainable_score` 那条老闸——两者是并列的阻断路径，不是放宽。
    //
    // 为什么不断言 `!has_definitive`：确证级（attested）模型的校准贡献同样被封顶 400‰，
    // 走"total >= block_min"那条路反而够不到阻断线。若这里再排掉 has_definitive，
    // 就会出现"过了三关的确证模型停在询问档、没过三关的普通高置信模型却能阻断"的荒谬次序。
    // 高置信路径对确证级也开放，正是为了修掉这个倒挂。
    let model_conf = ordered
        .iter()
        .filter(|c| c.layer == Layer::MachineLearning)
        // **排除纯可控模型结论**：一条正向依据全在攻击者可改列上的模型，哪怕概率 993‰
        // 也不能贡献阻断资格 —— 否则攻击者改几个可控字段就能让模型"满置信"。
        // 这与 MUTABLE_ONLY_CAP 是同一条纪律，只是这条路径必须自己再查一遍：
        // `no_immutable_basis` 只在"所有贡献都可控"时为真，拦不住"可变模型 + 一条不可变弱信号"。
        .filter(|c| !c.mutable_only)
        .filter_map(|c| c.model_confidence)
        .max()
        .unwrap_or(0);
    // 高置信模型阻断：分档。
    //
    // 2026-11-17 实测（5724 件真实良性：System32 DLL 3740 + Program Files 1984）：
    // 单靠"原概率 ≥800‰"这条闸，vec1220 模型把 **7-Zip 全家 5 个文件**判成 V3 恶意。
    // 7-Zip 是装机率极高的合法软件，这种误报不可接受。
    //
    // 但把佐证要求（explainable_score ≥ prompt_min）一刀切加上去，域外黑 277 会从
    // 269 掉到 214 —— **丢 55 件真检出**（模型是那个语料的主要检出器，不能这么砍）。
    //
    // 所以分档：**≥950‰ 允许单独阻断**（极高置信仍是强证据）；**800-949 必须有其他
    // 可解释证据佐证**（"模型 900 + 一条人人都有的 missing_guard_cf"不该凑出阻断）。
    // 这条与 consensus_block 的纪律一致，只是对模型路径单独设了更高的独断门槛。
    let model_conf_alone_ok = model_conf >= policy.model_conf_block_alone_min;
    // 模型路径的分数底座（0 = 沿用 prompt_min，旧口径逐字节不变）。
    let model_floor = if policy.model_floor == 0 {
        policy.prompt_min
    } else {
        policy.model_floor
    };
    let model_conf_block = policy.model_conf_block_min > 0
        && !no_immutable_basis
        // 签名可信：默认一票否决概率级证据（防误杀正规软件）；
        // 但 `trusted_model_min` 非 0 时，模型置信度达到这个更高门槛就仍可阻断 ——
        // 那是"签名滥用"的形状：证书是真的，内容明显不是这家公司会发的东西。
        && (!admission.trusted_publisher
            || (policy.trusted_model_min > 0 && model_conf >= policy.trusted_model_min))
        && model_conf >= policy.model_conf_block_min
        && total.value() >= model_floor
        && (model_conf_alone_ok || explainable_score >= model_floor);

    let mut tier = if has_definitive && total.value() >= policy.block_min {
        if definitive.len() >= 2 && total.value() >= policy.contain_min {
            ActionTier::Contain
        } else {
            ActionTier::Block
        }
    } else if consensus_block || model_conf_block {
        // 宁可多问不可错拦：证据准入与可逆性检查在下面统一做，拿不到证据即降回询问档。
        ActionTier::Block
    } else if total.value() >= policy.prompt_min {
        ActionTier::Prompt
    } else if total.value() >= policy.record_min {
        ActionTier::Record
    } else {
        ActionTier::Allow
    };
    // 证据是阻断档的准入条件。拿不到证据就降级为询问 —— 宁可多问一次，不可静默阻断。
    let evidence_missing = tier.must_be_reversible() && evidence.is_empty();
    if evidence_missing {
        tier = ActionTier::Prompt;
    }
    // 只有可控字段支撑时，连"打扰用户"都不配。
    if no_immutable_basis && tier > ActionTier::Record {
        tier = ActionTier::Record;
    }
    // **精确级良性哈希（S1）压过启发式抖动**：既然结论已经被判成 Benign，
    // 档位就不该因结构启发的底噪停在"记录"档 —— 那会让"我已确认这是好文件"
    // 与"我还在观察它"互相矛盾。白名单（S7）不在此列：它是策略性放行，
    // 与特征结论冲突时仍要能进复核（`needs_review`）。
    if admission.known_benign && !has_definitive && tier < ActionTier::Block {
        tier = ActionTier::Allow;
    }

    // 共识阻断生效时（确实落到了 V3、且没被证据/不可变依据降级），结论必须是 Malicious：
    // 档位说"阻断"而结论说"可疑"是自相矛盾的对外契约，调用方会按 verdict_kind 分流。
    let consensus_blocked =
        (consensus_block || model_conf_block) && tier == ActionTier::Block && !evidence_missing;

    let verdict = if has_definitive && !evidence_missing {
        let name = ordered
            .iter()
            .find(|c| c.strength == Strength::Definitive)
            .and_then(|c| c.name.clone())
            .unwrap_or_else(Contribution::heuristic_name);
        Verdict::Malicious { score: total, name }
    } else if consensus_blocked {
        // 无家族证据 → 用 Heuristic 兜底名（§7.7.3），不冒充具体家族。
        Verdict::Malicious {
            score: total,
            name: Contribution::heuristic_name(),
        }
    } else if total.value() > 0 {
        // S1 已知良性哈希是**精确级放行**：没有任何精确级恶意结论时，
        // 它压过结构启发那点抖动，结论直接是良性（残余分数与证据仍在，档位不升级为处置）。
        // S7 则是策略性放行：只压制分数、不改写结论 —— 冲突要能被复核看见。
        if admission.known_benign && !has_definitive {
            Verdict::Benign
        } else {
            Verdict::Suspicious(total)
        }
    } else if admission.is_admitted() {
        Verdict::Benign
    } else {
        Verdict::Unknown
    };

    // 能过准入、能上传的证据在追加观察期命中之前定稿；观察期命中只进展示列表。
    let decisive_evidence = evidence.clone();
    for c in &observed {
        for e in &c.evidence {
            if evidence.len() >= policy.max_evidence {
                break;
            }
            evidence.push(e.clone());
        }
    }

    let layer = ordered.first().map(|c| c.layer).unwrap_or(Layer::Fusion);
    let needs_review = admission.is_admitted() && (has_definitive || total.value() > 0);

    Fused {
        // 局部量在这里落到结果上（见 `Fused::immutable_basis` 的注释）
        immutable_basis: !no_immutable_basis,
        model_confidence: model_conf,
        verdict,
        tier,
        score: total,
        layer,
        evidence,
        decisive_evidence,
        needs_review,
        damped,
        definitive,
        indicative,
        consensus_ineligible_only: !ordered.is_empty()
            && ordered.iter().all(|c| c.consensus_ineligible),
    }
}
