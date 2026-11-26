//! 模型确证（`ModelDefinitive`）的三关 —— 报告 §4.6 那条修订的**实现**。
//!
//! §4.6 把"不可变依据"的定义从「哪一层产生的」改成「**输入面**」：判据是攻击者能不能
//! 在不改变行为的前提下随手改掉它。这条修订不改就有一处自相矛盾 —— 一边要求
//! "关网静态检出 ≥80% 判到 V3"，一边 `has_definitive` 只认精确级依据，而模型永远不是精确级。
//! 两边同真时，80% 只能靠"把同批样本的哈希灌进 S1"，那是背答案。
//!
//! 所以这里要做的不是"给模型一个开关"，而是把三关写成**缺一不可、且默认不过**的判据：
//!
//! 1. **输入面 = 内容面**，且**不许靠声明** —— 声明"我吃整文件字节"是免费的，
//!    而一个吃字节的模型天然也看得见时间戳与节名，"输入含内容"不蕴含"分数来自内容"。
//!    判据是 §4.3.2 第 4 条那条**实测**：只改元数据的成对变体，分数差 ≤5‰ 的比例要 ≥95%。
//!    没测 ⇒ 不过。测了但样本太少 ⇒ 不过。
//!    **比例只在"可判定带"（原读数 51–949‰）的那批对上算**（`decisive`）：地板（≤50‰）与
//!    天花板（≥950‰）两端的"没动"都没有分辨率 —— 校准表把大多数良性压到 0，"0 变成 0"是
//!    不变的（§8.1zb 在 System32 上量出 978‰ 全体，600 对里 327 对在 floor）；而贴顶的
//!    "1000 变成 1000"同样什么也没证明，Dike 探针全部贴顶却以 995‰ 过旧口径，同一套编辑
//!    在未饱和样本上把概率推动了 801‰（§8.1abt）。分母为 0 的比例一律当 0，不当 100%。
//!    旧主张（`adversarial::mutable_only`）仍可装载，但其中的"有信息量"含贴顶对 ⇒
//!    `decisive` 记为 0，第一关没有证据（M9-23）。
//! 2. **校准过的阈值**：阈值随模型版本发布，且必须带着**固定回归集**（不参与训练）上量出的
//!    FPR 上界；分数要真的过线。分母也要够 —— 20 件良性上量出的"0‰"只是没测到。
//! 3. **可解释**：本次判决必须带上 top-k 归因，条数不够 ⇒ 不过（§7.9.2"黑箱分数不进证据链"）。
//!
//! 三关全过才允许 [`Strength::Definitive`](crate::Strength)。三关全过也**推不到 V4**：
//! V4 要 `definitive.len() >= 2`（两条独立精确级来源），模型自己只算一条。
//!
//! **主张从哪来**：`ring6cli attest` 跑完 ①② 两关的测量后用 [`ModelAttestation::to_tsv`] 写文件
//! （过不了判据就拒发、不落盘），装载方是 [`ModelAttestation::parse`] —— 它把文件里的 label、
//! 布局、模型与校准表的 sha256 与**真正加载进引擎的那两份字节**逐项核对。
//! 这一层存在的理由很简单：这份文本是抄得出来的。抄一份数字全对的主张，配上另一件模型，
//! 三关就"看起来"全过了 —— 所以主张必须绑在字节上，而不是绑在一个名字上。

use crate::fuse::Strength;

/// 判决依据的输入面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSurface {
    /// 节名、时间戳、可选头字段、Rich 头：改它不需要改行为 ⇒ **永远不给确证**。
    Metadata,
    /// 整文件字节、字节序列、导入名集合哈希、锚点、脱壳后的内存字节：改它就得改内容。
    Content,
    /// 行为轨迹：改它就得改行为。
    Behavior,
}

/// §4.3.2 第 4 条的实测结果：**只改元数据**的成对变体上，分数几乎不动的比例。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvarianceProbe {
    /// 分母：成对样本数（原文件与其元数据变体算一对）。
    pub pairs: usize,
    /// 分子：`|score(variant) - score(original)| <= tol_permille` 的对数（**全体**口径）。
    pub within_tol: usize,
    /// **可判定带的对数**：原读数落在 `(50, 950)` 的那些对。地板带（≤50‰）与高分段（≥950‰）
    /// 各只剩 ≤50‰ 的余量，"0 变成 0"与"1000 变成 1000"都是饱和而不是不变性。
    /// 判据只看 `decisive_*` 那两个数（M9-23）；旧口径主张解析进来时这里记 0。
    pub decisive: usize,
    /// 可判定带里，差 ≤ 容差的对数。
    pub decisive_within: usize,
    /// 容差，千分制。报告的口径是 **5‰**。
    pub tol_permille: u16,
    /// 这批测量用的是哪个元数据变体集合的名字。两个取值：
    /// - `adversarial::mutable_only`：**旧口径**，列 2/3 是"有信息量"（原读数 > 0）。仍可装载，
    ///   但按新判据没有 `decisive` 证据 ⇒ 第一关不过（不会把旧读数重新解释成可判定带）；
    /// - `adversarial::mutable_only_decisive`：M9-23 口径，列 2/3 是可判定带的分子/分母。
    pub variants: &'static str,
}

/// 旧口径的变体集合名（M9-23 之前签发的主张）。
pub const VARIANTS_LEGACY: &str = "adversarial::mutable_only";
/// 可判定带口径的变体集合名（M9-23 起由 `ring6cli attest` 写出）。
pub const VARIANTS_DECISIVE: &str = "adversarial::mutable_only_decisive";

impl InvarianceProbe {
    /// 千分制比例（全体口径）。分母为 0 时返回 0 —— **没测就是没测**，不等于 100% 通过。
    pub fn ratio_permille(&self) -> u32 {
        if self.pairs == 0 {
            return 0;
        }
        (self.within_tol as u64 * 1000 / self.pairs as u64).min(u32::MAX as u64) as u32
    }

    /// 千分制比例（**可判定带**口径，判据看这一列）。分母为 0 ⇒ 0，不是 100%。
    pub fn decisive_ratio_permille(&self) -> u32 {
        if self.decisive == 0 {
            return 0;
        }
        (self.decisive_within as u64 * 1000 / self.decisive as u64).min(u32::MAX as u64) as u32
    }
}

/// 随模型版本发布的那半份主张（阈值与 FPR 上界是**发布物**的属性，不是本次扫描的属性）。
///
/// 构造它只有一条路：[`ModelAttestation::parse`]，而 `parse` 的输入是 `ring6cli attest`
/// **跑出来的那份文件**。手写一份同样的文本是做得到的 —— 所以那里必须带模型与校准表的
/// sha256，装载时会与真正加载进引擎的那两份对得上才算数；对不上就是"主张的不是这件东西"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAttestation {
    pub model: String,
    /// 发布物声明的输入面。第一关不认声明，只认下面的实测 —— 但这一项仍然要过：
    /// 它拦的是"元数据面模型来要确证"这种从根上就不可能的组合。
    pub surface: InputSurface,
    /// 第 1 关的实测。`None` = 没量过 ⇒ 第 1 关不过。
    pub invariance: Option<InvarianceProbe>,
    /// 第 2 关：确证档的阈值（千分制），必须 > 0。
    pub threshold_permille: u16,
    /// 第 2 关：固定回归集上量出的假阳率上界（千分制）。
    pub fpr_permille: u16,
    /// 第 2 关：那个 FPR 是**在多少件良性上**量出来的。3 件上量出 0‰ 与 6000 件上量出 3‰
    /// 不是同一种证据（分母小的那个只是没测到）。
    pub fpr_denominator: usize,
    /// 主张绑的是哪两份字节：模型与校准表的 sha256（装载期核对，不一致就整份拒收）。
    pub trees_sha256: String,
    pub cal_sha256: String,
    /// 布局名：与模型自己声明的布局核对（`r6-vec2` 的主张配 `r6-vec3` 的模型 = 作废）。
    pub layout: String,
    /// 那个 FPR 是在**哪个**固定回归集上量的（指纹或路径）。§4.6 第二关要的是
    /// "固定回归集（不参与训练）"，没记下是哪一批，这句话就退化成"有个数"。
    pub regression: String,
    /// 第 2 关的**融合核对**：在这个阈值下，回归集里有多少件良性会被推到阻断档
    /// （`静态 + 模型贡献 ≥ block_min` 且读数 ≥ 阈值）。**判据是 0 件**。
    ///
    /// 为什么光有 `fpr_permille` 不够：它量的是"**模型读数**超阈"的比例，而产品要守的红线是
    /// "**档位**会不会误杀"。这两件事之间隔着校准表那条臂 —— §8.1zm 实测：第三方 6586 件上
    /// 阈值被定到 1‰（读数假阳 1‰，预算 10‰，第二关"过"），而同一份表在 p ≥ 1‰ 就给满贡献
    /// 400 ⇒ 静态 105 的良性文件合流到 505 ⇒ **7 件微软/办公组件会到 V3**。
    /// 那条门绿得便宜，而它绿的正是线 2 要拦的东西。
    pub fused_fp_files: usize,
    /// 参与上面那次融合核对的良性件数（有静态分的那部分）。分母不足与没测同罪。
    pub fused_fp_denominator: usize,
}

/// 一次具体的主张：发布物 + 本次判决的分数与解释条数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelClaim<'a> {
    pub attestation: &'a ModelAttestation,
    /// **模型自己的校准概率**（千分制），不是它给融合总分的贡献值。
    ///
    /// 为什么必须是概率：GBDT 那条臂在装载期就被 `cap < BLOCK_MIN` 钉死了贡献上限
    /// （"单一 ML 源不得独立把总分推到阻断线"，机器保证）。这里若比的是贡献值，
    /// §4.6 的第二关永远不可能过 —— 两个纪律会互相抵消成一句空话。
    /// 分清之后两件事同时成立：**概率**决定模型够不够格当确证依据，**贡献上限**决定它单独
    /// 能不能抬到阻断线。后者不变 ⇒ "模型单独上 V3"仍然不可能。
    pub score_permille: u16,
    pub top_k: usize,
}

/// 报告 §4.6 的目标 FPR 上界：1%。留成常量而不是写死在判据里，是为了能被**收紧**不能被放宽——
/// 放宽它属于产品决策，要走报告修订而不是改一个数。
pub const FPR_BUDGET_PERMILLE: u16 = 10;
/// 第 1 关：变体对数的下限。3 对样本量出来的 100% 什么都不是。
pub const MIN_INVARIANCE_PAIRS: usize = 20;
/// 第 1 关：`≤5‰` 的对数占比下限，950‰。
pub const MIN_INVARIANCE_RATIO_PERMILLE: u32 = 950;
/// 第 1 关认的容差口径（报告写的是 5‰；量的人用别的容差就不能算数）。
pub const MAX_INVARIANCE_TOL_PERMILLE: u16 = 5;
/// 第 2 关：FPR 上界至少要在这么多件良性上量出来。
/// 3 件上量出 0‰ 与 6000 件上量出 3‰ 不是同一种证据 —— 前者只是没测到。
/// 参照 §8.1c 的第三方良性集（6234 件），1000 是"少到不能再少"的那条线。
pub const MIN_FPR_DENOMINATOR: usize = 1000;
/// 第 3 关：解释条数下限。一条"模型觉得像"不叫可解释。
pub const MIN_TOP_K: usize = 3;

/// 缺了哪几关。**逐条可打印**是必须的：运维要能看见"为什么这次没到确证"，
/// 而不是只看见一个 `Indicative`。
pub fn missing_gates(claim: &ModelClaim<'_>) -> Vec<&'static str> {
    let mut miss = Vec::new();
    let a = claim.attestation;
    if a.surface != InputSurface::Content {
        miss.push("第一关：输入面不是内容面（元数据/行为面模型永远只到询问档）");
    }
    match a.invariance {
        None => miss.push("第一关：没有元数据变体的实测（声明不吃元数据不算证据）"),
        Some(p) => {
            if p.pairs < MIN_INVARIANCE_PAIRS {
                miss.push("第一关：变体对数不足（分母太小，比例没有意义）");
            } else if p.decisive < MIN_INVARIANCE_PAIRS {
                // §8.1zb + §8.1abt：floor 与天花板两端的"没动"都没有分辨率。
                // 旧口径主张（VARIANTS_LEGACY）即使列 2/3 很大，也没有可判定带证据。
                if p.variants == VARIANTS_LEGACY {
                    miss.push(
                        "第一关：主张用的是旧口径（有信息量，含贴顶对）⇒ 可判定带没有读数，\
                         旧读数不能重新解释成证据，要重签",
                    );
                } else {
                    miss.push(
                        "第一关：可判定带（51–949‰）的对数不足（地板与天花板两端的'没动'不算不变性）",
                    );
                }
            } else if p.tol_permille > MAX_INVARIANCE_TOL_PERMILLE {
                miss.push("第一关：容差口径比报告的 5‰ 更宽");
            } else if p.decisive_within > p.within_tol || p.decisive > p.pairs {
                // 这是手改过数字的形状：可判定带是全体口径的子集。仪器侧 `parse` 已挡一次，
                // 这里再挡一次是因为主张也可能被别的路径构造出来（判据不依赖单一入口）。
                miss.push("第一关：可判定带的计数超出全体口径（分子不在分母里）");
            } else if p.decisive_ratio_permille() < MIN_INVARIANCE_RATIO_PERMILLE {
                miss.push("第一关：可判定带里的分数会随元数据动（分数不来自内容）");
            }
        }
    }
    if a.threshold_permille == 0 {
        miss.push("第二关：没有随版本发布的确证阈值");
    } else if a.fpr_denominator < MIN_FPR_DENOMINATOR {
        miss.push("第二关：FPR 是在太少的良性样本上量出来的（那个上界只是没测到假阳）");
    } else if a.fpr_permille > FPR_BUDGET_PERMILLE {
        miss.push("第二关：固定回归集上的假阳率超出预算");
    } else if a.fused_fp_denominator < MIN_FPR_DENOMINATOR {
        miss.push("第二关：融合档假阳没在足够多的良性件上核对过（读数达标不等于档位安全）");
    } else if a.fused_fp_files > 0 {
        miss.push("第二关：这个阈值下有良性文件会被合流推到阻断档（误杀红线，0 件才是过）");
    } else if claim.score_permille < a.threshold_permille {
        miss.push("第二关：本次分数没有过确证阈值");
    }
    if claim.top_k < MIN_TOP_K {
        miss.push("第三关：可解释归因条数不足（黑箱分数不得进确证）");
    }
    miss
}

/// 三关全过 ⇒ 允许确证级。**默认不过**：任何一环缺信息都落回 `Indicative`。
pub fn model_strength(claim: &ModelClaim<'_>) -> Strength {
    if missing_gates(claim).is_empty() {
        Strength::Definitive
    } else {
        Strength::Indicative
    }
}

impl ModelAttestation {
    /// 把本次扫描的分数与归因条数装进主张里。分开构造的理由：发布物是**内容通道的属性**，
    /// 分数是**这次输入的**属性，两者混在一个结构里就会出现"用别人的分数配我的阈值"。
    pub fn claim(&self, score_permille: u16, top_k: usize) -> ModelClaim<'_> {
        ModelClaim {
            attestation: self,
            score_permille,
            top_k,
        }
    }

    /// 读 `ring6cli attest` 产出的那份主张，并与**真正加载进引擎的那两份字节**核对。
    ///
    /// 为什么这里要核对而不是只解析：文本本身是手得出来的 —— 抄一份别人的、把数字改好，
    /// 三关的判据就全都"看起来"满足了。所以主张必须绑在字节上：模型与校准表的 sha256、
    /// 模型自己声明的 label 与 layout，四项都要与传进来的实物流一致，任何一项不符整份拒收。
    /// 少任何一行也拒（缺信息 = 没证据，不是"默认成立"）。
    pub fn parse(
        text: &str,
        model_label: &str,
        model_layout: &str,
        trees_sha256: &str,
        cal_sha256: &str,
    ) -> Result<Self, String> {
        let mut surface: Option<InputSurface> = None;
        let mut label: Option<String> = None;
        let mut layout: Option<String> = None;
        let mut trees: Option<String> = None;
        let mut cal: Option<String> = None;
        let mut inv: Option<InvarianceProbe> = None;
        let mut threshold: Option<u16> = None;
        let mut fpr: Option<u16> = None;
        let mut fpr_n: Option<usize> = None;
        let mut fused_fp: Option<usize> = None;
        let mut fused_n: Option<usize> = None;
        let mut regression: Option<String> = None;
        // 每个键只许出现一次：出现两次不是"后写的覆盖前写的"，那等于允许一份文件里
        // 藏两个读数，而审计只看一个。
        fn once<T>(slot: &mut Option<T>, v: T, key: &str) -> Result<(), String> {
            if slot.is_some() {
                return Err(format!("主张里 {key} 出现了多次：一份发布物只能有一个读数"));
            }
            *slot = Some(v);
            Ok(())
        }
        for (no, raw) in text.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "surface" => {
                    let s = match f.get(1).copied().unwrap_or("") {
                        "content" => InputSurface::Content,
                        "metadata" => InputSurface::Metadata,
                        "behavior" => InputSurface::Behavior,
                        other => return Err(format!("第 {} 行 surface 不认得 {other:?}", no + 1)),
                    };
                    once(&mut surface, s, "surface")?;
                }
                "model" => once(
                    &mut label,
                    f.get(1).copied().unwrap_or("").to_string(),
                    "model",
                )?,
                "layout" => {
                    once(
                        &mut layout,
                        f.get(1).copied().unwrap_or("").to_string(),
                        "layout",
                    )?;
                }
                "artifact" => {
                    let sha = f.get(2).copied().unwrap_or("").to_string();
                    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("第 {} 行的 sha256 不是 64 位十六进制", no + 1));
                    }
                    match f.get(1).copied().unwrap_or("") {
                        "trees" => once(&mut trees, sha, "artifact trees")?,
                        "cal" => once(&mut cal, sha, "artifact cal")?,
                        other => {
                            return Err(format!("第 {} 行 artifact 种类不认得 {other:?}", no + 1))
                        }
                    }
                }
                "invariance" => {
                    // 列序（与 `ring6cli attest` 的写侧同源，改一处必须改两处）：
                    //   pairs  <列2>  <列3>  within_tol  tol_permille  variants
                    // 列 2/3 的语义**由 variants 决定**：新口径是可判定带的分子/分母；
                    // 旧口径（M9-23 之前）是"有信息量"的分子/分母，读进来时 `decisive` 记 0 ——
                    // 旧读数里的贴顶对不能重新解释成可判定带证据。
                    if f.len() < 7 {
                        return Err(format!(
                            "第 {} 行 invariance 字段不足（要 1 个键 + 6 列，实际 {}）",
                            no + 1,
                            f.len() - 1
                        ));
                    }
                    let n = |k: usize| -> Result<usize, String> {
                        f[k].parse().map_err(|e| format!("第 {} 行 {e}", no + 1))
                    };
                    let pairs = n(1)?;
                    let col2 = n(2)?;
                    let col3 = n(3)?;
                    let within_tol = n(4)?;
                    let tol_permille = f[5]
                        .parse()
                        .map_err(|e| format!("第 {} 行容差不是数字：{e}", no + 1))?;
                    let variants = match f.get(6).copied().unwrap_or("") {
                        VARIANTS_LEGACY => VARIANTS_LEGACY,
                        VARIANTS_DECISIVE => VARIANTS_DECISIVE,
                        other => {
                            return Err(format!(
                                "第 {} 行的变体集合不认得 {other:?}（只认与 surface 共用的那一批）",
                                no + 1
                            ))
                        }
                    };
                    let (decisive, decisive_within) = if variants == VARIANTS_DECISIVE {
                        (col2, col3)
                    } else {
                        // 旧口径：列 2/3 是 informative/informative_within。仍然校验形状
                        // （手改数字的形状要能被拒），但**不**把它们提升成可判定带读数。
                        if col2 > pairs || col3 > col2 || col3 > within_tol {
                            return Err(format!(
                                "第 {} 行的分子不在分母里：pairs={pairs} 列2={col2} 列3={col3} 全体within={within_tol}",
                                no + 1
                            ));
                        }
                        (0, 0)
                    };
                    let p = InvarianceProbe {
                        pairs,
                        decisive,
                        decisive_within,
                        within_tol,
                        tol_permille,
                        variants,
                    };
                    if p.decisive > p.pairs
                        || p.decisive_within > p.decisive
                        || p.decisive_within > p.within_tol
                        || p.within_tol > p.pairs
                    {
                        return Err(format!(
                            "第 {} 行的分子不在分母里：pairs={} decisive={} within={} 全体within={}",
                            no + 1,
                            p.pairs,
                            p.decisive,
                            p.decisive_within,
                            p.within_tol
                        ));
                    }
                    once(&mut inv, p, "invariance")?;
                }
                "threshold" => {
                    let v = f
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("第 {} 行 threshold 不是数字", no + 1))?;
                    once(&mut threshold, v, "threshold")?;
                }
                "fused" => {
                    let n = f
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("第 {} 行 fused 的件数不是数字", no + 1))?;
                    let d = f
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("第 {} 行 fused 的分母不是数字", no + 1))?;
                    once(&mut fused_fp, n, "fused 件数")?;
                    once(&mut fused_n, d, "fused 分母")?;
                }
                "fpr" => {
                    let v = f
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("第 {} 行 fpr 不是数字", no + 1))?;
                    let d = f
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("第 {} 行 fpr 分母不是数字", no + 1))?;
                    once(&mut fpr, v, "fpr")?;
                    once(&mut fpr_n, d, "fpr 分母")?;
                    once(
                        &mut regression,
                        f.get(3).copied().unwrap_or("").to_string(),
                        "回归集",
                    )?;
                }
                other => {
                    return Err(format!(
                        "第 {} 行是不认得的键 {other:?}（宁缺勿猜）",
                        no + 1
                    ))
                }
            }
        }
        let a = ModelAttestation {
            model: label.ok_or("主张缺 model 行")?,
            surface: surface.ok_or("主张缺 surface 行")?,
            invariance: Some(inv.ok_or("主张缺 invariance 实测（第一关没有实测就是不过）")?),
            threshold_permille: threshold.ok_or("主张缺 threshold 行")?,
            fpr_permille: fpr.ok_or("主张缺 fpr 行")?,
            fpr_denominator: fpr_n.ok_or("主张缺 fpr 的分母")?,
            trees_sha256: trees.ok_or("主张缺 artifact trees 的 sha256")?,
            cal_sha256: cal.ok_or("主张缺 artifact cal 的 sha256")?,
            layout: layout.ok_or("主张缺 layout 行")?,
            regression: regression.ok_or("主张缺回归集的标识（FPR 是在哪一批上量的）")?,
            fused_fp_files: fused_fp.ok_or("主张缺 fused 行（读数达标没被核对过档位安全）")?,
            fused_fp_denominator: fused_n.ok_or("主张缺 fused 的分母")?,
        };
        // —— 与实物流的四项核对：这一步才是"手写一份文本"与"跑出来的主张"的区别 ——
        if a.model != model_label {
            return Err(format!(
                "主张写的是模型 {:?}，而加载进引擎的是 {model_label:?} ⇒ 整份拒收",
                a.model
            ));
        }
        if a.layout != model_layout {
            return Err(format!(
                "主张写的布局是 {:?}，而模型自己声明的是 {model_layout:?} ⇒ 列不同义，整份拒收",
                a.layout
            ));
        }
        if a.trees_sha256 != trees_sha256 {
            return Err(format!(
                "主张绑的模型字节（{}…）与在场的 {trees_sha256}… 不一致 ⇒ 这份主张不是给这件东西的",
                &a.trees_sha256[..12.min(a.trees_sha256.len())]
            ));
        }
        if a.cal_sha256 != cal_sha256 {
            return Err(format!(
                "主张绑的校准表字节（{}…）与在场的 {cal_sha256}… 不一致 ⇒ 阈值不是这套表量出来的",
                &a.cal_sha256[..12.min(a.cal_sha256.len())]
            ));
        }
        Ok(a)
    }

    /// 写侧与读侧共用一份列序：`attest` 命令写出的就是这里生成的文本，
    /// 所以"改了读侧忘了写侧"这种漂移不会发生 —— 有一份测试直接验 `parse(to_tsv(x)) == x`。
    pub fn to_tsv(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        s.push_str("# 模型确证主张：由 ring6cli attest 量出来（手写的数字不算证据，见 parse 的四项核对）\n");
        let _ = writeln!(
            s,
            "surface\t{}",
            match self.surface {
                InputSurface::Content => "content",
                InputSurface::Metadata => "metadata",
                InputSurface::Behavior => "behavior",
            }
        );
        let _ = writeln!(s, "model\t{}\nlayout\t{}", self.model, self.layout);
        let _ = writeln!(s, "artifact\ttrees\t{}", self.trees_sha256);
        let _ = writeln!(s, "artifact\tcal\t{}", self.cal_sha256);
        if let Some(p) = &self.invariance {
            let _ = writeln!(
                s,
                "invariance\t{}\t{}\t{}\t{}\t{}\t{}",
                p.pairs, p.decisive, p.decisive_within, p.within_tol, p.tol_permille, p.variants
            );
        }
        let _ = writeln!(s, "threshold\t{}", self.threshold_permille);
        let _ = writeln!(
            s,
            "fpr\t{}\t{}\t{}",
            self.fpr_permille, self.fpr_denominator, self.regression
        );
        let _ = writeln!(
            s,
            "fused\t{}\t{}",
            self.fused_fp_files, self.fused_fp_denominator
        );
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe_inf(
        pairs: usize,
        decisive: usize,
        decisive_within: usize,
        within_tol: usize,
        tol: u16,
    ) -> Option<InvarianceProbe> {
        Some(InvarianceProbe {
            pairs,
            decisive,
            decisive_within,
            within_tol,
            tol_permille: tol,
            variants: VARIANTS_DECISIVE,
        })
    }

    /// 老写法的便捷版：**全体都对**（decisive = pairs），这样"破坏比例"的用例
    /// 就只破坏比例，不会同时踩到"可判定带对数不足"那条新判据。
    fn probe(pairs: usize, within: usize, tol: u16) -> Option<InvarianceProbe> {
        probe_inf(pairs, pairs, within, within, tol)
    }

    /// 一份**三关全过**的底版，后面每个用例只破坏一关 —— 这样"过了"不是因为别处也松了。
    fn passing() -> ModelAttestation {
        ModelAttestation {
            model: "r6-vec3-byte".to_string(),
            surface: InputSurface::Content,
            invariance: probe(200, 198, 5),
            threshold_permille: 600,
            fpr_permille: 8,
            fpr_denominator: 6234,
            fused_fp_files: 0,
            fused_fp_denominator: 6234,
            trees_sha256: "a".repeat(64),
            cal_sha256: "b".repeat(64),
            layout: "r6-vec3".to_string(),
            regression: "sha256:thirdparty_scores.vec3.tsv".to_string(),
        }
    }

    /// `parse` 的四项核对用的那四个"在场实物"的标识 —— 与 `passing()` 一致。
    const LABEL: &str = "r6-vec3-byte";
    const LAYOUT: &str = "r6-vec3";

    #[test]
    fn all_three_gates_pass_is_definitive() {
        let a = passing();
        let c = a.claim(700, 5);
        assert_eq!(
            missing_gates(&c),
            Vec::<&str>::new(),
            "{:?}",
            missing_gates(&c)
        );
        assert_eq!(model_strength(&c), Strength::Definitive);
    }

    #[test]
    fn a_declared_content_surface_without_measurement_stays_indicative() {
        // 第 1 关的核心：**说**自己吃字节不算证据。把实测拿掉，别的全留满。
        let a = ModelAttestation {
            invariance: None,
            ..passing()
        };
        let c = a.claim(999, 20);
        assert_eq!(model_strength(&c), Strength::Indicative);
        assert!(missing_gates(&c)
            .iter()
            .any(|s| s.starts_with("第一关：没有元数据变体的实测")));
    }

    #[test]
    fn metadata_surface_never_passes() {
        let a = ModelAttestation {
            surface: InputSurface::Metadata,
            ..passing()
        };
        assert_eq!(model_strength(&a.claim(999, 20)), Strength::Indicative);
        let b = ModelAttestation {
            surface: InputSurface::Behavior,
            ..passing()
        };
        assert_eq!(model_strength(&b.claim(999, 20)), Strength::Indicative);
    }

    #[test]
    fn too_few_pairs_is_not_a_measurement() {
        // 5 对全中也是 100%，但 5 对什么都证明不了 ⇒ 必须不过。
        let a = ModelAttestation {
            invariance: probe(5, 5, 5),
            ..passing()
        };
        assert_eq!(model_strength(&a.claim(999, 20)), Strength::Indicative);
        assert!(missing_gates(&a.claim(999, 20))
            .iter()
            .any(|s| s.contains("分母太小")));
    }

    #[test]
    fn ratio_boundary_is_checked_at_the_stated_percentile() {
        // 95% 是判据：190/200 = 950‰ 刚好过，189/200 = 945‰ 必须不过。
        let ok = ModelAttestation {
            invariance: probe(200, 190, 5),
            ..passing()
        };
        assert_eq!(model_strength(&ok.claim(700, 5)), Strength::Definitive);
        let no = ModelAttestation {
            invariance: probe(200, 189, 5),
            ..passing()
        };
        assert_eq!(model_strength(&no.claim(700, 5)), Strength::Indicative);
    }

    #[test]
    fn a_wider_tolerance_is_not_the_measured_property() {
        // 量的人如果把容差放宽到 50‰，比例再高也不是报告要的那件事。
        let a = ModelAttestation {
            invariance: probe(200, 200, 50),
            ..passing()
        };
        assert_eq!(model_strength(&a.claim(999, 20)), Strength::Indicative);
    }

    #[test]
    fn uncalibrated_or_over_fpr_model_stays_indicative() {
        let no_threshold = ModelAttestation {
            threshold_permille: 0,
            ..passing()
        };
        assert_eq!(
            model_strength(&no_threshold.claim(999, 20)),
            Strength::Indicative
        );
        let leaky = ModelAttestation {
            fpr_permille: FPR_BUDGET_PERMILLE + 1,
            ..passing()
        };
        assert_eq!(model_strength(&leaky.claim(999, 20)), Strength::Indicative);
        assert!(missing_gates(&leaky.claim(999, 20))
            .iter()
            .any(|s| s.contains("假阳率超出预算")));
    }

    #[test]
    fn score_below_the_published_threshold_stays_indicative() {
        let a = passing();
        assert_eq!(model_strength(&a.claim(599, 20)), Strength::Indicative);
        assert_eq!(model_strength(&a.claim(600, 20)), Strength::Definitive);
    }

    #[test]
    fn black_box_score_is_rejected_even_with_two_other_gates() {
        // 第 3 关：解释条数不够。§7.9.2"黑箱分数不进证据链"在这一关落地。
        let a = passing();
        assert_eq!(
            model_strength(&a.claim(999, MIN_TOP_K - 1)),
            Strength::Indicative
        );
        assert_eq!(
            model_strength(&a.claim(999, MIN_TOP_K)),
            Strength::Definitive
        );
    }

    #[test]
    fn zero_denominator_ratio_is_zero_not_one_hundred() {
        let p = InvarianceProbe {
            pairs: 0,
            decisive: 0,
            decisive_within: 0,
            within_tol: 0,
            tol_permille: 5,
            variants: "none",
        };
        assert_eq!(p.ratio_permille(), 0, "没测过不等于全都通过");
        assert_eq!(
            p.decisive_ratio_permille(),
            0,
            "可判定带的分母为 0 同样是 0"
        );
    }

    /// §8.1zb 那条口径缺陷在这里第一次变成**判据**：以前第一关只看全体比例，
    /// 于是"把大多数文件压到 floor 的校准表"能贡献一堆 `0 变成 0` 的不变对，
    /// System32 上量出 978‰ 就是这么来的（600 对里 327 对原读数为 0）。
    /// M9-23 起同样的形状也覆盖天花板：Dike 探针 600 对里 590 对"没动"，
    /// 但可判定带一对都没有 ⇒ 仍是"没有证据"。
    #[test]
    fn a_floor_or_ceiling_saturated_corpus_cannot_flatter_the_ratio() {
        // 全体 590/600 = 983‰（旧判据会给"过"），可判定带 0 对 ⇒ 不许下结论。
        let a = ModelAttestation {
            invariance: probe_inf(600, 0, 0, 590, 5),
            ..passing()
        };
        let c = a.claim(999, 20);
        assert_eq!(
            model_strength(&c),
            Strength::Indicative,
            "全体比例 983‰ 不能救回可判定带 0 对的事实"
        );
        assert!(missing_gates(&c).iter().any(|s| s.contains("可判定带")));
    }

    /// 可判定带的分母不够（只有 10 对）同样不许下结论 —— 与地板/天花板无关，
    /// 这是"分母太小，比例没有意义"那条判据在新口径下的落点。
    #[test]
    fn too_few_decisive_pairs_is_not_a_measurement() {
        let a = ModelAttestation {
            invariance: probe_inf(600, 10, 10, 600, 5),
            ..passing()
        };
        let c = a.claim(999, 20);
        assert_eq!(model_strength(&c), Strength::Indicative);
        assert!(missing_gates(&c).iter().any(|s| s.contains("可判定带")));
    }

    /// 可判定带里分数真的会动：比例 945‰ 必须不过（判据是 950‰）。
    #[test]
    fn a_decidable_band_that_moves_below_the_ratio_bound_fails() {
        let a = ModelAttestation {
            invariance: probe_inf(200, 200, 189, 200, 5),
            ..passing()
        };
        assert_eq!(model_strength(&a.claim(700, 5)), Strength::Indicative);
        assert!(missing_gates(&a.claim(700, 5))
            .iter()
            .any(|s| s.contains("分数会随元数据动")));
    }

    #[test]
    fn a_tiny_fpr_denominator_is_not_an_upper_bound() {
        // 20 件良性上量出 0‰ 只是"没测到假阳"，不是 1% 预算内的上界。
        let a = ModelAttestation {
            fpr_denominator: MIN_FPR_DENOMINATOR - 1,
            ..passing()
        };
        let c = a.claim(999, 20);
        assert_eq!(model_strength(&c), Strength::Indicative);
        assert!(missing_gates(&c)
            .iter()
            .any(|s| s.contains("FPR 是在太少的良性样本上")));
    }

    #[test]
    fn a_threshold_that_reaches_benign_files_at_block_tier_is_not_a_pass() {
        // §8.1zm 的真实形状，不是假想：读数假阳 1‰ 在 10‰ 预算内（第二关旧口径"过"），
        // 但那份阈值下有 7 件良性会被 `静态 + 满贡献` 推到 V3。红线是档位，不是读数。
        let a = ModelAttestation {
            fused_fp_files: 7,
            ..passing()
        };
        let c = a.claim(999, 20);
        assert_eq!(model_strength(&c), Strength::Indicative);
        assert!(
            missing_gates(&c)
                .iter()
                .any(|s| s.contains("会被合流推到阻断档")),
            "{:?}",
            missing_gates(&c)
        );

        // 没核对过（分母 0 或太小）与"核对过且是 0 件"不是一回事：前者不许当成后者。
        let b = ModelAttestation {
            fused_fp_denominator: MIN_FPR_DENOMINATOR - 1,
            ..passing()
        };
        assert!(
            missing_gates(&b.claim(999, 20))
                .iter()
                .any(|s| s.contains("融合档假阳没在足够多")),
            "{:?}",
            missing_gates(&b.claim(999, 20))
        );
    }

    #[test]
    fn to_tsv_round_trips_and_refuses_a_different_artifact() {
        let a = passing();
        let text = a.to_tsv();
        let back = ModelAttestation::parse(&text, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
            .expect("写侧与读侧必须共用同一份列序");
        assert_eq!(back, a, "parse(to_tsv(x)) 不等于 x ⇒ 有一侧的列序被改过");

        // 四项核对，逐项破坏一次：任何一项不符都必须整份拒收。
        let e =
            ModelAttestation::parse(&text, "别的模型", LAYOUT, &"a".repeat(64), &"b".repeat(64))
                .expect_err("换了 label 就是另一件东西");
        assert!(e.contains("加载进引擎的是"), "{e}");
        let e = ModelAttestation::parse(&text, LABEL, "r6-vec2", &"a".repeat(64), &"b".repeat(64))
            .expect_err("vec2 的主张配 vec3 的模型：列同名不同义");
        assert!(e.contains("列不同义"), "{e}");
        let e = ModelAttestation::parse(&text, LABEL, LAYOUT, &"c".repeat(64), &"b".repeat(64))
            .expect_err("模型字节换了，主张还写着旧的哈希");
        assert!(e.contains("不是给这件东西的"), "{e}");
        let e = ModelAttestation::parse(&text, LABEL, LAYOUT, &"a".repeat(64), &"d".repeat(64))
            .expect_err("校准表换了，阈值就不是这套表量出来的");
        assert!(e.contains("阈值不是这套表量出来的"), "{e}");
    }

    #[test]
    fn a_missing_or_duplicated_line_is_refused_not_defaulted() {
        let text = passing().to_tsv();
        // 缺 invariance 行（把实测整段删掉）：那正是"没有证据"，不能当"默认通过"。
        let stripped: String = text
            .lines()
            .filter(|l| !l.starts_with("invariance\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let e = ModelAttestation::parse(&stripped, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
            .expect_err("缺实测必须报错");
        assert!(e.contains("invariance"), "{e}");

        // 同一行写两遍（两个不同的数）：不许"后写的覆盖前写的"。
        let dup = format!("{text}threshold\t700\n");
        let e = ModelAttestation::parse(&dup, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
            .expect_err("一份发布物里同一个键出现两次就是两份主张");
        assert!(e.contains("出现了多次"), "{e}");

        // 认不出的键（将来的格式或手改的注释行没打 #）：宁缺勿猜。
        let odd = format!("{text}whatever\t1\n");
        assert!(
            ModelAttestation::parse(&odd, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
                .expect_err("不认得的键不能忽略")
                .contains("不认得的键")
        );

        // 分子不在分母里：那是手改过数字的直接证据。
        let bogus = text.replace(
            &format!("invariance\t200\t200\t198\t198\t5\t{VARIANTS_DECISIVE}"),
            &format!("invariance\t200\t500\t499\t198\t5\t{VARIANTS_DECISIVE}"),
        );
        assert_ne!(bogus, text, "替换没生效 ⇒ 这条测试什么都没测");
        assert!(
            ModelAttestation::parse(&bogus, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
                .expect_err("decisive > pairs 不可能来自测量")
                .contains("分子不在分母里")
        );
    }

    /// 旧口径的主张必须**装载得进来**（已签的那份不能因为格式升号就变成读不出的文件），
    /// 但它其中的"有信息量"含贴顶对 ⇒ 第一关没有可判定带证据，只能落回询问档。
    /// 这条测试守的是"兼容"与"不许把旧数字重新解释成新证据"两件事的边界。
    #[test]
    fn a_legacy_invariance_claim_loads_but_carries_no_decisive_evidence() {
        let a = passing();
        let new = a.to_tsv();
        let old = new.replace(
            &format!("invariance\t200\t200\t198\t198\t5\t{VARIANTS_DECISIVE}"),
            &format!("invariance\t200\t200\t198\t198\t5\t{VARIANTS_LEGACY}"),
        );
        assert_ne!(old, new, "替换没生效 ⇒ 这条测试什么都没测");
        let back = ModelAttestation::parse(&old, LABEL, LAYOUT, &"a".repeat(64), &"b".repeat(64))
            .expect("旧口径的主张必须仍然能装载");
        let p = back.invariance.expect("旧主张有 invariance 行");
        assert_eq!(p.decisive, 0, "旧列 2/3 是 informative，不是可判定带");
        assert_eq!(p.decisive_within, 0);
        assert_eq!(p.within_tol, 198, "全体口径的读数仍然保留");
        let c = back.claim(999, 20);
        assert_eq!(model_strength(&c), Strength::Indicative);
        assert!(
            missing_gates(&c).iter().any(|s| s.contains("旧口径")),
            "{:?}",
            missing_gates(&c)
        );
    }

    #[test]
    fn every_missing_gate_is_reported_rather_than_the_first_one() {
        // 运维要看全缺哪些才能补；只报第一条会让人补了一项还不过。
        let a = ModelAttestation {
            model: "bad".to_string(),
            surface: InputSurface::Metadata,
            invariance: None,
            threshold_permille: 0,
            fpr_permille: 900,
            fpr_denominator: 0,
            fused_fp_files: 3,
            fused_fp_denominator: 0,
            trees_sha256: "e".repeat(64),
            cal_sha256: "f".repeat(64),
            layout: "r6-vec3".to_string(),
            regression: String::new(),
        };
        let miss = missing_gates(&a.claim(0, 0));
        assert_eq!(miss.len(), 4, "{miss:?}");
        assert!(miss.iter().all(|s| s.starts_with("第")), "{miss:?}");
    }
}
