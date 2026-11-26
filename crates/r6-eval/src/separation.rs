//! 分数轴的**分离度**测量（报告 v1.0 §8.1，M5-0 的主体）。
//!
//! 为什么要有这一层：现在能看到的只有两个数 —— 恶意侧最高 295、良性侧最高 240。
//! 它们长得像"快达标了"，实际只说明**这条轴还没有区分力**（两侧差 55‰，而门槛就落在这条缝里）。
//! 把两侧放进同一个坐标系要算的是三样东西：AUC、**给定误报预算下的真阳性率**、双阈值之间的
//! 灰区尺寸。这三样都是纯算术，所以集中写在这里 —— 散在 CLI 与测试里各写一遍，就会各错一遍，
//! 而"分离度算错"在报表里长得和"分离度低"一模一样。
//!
//! 三条纪律：
//! 1. **全整数**（千分制 + 有理数），一个浮点都不许出现。浮点会让 Rust 与 CPython 两份实现
//!    在小数末位上"看起来不一样"，而对账要的是**同一个有理数**（外部对账见 `tools/separation_oracle.py`）。
//! 2. **这一层不改任何判决**：它只测量。校准动作的边界在 §5.2 B1（只动阈值/校准表、只在 V1/V2 内、
//!    单次有上限），把测量写成施压就是把评测台变成了判决出口。
//! 3. **不许为了让数字好看而换判据**：门槛、命中方向（`score ≥ t` 算命中）、并列怎么计
//!    （U 统计量的半分计）全部写死在这里，并由 CPython 独立复算同一份定义。

/// 千分制的基数（分数与比率都用它）。
pub const PERMILLE: u128 = 1000;

/// 一个精确的有理数。刻意**不约分**：分子分母是"数了多少对"，约分后会丢掉样本量信息
/// （9/12 与 3/4 是同一个值，但前者告诉你只有 4 件恶意样本 —— 那决定了这个数字能不能信）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ratio {
    pub num: u128,
    pub den: u128,
}

impl Ratio {
    pub fn new(num: u128, den: u128) -> Option<Self> {
        if den == 0 {
            None
        } else {
            Some(Ratio { num, den })
        }
    }

    /// 向下取整的千分值。**floor 而不是 round**：报表里的每个千分数都要能被读者复算，
    /// 四舍五入会让 "误报 ≤1%" 变成 "实际 1.04% 但显示 1.0%"。
    pub fn permille(&self) -> u16 {
        ((self.num * PERMILLE) / self.den) as u16
    }

    /// `num/den`，供对账用（CPython 侧打印同样两个整数，比较用交叉相乘而不是字符串相等）。
    pub fn render(&self) -> String {
        format!("{}/{}", self.num, self.den)
    }
}

/// 一侧分布的可读摘要。取分位数而不是均值：均值会被一两个离群样本拖着走，
/// 而"用户会不会被打扰"取决于 p95/p99 与最大值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dist {
    pub n: usize,
    pub min: u16,
    pub p50: u16,
    pub p90: u16,
    pub p95: u16,
    pub p99: u16,
    pub max: u16,
}

impl Dist {
    /// 从**任意顺序**的样本构造（内部自己排序，避免调用方忘了排序就量出假的位次）。
    pub fn from_scores(scores: &[u16]) -> Option<Dist> {
        if scores.is_empty() {
            return None;
        }
        let mut s = scores.to_vec();
        s.sort_unstable();
        Some(Dist {
            n: s.len(),
            min: s[0],
            p50: percentile(&s, 500)?,
            p90: percentile(&s, 900)?,
            p95: percentile(&s, 950)?,
            p99: percentile(&s, 990)?,
            max: s[s.len() - 1],
        })
    }
}

/// 最近秩分位数：`idx = ceil(p·n/1000) - 1`（p=1000 ⇒ 最后一个；p=0 视为 p=1）。
/// 输入必须是**已排序**切片 —— 这里不重排，因为它在同一次测量里被反复调用。
pub fn percentile(sorted: &[u16], p_permille: u16) -> Option<u16> {
    if sorted.is_empty() {
        return None;
    }
    let p = p_permille.max(1) as usize;
    let n = sorted.len();
    // ceil(p*n/1000) —— 整数 div_ceil，不引入浮点
    let rank = (p * n).div_ceil(PERMILLE as usize);
    let idx = rank.saturating_sub(1).min(n - 1);
    Some(sorted[idx])
}

/// 与 `percentile` 同一定义，但**接受任意顺序**的输入（内部排序）。
/// 分成两个函数是因为耗时序列也要按同一口径取分位数，而让调用方各排一次序
/// 就会有人忘 —— 忘了之后量出来的不是"最慢的那些"，是"路径里最后的那些"。
pub fn percentile_sorted(values: &[u16], p_permille: u16) -> Option<u16> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_unstable();
    percentile(&v, p_permille)
}

/// AUC（受纳者工作特征曲线下面积），用 Mann–Whitney U 精确算成有理数。
///
/// 定义写死：`AUC = P(恶意分数 > 良性分数) + ½·P(相等)`。并列给半分是 U 统计量的标准计法，
/// **不能省** —— 千分制下并列很常见（大量文件都停在同一个结构性分数上），
/// 把并列算成"不算命中"会系统性低估分离度，算成"算命中"会高估。
pub fn auc(mal: &[u16], ben: &[u16]) -> Option<Ratio> {
    if mal.is_empty() || ben.is_empty() {
        return None;
    }
    let mut b = ben.to_vec();
    b.sort_unstable();
    let mut greater: u128 = 0;
    let mut equal: u128 = 0;
    for &m in mal {
        let lo = b.partition_point(|&x| x < m);
        let hi = b.partition_point(|&x| x <= m);
        // 命中 = 这个恶意分数**压过**了几个良性分数 ⇒ 比它小的那些（`lo` 个）。
        // 写成 `b.len() - hi`（比它大的那些）就是一句"把两侧对调了"的假 AUC ——
        // 它是本模块第一版真实的错法，被 CPython 的独立实现当场抓到：两份实现给出的数
        // 恰好互补（0.43 与 0.57），而这种互补在只看一位小数的报表里几乎看不出来。
        greater += lo as u128;
        equal += (hi - lo) as u128;
    }
    // 半分计：分子分母同乘 2，全程整数
    Ratio::new(
        greater * 2 + equal,
        2u128 * mal.len() as u128 * ben.len() as u128,
    )
}

/// 一个误报预算下的操作点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operating {
    /// 命中判据是 `score >= threshold`。
    pub threshold: u16,
    pub tpr: Ratio,
    pub fpr: Ratio,
    /// 该预算下**是否存在至少抓到一件**的阈值。`false` 是这一层最重要的输出：
    /// 它意味着"把误报压进预算"与"抓到东西"在这条轴上不能同时成立。
    pub catches_anything: bool,
}

/// 命中数/总数（`score >= t`）。
fn hit_ratio(sorted: &[u16], t: u16) -> Ratio {
    let hit = sorted.len() - sorted.partition_point(|&x| x < t);
    Ratio {
        num: hit as u128,
        den: sorted.len() as u128,
    }
}

/// 在"良性侧误报率 ≤ `max_fpr_permille`‰"的前提下，给出**最敏感**（阈值最低）的那个操作点。
///
/// 候选阈值只取**观察到的分数值**：曲线是在样本上画的，凭空插一个没出现过的分数等于自造操作点。
/// 若连最高的观察阈值都超预算，就报"全部观察值之上"（`max+1`）那个退化点 —— 检出 0、误报 0，
/// `catches_anything = false`。这条退化路径必须打印出来而不是返回 None，
/// 因为"没有可用阈值"正是 M5-0 要对当前轴说的那句话。
pub fn operating_point(mal: &[u16], ben: &[u16], max_fpr_permille: u16) -> Option<Operating> {
    if mal.is_empty() || ben.is_empty() {
        return None;
    }
    let mut m = mal.to_vec();
    m.sort_unstable();
    let mut b = ben.to_vec();
    b.sort_unstable();

    let mut cands: Vec<u16> = m.clone();
    cands.extend_from_slice(&b);
    cands.sort_unstable();
    cands.dedup();

    for &t in &cands {
        let fpr = hit_ratio(&b, t);
        if fpr.permille() <= max_fpr_permille {
            let tpr = hit_ratio(&m, t);
            return Some(Operating {
                threshold: t,
                tpr,
                fpr,
                catches_anything: tpr.num > 0,
            });
        }
    }
    // 没有一个观察阈值满足预算：抬到所有观察值之上
    let top = cands.last().copied().unwrap_or(0);
    Some(Operating {
        threshold: top.saturating_add(1),
        tpr: Ratio {
            num: 0,
            den: m.len() as u128,
        },
        fpr: Ratio {
            num: 0,
            den: b.len() as u128,
        },
        catches_anything: false,
    })
}

/// 双阈值之间的灰区（`[lo, hi)`）。落点在 §4.3 的 DL 门控上，所以它是吞吐与检出的耦合点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrayZone {
    pub lo: u16,
    pub hi: u16,
    pub mal_in: usize,
    pub mal_total: usize,
    pub ben_in: usize,
    pub ben_total: usize,
}

impl GrayZone {
    pub fn measure(mal: &[u16], ben: &[u16], lo: u16, hi: u16) -> GrayZone {
        let in_band = |v: u16| v >= lo && v < hi;
        GrayZone {
            lo,
            hi,
            mal_in: mal.iter().filter(|&&v| in_band(v)).count(),
            mal_total: mal.len(),
            ben_in: ben.iter().filter(|&&v| in_band(v)).count(),
            ben_total: ben.len(),
        }
    }

    /// 灰区占该侧的比例（千分制）。
    pub fn mal_permille(&self) -> Option<u16> {
        Ratio::new(self.mal_in as u128, self.mal_total as u128).map(|r| r.permille())
    }
    pub fn ben_permille(&self) -> Option<u16> {
        Ratio::new(self.ben_in as u128, self.ben_total as u128).map(|r| r.permille())
    }
}

/// 直方图的一个桶（宽 `width` 的千分值区间 `[lo, lo+width)`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    pub lo: u16,
    pub mal: usize,
    pub ben: usize,
}

/// 分桶计数。上界取到 `cap`（含），桶宽默认 50‰。
pub fn histogram(mal: &[u16], ben: &[u16], width: u16, cap: u16) -> Vec<Bucket> {
    let width = width.max(1);
    let n = (cap as usize + width as usize) / width as usize;
    let mut out = vec![
        Bucket {
            lo: 0,
            mal: 0,
            ben: 0,
        };
        n
    ];
    for (i, bk) in out.iter_mut().enumerate() {
        bk.lo = (i * width as usize) as u16;
    }
    let put = |v: u16, is_mal: bool, out: &mut Vec<Bucket>| {
        let idx = ((v.min(cap) as usize) / width as usize).min(out.len() - 1);
        if is_mal {
            out[idx].mal += 1;
        } else {
            out[idx].ben += 1;
        }
    };
    for &v in mal {
        put(v, true, &mut out);
    }
    for &v in ben {
        put(v, false, &mut out);
    }
    out
}

/// 一次完整测量。字段全部可复算 —— 报表里任何一个数都要能被 `tools/separation_oracle.py` 独立得到。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Separation {
    pub mal: Dist,
    pub ben: Dist,
    pub auc: Ratio,
    pub points: Vec<(u16, Operating)>,
    pub grey: GrayZone,
    pub hist: Vec<Bucket>,
    /// 两侧都不为空时才存在；留出来是为了让 CLI 能把"空输入"报成一条结论而不是 panic。
    pub n_mal: usize,
    pub n_ben: usize,
}

impl Separation {
    /// `budgets`：误报预算（千分制），例如 `[10, 1]` = 1% 与 0.1%。
    /// `lo`/`hi`：灰区上下沿（引擎 `prompt_min` 与评测门）。
    pub fn measure(
        mal: &[u16],
        ben: &[u16],
        budgets: &[u16],
        lo: u16,
        hi: u16,
        hist_width: u16,
        hist_cap: u16,
    ) -> Option<Separation> {
        Some(Separation {
            mal: Dist::from_scores(mal)?,
            ben: Dist::from_scores(ben)?,
            auc: auc(mal, ben)?,
            points: budgets
                .iter()
                .filter_map(|&p| operating_point(mal, ben, p).map(|o| (p, o)))
                .collect(),
            grey: GrayZone::measure(mal, ben, lo, hi),
            hist: histogram(mal, ben, hist_width, hist_cap),
            n_mal: mal.len(),
            n_ben: ben.len(),
        })
    }

    /// 人读报表。每一行都带**分母**：`12 件`与 `6164 件`上的同一个千分数不是一个可信度。
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "  样本：恶意 {} 件 / 良性 {} 件\n",
            self.n_mal, self.n_ben
        ));
        for (name, d) in [("恶意", &self.mal), ("良性", &self.ben)] {
            s.push_str(&format!(
                "  {name} 分布：min={min} p50={p50} p90={p90} p95={p95} p99={p99} max={max}（n={}）\n",
                d.n,
                min = d.min,
                p50 = d.p50,
                p90 = d.p90,
                p95 = d.p95,
                p99 = d.p99,
                max = d.max,
            ));
        }
        s.push_str(&format!(
            "  AUC = {} = {}‰   （0.5 = 完全没有区分力；这条数是两侧能不能被同一条线分开的度量）\n",
            self.auc.render(),
            self.auc.permille()
        ));
        for (budget, o) in &self.points {
            s.push_str(&format!(
                "  误报预算 {budget}‰：门槛={thr} 真阳={tpr}（{tprm}‰） 假阳={fpr}（{fprm}‰） {verdict}\n",
                thr = o.threshold,
                tpr = o.tpr.render(),
                tprm = o.tpr.permille(),
                fpr = o.fpr.render(),
                fprm = o.fpr.permille(),
                verdict = if o.catches_anything {
                    "可用"
                } else {
                    "**该预算内没有任何阈值能抓到东西**"
                }
            ));
        }
        s.push_str(&format!(
            "  灰区 [{lo},{hi})：恶意 {mi}/{mt}（{mp}‰） 良性 {bi}/{bt}（{bp}‰） —— 这一档既是 DL 门控的触发集，也是用户被打扰的候选集\n",
            lo = self.grey.lo,
            hi = self.grey.hi,
            mi = self.grey.mal_in,
            mt = self.grey.mal_total,
            mp = self.grey.mal_permille().unwrap_or(0),
            bi = self.grey.ben_in,
            bt = self.grey.ben_total,
            bp = self.grey.ben_permille().unwrap_or(0),
        ));
        // 直方图只在"两侧都有东西"的区间上打印，否则 20 行全 0 会把结论埋掉
        let width = self
            .hist
            .get(1)
            .map(|b| b.lo.saturating_sub(self.hist[0].lo))
            .unwrap_or(50)
            .max(1);
        s.push_str(&format!("  分布（每桶宽 {width}‰，只列非零桶）：\n"));
        for b in &self.hist {
            if b.mal == 0 && b.ben == 0 {
                continue;
            }
            s.push_str(&format!(
                "    {:>4}–{:>4}  恶意 {:>5}  良性 {:>6}\n",
                b.lo,
                b.lo.saturating_add(width - 1),
                b.mal,
                b.ben
            ));
        }
        s
    }

    /// 机器可比对的一行式输出（CPython 侧按同样的键打印，门禁脚本比数值不比措辞）。
    pub fn render_machine(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "AUC {} {} {}\n",
            self.auc.num,
            self.auc.den,
            self.auc.permille()
        ));
        s.push_str(&format!(
            "DIST mal {} {} {} {} {} {} {}\n",
            self.mal.n,
            self.mal.min,
            self.mal.p50,
            self.mal.p90,
            self.mal.p95,
            self.mal.p99,
            self.mal.max
        ));
        s.push_str(&format!(
            "DIST ben {} {} {} {} {} {} {}\n",
            self.ben.n,
            self.ben.min,
            self.ben.p50,
            self.ben.p90,
            self.ben.p95,
            self.ben.p99,
            self.ben.max
        ));
        for (budget, o) in &self.points {
            s.push_str(&format!(
                "OP {} {} {} {} {} {} {}\n",
                budget, o.threshold, o.tpr.num, o.tpr.den, o.fpr.num, o.fpr.den, o.catches_anything
            ));
        }
        s.push_str(&format!(
            "GREY {} {} {} {} {} {}\n",
            self.grey.lo,
            self.grey.hi,
            self.grey.mal_in,
            self.grey.mal_total,
            self.grey.ben_in,
            self.grey.ben_total,
        ));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(num: u128, den: u128) -> Ratio {
        Ratio::new(num, den).unwrap()
    }

    #[test]
    fn ratio_permille_floors_instead_of_rounding() {
        assert_eq!(r(1, 3).permille(), 333);
        assert_eq!(r(2, 3).permille(), 666);
        assert_eq!(r(3, 4).permille(), 750);
        // 0.9995 必须显示成 999 而不是 1000：报表里"≤1%"不许被四舍五入撑成可达标
        assert_eq!(r(9995, 10000).permille(), 999);
        assert_eq!(Ratio::new(1, 0), None);
    }

    #[test]
    fn auc_is_one_when_the_two_sides_do_not_overlap() {
        assert_eq!(
            auc(&[500, 700, 900], &[10, 20, 30]),
            Some(r(18, 18)),
            "完全分开时 AUC 必须是 1；分子分母不约分是故意的（分母带着样本量）"
        );
    }

    #[test]
    fn auc_is_half_when_everything_ties() {
        assert_eq!(auc(&[500, 500], &[500, 500]), Some(r(4, 8)));
    }

    #[test]
    fn ties_get_half_credit_and_that_is_the_only_defensible_choice() {
        // 一对里：mal=3 vs ben=3 是并列（½），mal=3 vs ben=2 是命中（1）⇒ 1.5/2 = 3/4
        assert_eq!(auc(&[3], &[3, 2]), Some(r(3, 4)));
        // 反证：若并列计 0，这里会是 2/4；若计 1，会是 4/4。两个都不对，
        // 而千分制下并列极多（大量文件停在同一个结构性分数上），计错一侧就是系统性偏差。
        assert_ne!(auc(&[3], &[3, 2]), Some(r(2, 4)));
        assert_ne!(auc(&[3], &[3, 2]), Some(r(4, 4)));
    }

    #[test]
    fn auc_reacts_only_to_the_pairing_not_to_ordering_or_size() {
        // 把恶意侧整体抬高，AUC 必须单调不减 —— 这条测的是"排序敏感"而不是绝对值
        let low = auc(&[100, 101], &[200, 300]).unwrap();
        let high = auc(&[250, 350], &[200, 300]).unwrap();
        assert!(low.permille() < high.permille());
        // 完全相同的两侧 ⇒ 恰好 0.5（不含任何信息）
        let same = vec![7u16, 3, 9, 3];
        assert_eq!(auc(&same, &same), Some(r(2 * 8, 2 * 16)));
    }

    #[test]
    fn swapping_the_two_sides_complements_the_auc() {
        let m = [5u16, 9];
        let b = [1u16, 7];
        let f = auc(&m, &b).unwrap();
        let g = auc(&b, &m).unwrap();
        // 无并列时两侧对调必须互补（和为 1）。这条专治"数错了哪一侧"：
        // 本模块第一版把"压过几个良性"写成了"被几个良性压过"，两份打印各自都像是
        // 一个 0.4～0.6 之间的合理数字，只有独立第二实现（CPython 暴力配对）能看出来。
        assert_eq!((f.num, f.den), (6, 8));
        assert_eq!(f.num + g.num, f.den);
    }

    #[test]
    fn empty_inputs_are_reported_not_paniced() {
        assert_eq!(auc(&[], &[1, 2]), None);
        assert_eq!(auc(&[1, 2], &[]), None);
        assert_eq!(operating_point(&[], &[1], 10), None);
        assert_eq!(Dist::from_scores(&[]), None);
        assert_eq!(percentile(&[], 500), None);
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let s = [1u16, 2, 3, 4];
        assert_eq!(percentile(&s, 500), Some(2)); // ceil(0.5·4)-1 = 1
        assert_eq!(percentile(&s, 950), Some(4)); // ceil(3.8)-1 = 3
        assert_eq!(percentile(&s, 1000), Some(4));
        assert_eq!(percentile(&s, 1), Some(1));
        assert_eq!(
            percentile(&s, 0),
            Some(1),
            "p=0 当 p=1 用，不许返回 None 让调用方各猜"
        );
    }

    #[test]
    fn dist_sorts_for_itself() {
        // 故意给乱序输入：如果内部不排序，min/max 会静默取到首尾元素
        let d = Dist::from_scores(&[300, 10, 900, 500]).unwrap();
        // 排序后 [10,300,500,900]：最近秩 p50 = 第 ceil(0.5·4)=2 个 = 300（**不是**中位数平均的 400，
        // 也不是第 3 个 500）。这个口径与 tools/separation_oracle.py 完全一致，两份实现各自独立实现过。
        assert_eq!((d.min, d.p50, d.p95, d.max), (10, 300, 900, 900));
        assert_eq!(
            d.p90, 900,
            "p90 的秩 = ceil(0.9·4) = 4 ⇒ 第 4 个（4 个点里它只能取到最大的）"
        );
        assert_eq!(d.n, 4);
    }

    #[test]
    fn percentile_sorted_does_the_sorting_the_caller_might_forget() {
        // 耗时序列就是这种输入：调用方手里是"来路顺序"，不是"大小顺序"
        let v = [5u16, 1, 9, 3];
        assert_eq!(percentile_sorted(&v, 500), Some(3));
        assert_eq!(percentile_sorted(&v, 990), Some(9));
        assert_eq!(percentile_sorted(&v, 1000), Some(9));
        assert_eq!(percentile_sorted(&[], 500), None);
    }

    #[test]
    fn operating_point_chooses_the_most_sensitive_threshold_inside_the_budget() {
        let mal = [100u16, 300, 500];
        let ben = [100u16, 200, 300, 400, 500];
        // 预算 200‰：t=500 时假阳 1/5=200‰ 正好达标，且这是满足预算的最低阈值
        let o = operating_point(&mal, &ben, 200).unwrap();
        assert_eq!(o.threshold, 500);
        assert_eq!((o.fpr.num, o.fpr.den), (1, 5));
        assert_eq!((o.tpr.num, o.tpr.den), (1, 3));
        assert!(o.catches_anything);
    }

    #[test]
    fn a_budget_that_admits_nothing_says_so_instead_of_returning_a_pretty_number() {
        let mal = [100u16, 300, 500];
        let ben = [100u16, 200, 300, 400, 500];
        // 预算 1‰（千分之一）：良性侧 5 件，任何观察阈值上的假阳至少 1/5=200‰ ⇒ 无解
        let o = operating_point(&mal, &ben, 1).unwrap();
        assert!(
            !o.catches_anything,
            "这条退化路径必须被显式说出：当前轴上'压住误报'与'抓到东西'不能同时成立"
        );
        assert_eq!((o.tpr.num, o.fpr.num), (0, 0));
        assert_eq!(
            o.threshold, 501,
            "退化点是最高观察值之上，不是 0 —— 0 会被读成'门槛很低'"
        );
    }

    #[test]
    fn hit_ratio_counts_at_or_above_the_threshold() {
        let s = [1u16, 2, 2, 3];
        assert_eq!(hit_ratio(&s, 2), r(3, 4));
        assert_eq!(hit_ratio(&s, 4), r(0, 4));
    }

    #[test]
    fn gray_zone_is_a_half_open_band() {
        let mal = [299u16, 300, 399, 400];
        let ben = [100u16, 350];
        let g = GrayZone::measure(&mal, &ben, 300, 400);
        assert_eq!(g.mal_in, 2, "299 不算，400 也不算：[lo,hi) 是半开");
        assert_eq!(g.ben_in, 1);
        assert_eq!(g.mal_permille(), Some(500));
        assert_eq!(g.ben_permille(), Some(r(1, 2).permille()));
    }

    #[test]
    fn histogram_buckets_and_saturates_at_the_cap() {
        let h = histogram(&[49, 50, 999], &[0, 1, 51], 50, 1000);
        assert_eq!(
            h[0],
            Bucket {
                lo: 0,
                mal: 1,
                ben: 2
            }
        );
        assert_eq!(
            h[1],
            Bucket {
                lo: 50,
                mal: 1,
                ben: 1
            }
        );
        let total: usize = h.iter().map(|b| b.mal + b.ben).sum();
        assert_eq!(total, 6, "分桶不许丢样本");
    }

    #[test]
    fn measure_needs_both_sides_and_carries_the_denominators() {
        assert!(Separation::measure(&[], &[1], &[10], 300, 400, 50, 1000).is_none());
        let s = Separation::measure(&[500u16], &[10u16], &[10, 1], 300, 400, 50, 1000).unwrap();
        assert_eq!(s.n_mal, 1);
        assert_eq!(s.points.len(), 2, "两个预算都给一个操作点（哪怕是退化点）");
        let text = s.render();
        assert!(text.contains("恶意 1 件"), "{text}");
        assert!(text.contains("AUC"), "{text}");
    }

    #[test]
    fn machine_lines_are_parseable_and_do_not_rely_on_wording() {
        let s =
            Separation::measure(&[500u16, 100], &[10u16, 200], &[10], 300, 400, 50, 1000).unwrap();
        let m = s.render_machine();
        let auc_line = m.lines().find(|l| l.starts_with("AUC ")).unwrap();
        let f: Vec<&str> = auc_line.split_whitespace().collect();
        // 4 个配对里 3 个命中、0 个并列 ⇒ U = 3 ⇒ 6/8（**不约分**，分母带的是配对总数）
        assert_eq!(&f[1..4], ["6", "8", "750"].as_ref(), "{m}");
        // 行序稳定（门禁脚本按前缀取行，一旦有人重排字段就会红而不是静默错比）
        let keys: Vec<&str> = m
            .lines()
            .map(|l| l.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(keys, vec!["AUC", "DIST", "DIST", "OP", "GREY"]);
    }
}
