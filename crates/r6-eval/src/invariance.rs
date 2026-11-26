//! §4.3.2 第 4 条的实测：**只改元数据**不得改变模型读数。
//!
//! 这条测量是 §4.6 第一关的**判据**，不是它的注释。原因写在 `model_gate` 里：
//! 一个吃整文件字节的模型天然也看得见时间戳与节名，所以"输入含内容"并不蕴含
//! "分数来自内容"。要证明后者，只能把成对的元数据变体喂进去，量分数动不动。
//!
//! 分母是**对数**（一个原文件 + 它的每个元数据变体算一对），不是文件数：
//! 一个文件可能贡献 4 对（改时间戳、改节名、改校验和、加尾部数据），
//! 把它们混在分母里会让"每类变体各测了多少"看不见。
//!
//! **两种容差同时出数**（§8.5-F1 ④，起因是 §8.1zb 把"只写绝对 5‰"记成文档缺陷）：
//! 绝对口径 `|Δ| ≤ tol_permille`，相对口径 `|Δ| ≤ max(tol_permille, tol_rel_permille×原读数)`。
//! 这两个数**不是两关**：`max()` 恒 ≥ 绝对容差，所以相对口径永远是**更宽**的那一个，
//! `within_rel ≥ within_tol` 是数学必然而非测量结果。它存在的意义只有一个 ——
//! 让人看见"这次通过有多少来自容差宽松度"。两个数一致 ⇒ 结论不依赖宽松度；
//! 差得远 ⇒ 那些对被宽松度救回来了，得说清它们是高分段的读数（量化噪声）还是别的。
//! **判据仍然是绝对那一个**（引擎侧的 `model_gate::MAX_INVARIANCE_TOL_PERMILLE` 只认 5‰；
//! 放宽它属于产品决策，要走报告修订而不是在这里多算一个数）。
//!
//! **地板与天花板同形**（§8.1abt，2026-10-30）：`base = 0` 的"0 变成 0"不算证据；`base = 1000`
//! （概率刻度顶端）的"1000 变成 1000"同样什么也没证明 —— 变体只能往下走，分数被刻度压住。
//! 实测：Dike 恶意探针全部贴顶，三种只改元数据的编辑让原始分动最多 1 563 点而概率一直是 1000；
//! 同一套编辑把未饱和样本从 18‰ 推到 819‰。
//!
//! **M9-23 起判据只认可判定带**（`51–949‰`）：地板（≤50‰）与天花板（≥950‰）各只剩 ≤50‰
//! 的余量，5‰ 的绝对容差在这两段没有分辨率。旧的"有信息量"（`base > 0`）口径把 Dike 探针
//! 以 995‰ 判过，而同一套编辑在未饱和样本上把概率推动了 801‰ —— 那不是不变性，是饱和。
//! 旧主张文件仍可解析（`model_gate` 把它的 `decisive` 记为 0），但它因此**不再构成证据**。

use crate::adversarial::variants;

/// "贴 floor 的低分段"这条线的含义：原读数 ≤ 50‰ 时，`|Δ| ≤ 5‰` 允许读数变成 11 倍。
/// §8.1zb 记下的正是这个口子（System32 上 978‰ 那批多数落在 1–3‰）。
/// 它**不是**一条新判据 —— 相对口径管不到它（`max()` 在这里就等于绝对容差），
/// 所以只能把这一段单独数出来，让"整体比例很高"这句话能被拆开看。
pub const LOW_BASE_PERMILLE: u16 = 50;

/// "贴天花板"那条线：概率刻度是千分制，**1000 就是顶**。
///
/// 原读数贴顶时，变体只能往下走，"1000 变成 1000"与"0 变成 0"是同一类假绿 ——
/// 分数被刻度压住，不是分数来自内容。2026-10-30 的实测（§8.1abt）：Dike 恶意探针
/// 全部 1000‰，三种只改元数据的编辑让**原始分**动最多 1 563 点而概率一直是 1000；
/// 同一套编辑用在未饱和的 MB 样本上把 18‰ 推到了 819‰。所以这一档必须单独数。
pub const CEILING_BASE_PERMILLE: u16 = 1000;

/// 可判定带的**上界**（不含）：原读数 ≥ 950‰ 时只剩 ≤50‰ 余量，与地板带（≤50‰）对称，
/// 5‰ 的绝对容差在这一段同样几乎没有分辨率。
///
/// **第一关的判据只认可判定带（51–949‰）里的对**：两端夹死的"没动"都不算内容不变性。
/// 这是 M9-23 的口径修订（2026-10-30）：旧口径只排除 `base = 0`，于是 Dike 探针（min 952‰）
/// 以 995‰ "通过"，而同一套编辑在未饱和样本上把概率推动了 801‰。
pub const HIGH_BASE_PERMILLE: u16 = 950;

/// 一次元数据变体测量的累计结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// 参与测量的文件数（分母之一：说明这些对来自多少个不同文件）。
    pub files: usize,
    /// 成对数（**只有这个数够大，比例才有意义**）。
    pub pairs: usize,
    /// **绝对口径**（`|Δ| ≤ tol_permille`）的对数 —— 这一列才是判据。
    pub within_tol: usize,
    /// **相对口径**（`|Δ ≤ max(tol_permille, tol_rel_permille×base)`）的对数。
    /// 口径更宽，所以它只能用来量"宽松度救回了多少对"，不能用来宣称过了第一关。
    pub within_rel: usize,
    /// 容差口径（千分制，绝对）。报告写的是 5‰；换成更宽的口径就不能声称满足 §4.3.2-4。
    pub tol_permille: u16,
    /// 容差口径（千分制的**相对**量：50 = 5% × 原读数）。0 = 这一档没测。
    pub tol_rel_permille: u16,
    /// 低分段那条线（见 [`LOW_BASE_PERMILLE`]）。由 `measure` 写入；手搓的 `Summary` 为 0
    /// = 不计数，**默认值不会假装量过**。
    pub low_base_permille: u16,
    /// 原读数在 `(0, low_base_permille]` 的对数（有信息量里最容易被绝对容差放过的那一段）。
    pub low_base: usize,
    /// 低分段里满足**绝对**口径的对数。
    pub low_base_within: usize,
    /// 原读数贴顶（= [`CEILING_BASE_PERMILLE`]）的对数：它们**有信息量**（base > 0），
    /// 但在天花板处"没动"证明不了分数来自内容（§8.1abt 的 995‰ 就是这么来的）。
    pub saturated: usize,
    /// 贴顶的对里，差 ≤ 绝对容差的数量。
    pub saturated_within: usize,
    /// 原读数 ≥ [`HIGH_BASE_PERMILLE`] 的对数（含贴顶）：这一段只有 ≤50‰ 余量，**不进判据**。
    pub high_base: usize,
    /// 高分段里满足**绝对**口径的对数。
    pub high_base_within: usize,
    /// 原读数在**可判定带**（`LOW_BASE_PERMILLE < base < HIGH_BASE_PERMILLE`，即 51–949‰）
    /// 的对数。**判据只看这一列**：地板与天花板两端的"没动"都没有分辨率。
    pub decisive: usize,
    /// 可判定带里满足**绝对**口径的对数。
    pub decisive_within: usize,
    /// 可判定带里满足**相对**口径的对数（只用于看宽松度，不是第二条通过路径）。
    pub decisive_within_rel: usize,
    /// 最坏的一对差多少 —— 平均值会骗人，这一列不会。
    pub max_abs_delta: u16,
    /// 最坏那一对的（文件, 变体名）。
    pub worst: Option<(String, String)>,
    /// **有信息量的对数**：原文件读数不在最低锚点（>0）的那些对。
    ///
    /// 这一项在 M9-23 之后**只是诊断**：第一关的判据是 [`Summary::decisive`]（51–949‰），
    /// 因为"有信息量"仍包含贴顶的对，而"1000 变成 1000"与"0 变成 0"同形。
    /// 它保留下来是为了把"两端各多少对"印清楚，不再进判据。
    pub informative: usize,
    /// 有信息量的对里，差 ≤ 容差的数量（诊断，不是判据）。
    pub informative_within: usize,
    /// 有信息量的对里，差 ≤ **相对**容差的数量（同样只用于看宽松度）。
    pub informative_within_rel: usize,
}

impl Summary {
    /// 千分制比例（**绝对口径**，判据看这一列）。分母为 0 ⇒ 0，**不是 100%**（没测过不等于全都通过）。
    pub fn ratio_permille(&self) -> u32 {
        if self.pairs == 0 {
            return 0;
        }
        (self.within_tol as u64 * 1000 / self.pairs as u64).min(u32::MAX as u64) as u32
    }

    /// 千分制比例（**相对口径**，只用来看宽松度救回多少对）。
    pub fn ratio_rel_permille(&self) -> u32 {
        if self.pairs == 0 {
            return 0;
        }
        (self.within_rel as u64 * 1000 / self.pairs as u64).min(u32::MAX as u64) as u32
    }

    /// 相对容差对这一对允许的最大差值：`max(绝对, tol_rel‰ × 原读数)`。
    /// `tol_rel_permille = 0` 时它退化成绝对容差 —— 于是"相对口径"这一列不再是另一条宽松的路，
    /// 这也是"没设就不计数"的写法（默认值不假装量过）。
    pub fn allowed_rel(&self, base: u16) -> u16 {
        let rel = (self.tol_rel_permille as u32 * base as u32 / 1000) as u16;
        self.tol_permille.max(rel)
    }

    /// 记一个变体的读数。`base` = **原文件**的读数（千分制）：
    /// 它同时决定这一对算不算"有信息量"（`base > 0`）与相对容差允许多少。
    pub fn record(&mut self, name: &str, variant: &str, base: u16, delta: u16) {
        self.pairs += 1;
        let abs_ok = delta <= self.tol_permille;
        if abs_ok {
            self.within_tol += 1;
        }
        if delta <= self.allowed_rel(base) {
            self.within_rel += 1;
        }
        if base > 0 {
            self.informative += 1;
            if abs_ok {
                self.informative_within += 1;
            }
            if delta <= self.allowed_rel(base) {
                self.informative_within_rel += 1;
            }
            if base <= self.low_base_permille {
                self.low_base += 1;
                if abs_ok {
                    self.low_base_within += 1;
                }
            }
            if base >= CEILING_BASE_PERMILLE {
                self.saturated += 1;
                if abs_ok {
                    self.saturated_within += 1;
                }
            }
            if base >= HIGH_BASE_PERMILLE {
                self.high_base += 1;
                if abs_ok {
                    self.high_base_within += 1;
                }
            } else if base > self.low_base_permille {
                self.decisive += 1;
                if abs_ok {
                    self.decisive_within += 1;
                }
                if delta <= self.allowed_rel(base) {
                    self.decisive_within_rel += 1;
                }
            }
        }
        if delta > self.max_abs_delta {
            self.max_abs_delta = delta;
            self.worst = Some((name.to_string(), variant.to_string()));
        }
    }

    /// 有信息量那批的比例（千分制，绝对口径）。分母为 0 ⇒ 0，**不是 100%**。
    pub fn informative_ratio_permille(&self) -> u32 {
        if self.informative == 0 {
            return 0;
        }
        (self.informative_within as u64 * 1000 / self.informative as u64).min(u32::MAX as u64)
            as u32
    }

    /// 有信息量那批在**相对口径**下的比例（与上一条的差 = 宽松度救回的对数）。
    pub fn informative_ratio_rel_permille(&self) -> u32 {
        if self.informative == 0 {
            return 0;
        }
        (self.informative_within_rel as u64 * 1000 / self.informative as u64).min(u32::MAX as u64)
            as u32
    }

    /// 低分段（原读数 ≤ `low_base_permille`）在绝对口径下的比例；没这一档时返回 `None`。
    pub fn low_base_ratio_permille(&self) -> Option<u32> {
        if self.low_base == 0 {
            return None;
        }
        Some(
            (self.low_base_within as u64 * 1000 / self.low_base as u64).min(u32::MAX as u64) as u32,
        )
    }

    /// 可判定带（51–949‰）的比例（千分制，绝对口径）。**这是第一关的判据**。
    /// 分母为 0 ⇒ 0 **且按"无法判定 = 不过"处理**，不是 100%。
    pub fn decisive_ratio_permille(&self) -> u32 {
        if self.decisive == 0 {
            return 0;
        }
        (self.decisive_within as u64 * 1000 / self.decisive as u64).min(u32::MAX as u64) as u32
    }

    /// 可判定带在**相对**口径下的比例（只用于看宽松度）。
    pub fn decisive_ratio_rel_permille(&self) -> u32 {
        if self.decisive == 0 {
            return 0;
        }
        (self.decisive_within_rel as u64 * 1000 / self.decisive as u64).min(u32::MAX as u64) as u32
    }

    /// 高分段（≥950‰）在绝对口径下的比例；没这一档时返回 `None`。
    pub fn high_base_ratio_permille(&self) -> Option<u32> {
        if self.high_base == 0 {
            return None;
        }
        Some(
            (self.high_base_within as u64 * 1000 / self.high_base as u64).min(u32::MAX as u64)
                as u32,
        )
    }

    /// 人类可读的一行结论，带分母与限定 —— 没有分母的百分比在这里没有意义。
    ///
    /// **判据看 `decisive_*`**：只数可判定带（51–949‰）里的对，且只看绝对口径。
    /// 地板（≤50‰）与天花板（≥950‰）两端的"没动"都没有分辨率；全体比例与相对口径
    /// 只作诊断。相对口径那一句必须自己说清它更宽 —— 两个数并排印的时候，读者要能
    /// 看出哪个才算数。
    pub fn verdict(&self, min_pairs: usize, min_ratio_permille: u32) -> String {
        let floor = self.pairs - self.informative; // base = 0
        let low = self.low_base; // 1..=50
        let high = self.high_base; // >=950
        let rel = format!(
            "；相对口径（≤max({tol_abs}‰, {tol_rel}‰×原读数)）全体 {}‰、可判定带 {}‰ —— \
             这一列口径更宽，只用来量宽松度，不是第二条通过路径",
            self.ratio_rel_permille(),
            self.decisive_ratio_rel_permille(),
            tol_abs = self.tol_permille,
            tol_rel = self.tol_rel_permille
        );
        let ceiling = match self.saturated {
            0 => String::new(),
            n => format!(
                "；贴顶（原读数 = {}‰）{}/{} 对 —— 1000 变成 1000 与 0 变成 0 同形，\
                 这一段通过不代表分数来自内容（§8.1abt）",
                CEILING_BASE_PERMILLE, self.saturated_within, n
            ),
        };
        if self.decisive < min_pairs {
            return format!(
                "{} 个文件：可判定带（{}–{}‰）的对数 {}（要 ≥{min_pairs}）⇒ 第一关不过、无法判定，\
                 按不过处理；其余 {} 对夹在两端（{} 对原读数为 0、{} 对 ≤{}‰、{} 对 ≥{}‰）—— \
                 两端的'没动'都不算内容不变性{}{}",
                self.files,
                self.low_base_permille + 1,
                HIGH_BASE_PERMILLE - 1,
                self.decisive,
                self.pairs,
                floor,
                low,
                self.low_base_permille,
                high,
                HIGH_BASE_PERMILLE,
                rel,
                ceiling
            );
        }
        let r = self.decisive_ratio_permille();
        format!(
            "{} 个文件：可判定带（{}–{}‰）{} 对里 {} 对差 ≤{}‰ ⇒ {r}‰（判据 ≥{min_ratio_permille}‰）⇒ {}；\
             全体 {} 对（{} 对原读数为 0、{} 对 ≤{}‰、{} 对 ≥{}‰）比例 {}‰{}{}{}{}",
            self.files,
            self.low_base_permille + 1,
            HIGH_BASE_PERMILLE - 1,
            self.decisive,
            self.decisive_within,
            self.tol_permille,
            if r >= min_ratio_permille {
                "第一关通过"
            } else {
                "第一关不过：分数会随元数据变"
            },
            self.pairs,
            floor,
            low,
            self.low_base_permille,
            high,
            HIGH_BASE_PERMILLE,
            self.ratio_permille(),
            if let Some((f, v)) = &self.worst {
                format!("；最坏 {f} 的 {v} 差 {}‰", self.max_abs_delta)
            } else {
                String::new()
            },
            rel,
            match self.low_base_ratio_permille() {
                Some(lr) if self.low_base > 0 => format!(
                    "；贴 floor 低分段（原读数 ≤{}‰）{}/{} 对 ⇒ {lr}‰ —— §8.1zb 的口径缺陷就在这一段：\
                     这里通过不代表分数没被推动",
                    self.low_base_permille, self.low_base_within, self.low_base
                ),
                _ => String::new(),
            },
            ceiling
        )
    }
}

/// 遍历一批真实字节，把每个文件的**只改可控字段**变体喂给 `score`。
///
/// `score` 返回 `None` = 这个字节流读不出数（不是 PE / 解析失败）。读不出的对**不进分母**：
/// 把"没测到"算成"分数没变"会让比例虚高，那正是这条测量要避免的那类假绿。
///
/// `tol_rel_permille` 是相对口径的系数（50 = 5% × 原读数），与绝对口径一起**同时出数**；
/// 判据只看绝对的那一列（见模块头）。
pub fn measure<'a, I, S>(
    items: I,
    tol_permille: u16,
    tol_rel_permille: u16,
    mut score: S,
) -> Summary
where
    I: IntoIterator<Item = (String, &'a [u8])>,
    S: FnMut(&[u8]) -> Option<u16>,
{
    let mut out = Summary {
        tol_permille,
        tol_rel_permille,
        low_base_permille: LOW_BASE_PERMILLE,
        ..Default::default()
    };
    for (name, bytes) in items {
        let base = match score(bytes) {
            Some(v) => v,
            None => continue,
        };
        let mut counted = 0usize;
        for v in variants(bytes).into_iter().filter(|v| v.mutable_only) {
            let alt = match score(&v.bytes) {
                Some(x) => x,
                None => continue,
            };
            out.record(
                &name,
                v.name,
                base,
                alt.saturating_sub(base).max(base.saturating_sub(alt)),
            );
            counted += 1;
        }
        if counted > 0 {
            out.files += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use r6_hash::sha256;

    /// 夹具：优先真文件，退路用 r6-pe 的合成镜像（与 `adversarial::tests::base()` 同法，
    /// 不再自己手搓 PE 头 —— 手搓的头很容易"能解析但不是同一个东西"）。
    fn base() -> Vec<u8> {
        let root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let p = root.join(r"System32\kernel32.dll");
        if p.is_file() {
            return std::fs::read(&p).expect("可读");
        }
        r6_pe::synthetic_pe_for_test()
    }

    /// **字节敏感**的读数：任何一个字节被动过都会跳。它模拟的是"这个模型看元数据"，
    /// 于是第一关必须判它不过 —— 这条测试测的是探针本身有没有鉴别力。
    /// 取值 1–999：避开 0 是**夹具纪律**（0 会被判成 floor 饱和，让这条测试变成 1/1000 概率的假红）。
    fn byte_sensitive(bytes: &[u8]) -> u16 {
        let h = sha256(bytes);
        u16::from_le_bytes([h.bytes()[0], h.bytes()[1]]) % 999 + 1
    }

    #[test]
    fn the_probe_rejects_a_scorer_that_depends_on_mutable_bytes() {
        let b = base();
        let s = measure(vec![("x".to_string(), b.as_slice())], 5, 50, |x| {
            Some(byte_sensitive(x))
        });
        assert!(s.pairs >= 1, "夹具要能产出可变字段变体");
        assert_eq!(s.within_tol, 0, "字节敏感读数不可能差 ≤5‰");
        assert_eq!(s.ratio_permille(), 0);
        // verdict 此时说的是"对数不够，无法判定" —— 这也是"不过"，但不是因为模型坏。
        // 所以这条测试要断言的是**计数本身**：读数非 0 ⇒ 每对都算有信息量。
        assert_eq!(s.informative, s.pairs, "读数非 0 ⇒ 每对都算有信息量");
        assert_eq!(s.informative_within, 0, "一对都没保住");
        assert_eq!(
            s.decisive_within, 0,
            "可判定带里的对一对都没保住（不在带里则 decisive=0，同样不给分）"
        );
        assert!(s.decisive <= s.informative);
        assert_eq!(s.decisive_ratio_permille(), 0, "样本够的话就是明确不过");
        assert!(
            s.verdict(3, 950).contains("第一关不过"),
            "分母够时必须说明不过：{}",
            s.verdict(3, 950)
        );
    }

    /// 反面对照：**恒定 0 分**（什么都不看）必须"全对都不动"。
    /// 但它同时是 floor 的极端情形：`decisive` 必须为 0 ⇒ `verdict` 要说"无法判定"，
    /// **不能**说"第一关通过"。这条测试守的就是那个漏洞：
    /// 一个把所有文件都压到 0 的模型，全体比例是 1000‰，可它什么也没证明。
    #[test]
    fn a_constant_zero_scorer_is_invariant_but_not_informative() {
        let b = base();
        let s = measure(vec![("x".to_string(), b.as_slice())], 5, 50, |_| Some(0));
        assert_eq!(s.pairs, s.within_tol, "恒定读数 ⇒ 一对都不该超出容差");
        assert_eq!(s.ratio_permille(), 1000, "全体比例看着是满分");
        assert_eq!(s.informative, 0, "原读数全是 0 ⇒ 没有一对有信息量");
        assert_eq!(s.informative_ratio_permille(), 0, "0 分母不能读成 100%");
        assert_eq!(s.decisive, 0, "全贴 floor ⇒ 可判定带为空");
        assert_eq!(s.decisive_ratio_permille(), 0, "0 分母不能读成 100%");
        assert_eq!(
            s.low_base, 0,
            "floor 上的对不进低分段：它们连'有信息量'都不是"
        );
        assert!(
            s.verdict(20, 950).contains("无法判定"),
            "floor 饱和时必须拒绝下结论：{}",
            s.verdict(20, 950)
        );
        assert_eq!(s.max_abs_delta, 0);
    }

    /// 恒定但**非 0** 的读数（比如永远 500‰）：落在可判定带里，且真的不动 ⇒ 判通过。
    /// 这一条与上一条只差一个常数，正好把"floor 饱和"与"确实不变"这两种情形分开。
    #[test]
    fn a_constant_nonzero_scorer_is_informative_and_passes() {
        let b = base();
        let s = measure(vec![("x".to_string(), b.as_slice())], 5, 50, |_| Some(500));
        assert_eq!(s.informative, s.pairs);
        assert_eq!(s.informative_ratio_permille(), 1000);
        assert_eq!(s.decisive, s.pairs, "500‰ 在可判定带里 ⇒ 每对都进判据");
        assert_eq!(s.decisive_ratio_permille(), 1000);
        assert_eq!(s.saturated, 0, "500‰ 不是天花板，不该进贴顶计数");
        assert_eq!(s.high_base, 0, "500‰ 不在高分段");
        assert_eq!(
            s.decisive_ratio_rel_permille(),
            1000,
            "读数真的没动时，两种口径必须给同一个数 —— 相对口径不该凭空加分"
        );
        assert!(
            s.verdict(1, 950).contains("第一关通过"),
            "{}",
            s.verdict(1, 950)
        );
    }

    #[test]
    fn small_denominator_is_reported_as_not_measured_not_as_pass() {
        let mut s = Summary {
            files: 1,
            pairs: 4,
            within_tol: 4,
            within_rel: 4,
            tol_permille: 5,
            max_abs_delta: 0,
            worst: None,
            informative: 4,
            informative_within: 4,
            informative_within_rel: 4,
            decisive: 4,
            decisive_within: 4,
            decisive_within_rel: 4,
            ..Default::default()
        };
        assert_eq!(s.ratio_permille(), 1000);
        assert!(
            s.verdict(20, 950).contains("无法判定"),
            "{}",
            s.verdict(20, 950)
        );
        s.pairs = 200;
        s.informative = 200;
        s.informative_within = 200;
        s.informative_within_rel = 200;
        s.decisive = 200;
        s.decisive_within = 200;
        s.decisive_within_rel = 200;
        s.within_tol = 200;
        s.within_rel = 200;
        assert!(
            s.verdict(20, 950).contains("第一关通过"),
            "{}",
            s.verdict(20, 950)
        );
    }

    #[test]
    fn zero_pairs_is_zero_percent_not_hundred() {
        let s = Summary::default();
        assert_eq!(s.ratio_permille(), 0, "没测过不能当成通过");
        assert_eq!(
            s.ratio_rel_permille(),
            0,
            "相对口径同样不能把 0 分母读成满分"
        );
        assert_eq!(
            s.low_base_ratio_permille(),
            None,
            "没数过低分段就不能报这一档"
        );
        assert!(s.verdict(20, 950).contains("无法判定"));
    }

    #[test]
    fn worst_pair_is_kept_because_averages_hide_outliers() {
        let mut s = Summary {
            tol_permille: 5,
            tol_rel_permille: 50,
            low_base_permille: LOW_BASE_PERMILLE,
            ..Default::default()
        };
        // (原读数, 差)：a 对有信息量且没动；b 对动了 400‰；c 对原读数为 0 ⇒ 不进有信息量的分母。
        s.record("a.exe", "mutable_ts_cksum", 500, 1);
        s.record("b.exe", "mutable_section_names", 600, 400);
        s.record("c.exe", "mutable_only_all", 0, 2);
        assert_eq!(s.pairs, 3);
        assert_eq!(s.within_tol, 2, "400‰ 那对不能算在容差内");
        assert_eq!(s.informative, 2, "原读数为 0 的那对不进有信息量的分母");
        assert_eq!(s.informative_within, 1, "有信息量的两对里只有一对没动");
        assert_eq!(s.informative_ratio_permille(), 500, "500‰ ⇒ 第一关不过");
        assert_eq!(s.decisive, 2, "500/600 都在可判定带里");
        assert_eq!(s.decisive_within, 1);
        assert_eq!(s.decisive_ratio_permille(), 500, "判据看这一列");
        assert_eq!(s.max_abs_delta, 400);
        assert_eq!(s.worst.as_ref().unwrap().0, "b.exe");
        assert_eq!(s.worst.as_ref().unwrap().1, "mutable_section_names");
        assert_eq!(
            s.low_base, 0,
            "500/600 都不在低分段；base=0 那对连有信息量都不是"
        );
        assert_eq!(s.high_base, 0, "500/600 也不在高分段");
        // 三段互斥：可判定带 + 两端 = 有信息量的全部，没有第四类。
        assert_eq!(
            s.low_base + s.high_base + s.decisive,
            s.informative,
            "分段必须覆盖全部有信息量的对"
        );
    }

    /// **相对口径的算术必须自己说清它是更宽的那一个**：`max(绝对, 5%×原读数)` 恒 ≥ 绝对容差，
    /// 所以"相对也通过"永远不是一条独立的证据。这条测试钉住三件事：
    /// 高分段被宽松度救回的对会分开记账、低分段救不回（`max` 在那里就等于绝对）、
    /// 没设相对口径时那一列**退化**成绝对而不是"全都通过"。
    #[test]
    fn the_relative_bound_is_only_ever_looser_and_says_so() {
        let mut s = Summary {
            tol_permille: 5,
            tol_rel_permille: 50,
            low_base_permille: LOW_BASE_PERMILLE,
            ..Default::default()
        };
        assert_eq!(s.allowed_rel(900), 45, "900‰ 的原读数允许 5% = 45‰");
        assert_eq!(
            s.allowed_rel(1),
            5,
            "1‰ 的原读数：5% 是 0.05‰，max 取绝对容差 ⇒ 低分段拿不到任何宽松度"
        );
        s.record("hi.exe", "mutable_only_all", 900, 20);
        s.record("lo.exe", "mutable_only_all", 1, 5);
        s.record("bad.exe", "mutable_ts_cksum", 900, 500);
        assert_eq!(s.within_tol, 1, "绝对口径下只有 base=1、Δ=5 那对算'没动'");
        assert_eq!(
            s.within_rel, 2,
            "相对口径把 base=900、Δ=20（允许 45）那对救回来了"
        );
        assert!(
            s.within_rel > s.within_tol,
            "两个数不同才说明这次通过依赖宽松度"
        );
        assert_eq!(
            s.decisive, 2,
            "两个 900‰ 的对在可判定带；base=1 那对在低分段"
        );
        assert_eq!(
            s.decisive_within, 0,
            "可判定带的两对在绝对口径下都动了（20‰ 与 500‰）"
        );
        assert_eq!(
            s.decisive_ratio_rel_permille(),
            500,
            "宽松度救回的正是 900‰、Δ=20 那对；判据列仍是 0/2"
        );
        let v = s.verdict(1, 950);
        assert!(
            v.contains("只用来量宽松度，不是第二条通过路径"),
            "结论行必须自己声明这一点：{v}"
        );
        // 没设相对口径 ⇒ 那一列必须与绝对列完全一致（不能凭空多出一个更好的数）。
        let mut d = Summary {
            tol_permille: 5,
            ..Default::default()
        };
        d.record("hi.exe", "mutable_only_all", 900, 20);
        assert_eq!(d.within_rel, d.within_tol);
        assert_eq!(d.allowed_rel(900), 5);
    }

    /// §8.1zb 记下的口径缺陷：**1‰ 变成 6‰ 满足"差 ≤5‰"，但那是六倍的变化**。
    /// 绝对口径看不出这是假绿，相对口径也救不了（低分段 `max` 就等于绝对）。
    /// 所以这一段只能单独数出来 —— 这条测试测的是"数出来了没有"。
    #[test]
    fn the_low_band_is_counted_separately() {
        let mut s = Summary {
            tol_permille: 5,
            tol_rel_permille: 50,
            low_base_permille: LOW_BASE_PERMILLE,
            ..Default::default()
        };
        s.record("floor.exe", "mutable_ts_cksum", 3, 5);
        s.record("floor2.exe", "mutable_section_names", 1, 4);
        s.record("top.exe", "mutable_only_all", 800, 3);
        assert_eq!(s.within_tol, 3, "三对在绝对口径下都'没动'");
        assert_eq!(s.informative_ratio_permille(), 1000, "整体比例看着完美");
        assert_eq!(
            s.low_base, 2,
            "只有原读数 ≤{LOW_BASE_PERMILLE}‰ 的两对算低分段"
        );
        assert_eq!(s.low_base_within, 2);
        assert_eq!(s.low_base_ratio_permille(), Some(1000));
        assert_eq!(s.decisive, 1, "800‰ 那对在可判定带；低分段两对不进判据");
        assert_eq!(s.decisive_within, 1);
        assert_eq!(
            s.low_base + s.high_base + s.decisive,
            s.informative,
            "分段必须覆盖全部有信息量的对"
        );
        let v = s.verdict(1, 950);
        assert!(
            v.contains("贴 floor 低分段") && v.contains("这里通过不代表分数没被推动"),
            "低分段必须被点名：{v}"
        );
    }

    /// 天花板与地板同形（§8.1abt）：**恒定 1000 分**的读数"一对都不动"，但这一段通过
    /// 什么也证明不了 —— 变体只能往下走，分数被刻度顶住了。M9-23 起这一档**不进判据**：
    /// 这条测试守的是"贴顶的对被单独数出来、结论行点名、且不能判通过"。
    #[test]
    fn a_constant_ceiling_scorer_is_counted_as_saturated() {
        let b = base();
        let s = measure(vec![("x".to_string(), b.as_slice())], 5, 50, |_| Some(1000));
        assert_eq!(s.informative, s.pairs);
        assert_eq!(s.informative_ratio_permille(), 1000, "读数确实没动");
        assert_eq!(s.saturated, s.pairs, "每一对都贴顶，必须单独数出来");
        assert_eq!(s.saturated_within, s.pairs);
        assert_eq!(s.high_base, s.pairs, "贴顶的对全部落在高分段");
        assert_eq!(s.decisive, 0, "贴顶 ⇒ 可判定带为空");
        assert_eq!(s.decisive_ratio_permille(), 0, "0 分母不能读成 100%");
        let v = s.verdict(1, 950);
        assert!(
            v.contains("贴顶（原读数 = 1000‰）") && v.contains("不代表分数来自内容"),
            "天花板必须被点名：{v}"
        );
        assert!(
            !v.contains("第一关通过") && v.contains("无法判定"),
            "贴顶探针不能判通过：{v}"
        );
    }

    /// 999 不是顶：贴顶计数只认 `base >= CEILING_BASE_PERMILLE`，
    /// 否则"差 1‰ 也算饱和"会把口径放大成没有边。
    #[test]
    fn only_the_exact_ceiling_counts_as_saturated() {
        let mut s = Summary {
            tol_permille: 5,
            tol_rel_permille: 50,
            low_base_permille: LOW_BASE_PERMILLE,
            ..Default::default()
        };
        s.record("a.exe", "mutable_ts_cksum", 999, 0);
        s.record("b.exe", "mutable_section_names", 1000, 50);
        s.record("c.exe", "mutable_only_all", 1000, 0);
        assert_eq!(s.saturated, 2);
        assert_eq!(s.saturated_within, 1, "动了 50‰ 的那对不算'没动'");
        assert_eq!(s.high_base, 3, "999 与 1000 都在 ≥950‰ 的高分段");
        assert_eq!(s.decisive, 0, "999 离顶只剩 1‰ 余量，不该算可判定");
        let v = s.verdict(1, 950);
        assert!(v.contains("贴顶（原读数 = 1000‰）1/2 对"), "{v}");
        assert!(v.contains("无法判定"), "高分段全饱和 ⇒ 不能下结论：{v}");
    }

    /// 判据的**两条边界**必须画在它自己声明的位置：低分段上沿 50 不进、51 进；
    /// 高分段下沿 950 不进、949 进。差一‰ 就改变分母，是这条测试要钉住的东西。
    #[test]
    fn the_decisive_band_draws_both_boundaries_where_it_says_it_does() {
        let mut s = Summary {
            tol_permille: 5,
            tol_rel_permille: 50,
            low_base_permille: LOW_BASE_PERMILLE,
            ..Default::default()
        };
        s.record("lo50.exe", "mutable_ts_cksum", 50, 0);
        s.record("d51.exe", "mutable_ts_cksum", 51, 0);
        s.record("d949.exe", "mutable_ts_cksum", 949, 0);
        s.record("hi950.exe", "mutable_ts_cksum", 950, 0);
        assert_eq!(s.informative, 4);
        assert_eq!(s.low_base, 1);
        assert_eq!(s.high_base, 1);
        assert_eq!(s.decisive, 2);
        assert_eq!(s.decisive_within, 2);
        assert_eq!(
            s.low_base + s.high_base + s.decisive,
            s.informative,
            "三段互斥且覆盖全部有信息量的对"
        );
        let v = s.verdict(2, 950);
        assert!(v.contains("可判定带（51–949‰）2 对里 2 对"), "{v}");
        assert!(v.contains("第一关通过"), "{v}");
        assert!(
            v.contains("1 对 ≤50‰") && v.contains("1 对 ≥950‰"),
            "两端各多少对必须印出来：{v}"
        );
    }

    /// `measure` 的口径：解析不出来的文件**不进分母**。
    /// 这条测试针对的是一个真实风险 —— 把"读不出数"当成"分数没变"，比例会虚高到像通过。
    #[test]
    fn unscorable_inputs_are_excluded_from_the_denominator() {
        let pe = base();
        let junk = vec![0u8; 64];
        let mut calls = 0usize;
        let s = measure(
            vec![
                ("good".to_string(), pe.as_slice()),
                ("junk".to_string(), junk.as_slice()),
            ],
            5,
            50,
            |b| {
                calls += 1;
                if b.len() > 0x300 {
                    Some(10)
                } else {
                    None
                }
            },
        );
        assert_eq!(s.files, 1, "读不出的那个文件不该算进来");
        assert!(s.pairs >= 1);
        assert_eq!(s.ratio_permille(), 1000, "固定读数 ⇒ 所有差都是 0");
        assert!(calls > 2, "变体确实被喂进了 score（{calls} 次调用）");
    }
}
