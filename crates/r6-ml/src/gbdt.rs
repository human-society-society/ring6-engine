//! **树模型 + 校准表 + 特征名**绑成一个可下发的整体（M5-3，报告 §7.9.2、§8.1f/g）。
//!
//! 为什么要有这个类型，而不是让调用方自己拿三样东西：这三样各自都能解析成功，
//! 而**配错了不会报错**。模型说自己是 `r6-vec3`、校准表说自己属于 `r6-vec1`、
//! 或者模型要 328 维而内置布局只有 316 维 —— 每一种都照样出一个漂亮的分数，
//! 只是那个分数没有意义。所以装载期一次性钉死，任何一条不符就整体拒载。
//!
//! 第三条约束是**命名**：布局必须有内置的特征名表，否则拒载。理由是判决纪律
//! （§7.9.2 第 4 条）—— 证据链里要写的是"哪几维把它推上去的"，写不出名字的特征
//! 只能进分数不能进证据，而"分数说 400‰、证据一片空白"正是黑箱判决的形状。
//! `r6-vec1`（328 维）没有 Rust 侧名表，所以它只能用于离线对账（`tests/gbdt_export.rs`），
//! 不能进引擎；这不是遗漏，是那条纪律的直接后果。
//!
//! 判决纪律照旧：概率 → 校准贡献，`cap < BLOCK_MIN`（表在装载期强制），
//! 引擎侧固定发 `Indicative`。本模块只交分与解释，**不交判决**。

use crate::calibration::CalibrationTable;
use crate::layouts::LayoutDef;
use crate::trees::{Attribution, TreeEnsemble};
use crate::{layouts, MlError, MAX_EXPLAIN};

/// 一次推理的完整读数：分数、解释、以及"这份解释站不站在不可变事实上"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// 定点原始分（与 [`TreeEnsemble::predict_raw`] 同一个值）。
    pub raw: i64,
    /// 归因的起点（所有树根节点值之和）。`Σ 归因 + base == raw`。
    pub base: i64,
    /// 千分制概率。
    pub probability_permille: u16,
    /// 校准表换算出的引擎贡献（千分制，`≤ cap < BLOCK_MIN`）。
    pub contribution: u16,
    /// Top-K 特征贡献（名字 + 定点归因值），顺序唯一（|值| 降序、同分按列序）。
    pub top: Vec<(String, i32)>,
    /// 正向归因里**可控列**（由所装载布局的 [`LayoutDef::is_mutable`] 判定）占多少，千分制。
    pub mutable_share_permille: u16,
    /// 正向归因合计。为 0 时 `mutable_share_permille` 没有意义，判据要用它兜底。
    pub positive_sum: i64,
}

impl Reading {
    /// 这份读数的正向依据**全部**来自攻击者可单方改写的列 —— 引擎据此把贡献标成
    /// `mutable_only`，于是它在融合层被 `MUTABLE_ONLY_CAP` 压住（"V2 以上必须有不可变依据"）。
    pub fn rests_only_on_mutable(&self) -> bool {
        self.positive_sum > 0 && self.mutable_share_permille >= 1000
    }
}

/// 参考时刻与布局必须自洽。
///
/// 声明了训练时刻（`ref_unix != 0`），布局里就必须**至少有一列**会用到它；否则那个
/// 时刻无处可用，说明训练侧和引擎侧对"哪些列依赖时间"的理解已经分叉。
/// 判据看名字前缀 `sig.` 而不看布局 id —— 布局 id 改过一次，再写死一次就是同一个坑。
pub fn ref_time_is_usable(ref_unix: i64, names: &[&str]) -> Result<(), String> {
    if ref_unix == 0 {
        return Ok(()); // 没声明时刻是合法状态：952/953 输出 0，与历史行为逐位相同
    }
    if names.iter().any(|n| n.starts_with("sig.")) {
        return Ok(());
    }
    Err(format!(
        "模型声明了训练参考时刻 {ref_unix}，但该布局没有任何 sig.* 列 —— \
         这个时刻无处可用，拒绝装载（要么补列，要么把它写成 0）"
    ))
}

/// 绑定好的三件套，外加它所属的**布局契约**。构造只有一条路：[`CalibratedTrees::parse`]。
///
/// 阶段 1 起 `def` 是唯一的契约来源：名字表、可变表、抽取器 id 全从它取，
/// 不再在 `names_for_layout` / `vec2::is_mutable` / `scan.rs` 三处各写一份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibratedTrees {
    ens: TreeEnsemble,
    cal: CalibrationTable,
    names: Vec<&'static str>,
    def: &'static LayoutDef,
}

// 布局名 → 内置契约。这一处故意**不**保留对旧 id `r6-vec2` 的兼容：
// 那一版布局里 256 个 `hist[i]` 是整个文件的字节分布，现在是节区原始数据的
// （§8.1zj）。列名没变、含义变了，而旧模型装载成功的表现是"照常出分、
// 分数偏掉、没人去查"。所以旧模型在这里必须**拒载**，换模型是一个有人处理的事件。
// 现在判据不再是硬编码的 id 比较，而是「注册表里有没有这一项」——
// 新增布局只需在 `layouts.rs::REGISTRY` 登记，这里不用跟着改。

impl CalibratedTrees {
    /// 装载并交叉校验。任一条不符 → 整体拒载（不做"少一样也能跑"的降级）。
    pub fn parse(model_text: &str, cal_text: &str) -> Result<Self, MlError> {
        let ens = TreeEnsemble::parse_compact(model_text)?;
        let cal = CalibrationTable::parse_compact(cal_text)?;
        // ① 表与模型必须属于同一个布局
        cal.matches_layout(&ens.layout)?;
        // ② 布局必须已在注册表登记（否则特征进不了证据链，也没有抽取器可用）
        let def: &'static LayoutDef =
            layouts::get(&ens.layout).ok_or_else(|| MlError::BadLine {
                line: 0,
                why: format!(
                    "布局 {} 没有内置特征名表 —— 无法命名的模型不进证据链（§7.9.2 第 4 条），拒载",
                    ens.layout
                ),
            })?;
        let names = def.names_vec();
        // ③ 维数必须与名表一致（模型少一维 = 每一维都张冠李戴）
        if names.len() != ens.n_features {
            return Err(MlError::BadLine {
                line: 0,
                why: format!(
                    "模型要 {} 维，布局 {} 有 {} 列 —— 拒载（补零会让分数照出、只是全错）",
                    ens.n_features,
                    ens.layout,
                    names.len()
                ),
            });
        }
        // ④ 声明了训练时刻，布局里却没有依赖时刻的列 —— 自相矛盾，拒载。
        //    判据用**名字**而不是布局 id：布局 id 换过一次（r6-vec3 → r6-vec1220），
        //    再写死一次等于又埋一个"改布局就静默失效"的坑。
        ref_time_is_usable(ens.ref_unix, &names).map_err(|why| MlError::BadLine { line: 0, why })?;
        Ok(Self {
            ens,
            cal,
            names,
            def,
        })
    }

    /// 推理 + 解释。`features.len()` 必须等于布局维数。
    pub fn read(&self, features: &[i64]) -> Result<Reading, MlError> {
        // 分数只走 `predict_raw` 这一条路：它是与 LightGBM 逐样本对过账的那条
        // （`tests/gbdt_export.rs`）。归因另算一次，用于证据；两者的一致性由
        // `Σ 归因 + base == raw` 钉住（debug 构建里断言，release 不付第二次的代价）。
        let raw = self.ens.predict_raw(features)?;
        let attr = self.ens.attribute(features)?;
        debug_assert_eq!(attr.total(), raw, "归因与分数不一致：解释会与判决各说各话");
        let probability_permille = self.ens.probability_permille(raw);
        let contribution = self.cal.contribution(probability_permille);
        let top = attr
            .top(MAX_EXPLAIN)
            .into_iter()
            .map(|(i, v)| {
                (
                    self.names[i].to_string(),
                    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                )
            })
            .collect();
        // 按**本模型所属布局**判可控列。外部训练包换特征集后，这道安全门不会
        // 再静默沿用 r6-vec3 那张表（G4）。
        let mutable_share_permille =
            attr.positive_share_where(|i| self.def.is_mutable(self.names[i]));
        Ok(Reading {
            raw,
            base: attr.base,
            probability_permille,
            contribution,
            top,
            mutable_share_permille,
            positive_sum: attr.positive_sum(),
        })
    }

    /// 训练时使用的参考时刻（Unix 秒；0 = 训练时没有时钟）。
    ///
    /// 只作为元数据：引擎**不**拿它覆盖扫描时刻（时钟规则是"谁扫描谁给时刻"）。
    /// 两个用途：证据里如实记账、以及陈旧告警（证书分布会随时间单向漂移）。
    pub fn reference_time(&self) -> i64 {
        self.ens.ref_unix
    }

    /// 证据里那一栏"模型"：模型名@版本 + 校准表名。校准表要跟着写，因为
    /// 同一个模型配不同的锚点会给出不同的贡献 —— 只写模型名，复核时对不上账。
    pub fn label(&self) -> String {
        format!(
            "{}@v{}+{}@v{}",
            self.ens.name, self.ens.version, self.cal.name, self.cal.version
        )
    }

    pub fn layout(&self) -> &str {
        &self.ens.layout
    }

    /// 引擎按这个 id 选择抽取器（`layouts::extract_for`）。
    /// `parse` 已经保证布局在册，所以这里不可能拿不到。
    pub fn extractor_id(&self) -> &'static str {
        self.def.extractor_id
    }

    /// 名字表摘要：训练侧 `feature_contract.json` 与内容包 manifest 用它对齐。
    pub fn names_sha256(&self) -> String {
        self.def.names_sha256()
    }

    pub fn n_features(&self) -> usize {
        self.ens.n_features
    }

    /// 贡献上限（装载期已强制 `< BLOCK_MIN`）。写进说明里，让人看见"模型最多能顶多少"。
    pub fn cap(&self) -> u16 {
        self.cal.cap()
    }

    /// 树数（工具与日志用：模型换了版本而树数没变、或反过来，都是值得看一眼的信号）。
    pub fn tree_count(&self) -> usize {
        self.ens.trees.len()
    }

    /// 锚点表的可读形式（`概率‰→贡献‰`），进说明文本。
    pub fn anchors_text(&self) -> String {
        self.cal
            .anchors()
            .iter()
            .map(|(lo, c)| format!("{lo}‰→{c}"))
            .collect::<Vec<_>>()
            .join("、")
    }

    /// 归因原样（离线对账与工具用；引擎只要 [`Reading`]）。
    pub fn attribute(&self, features: &[i64]) -> Result<Attribution, MlError> {
        self.ens.attribute(features)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 316 维、布局 `r6-vec3` 的单树模型：分裂在第 9 维（`coff.timestamp`，**可控列**）。
    /// `> 0` → 叶子 1（+5000）；`≤ 0` → 叶子 0（-1000）。
    const MUTABLE_SPLIT: &str = "ensemble\ttiny-model\t7\tr6-vec3\t316\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t9\t0\t-1\t-2\n\
leaf\t0\t0\t-1000\n\
leaf\t0\t1\t5000\n";

    /// 同形，但分裂在第 **58** 维（`hist[0]`，内容列）。
    /// 为什么不是第 0 维：那一维是 `general.size`，§8.1zj 实测之后它已经是**可控列**
    /// （末尾追加字节就能推高）。用它当"不可变依据"的例子会把这条测试变成一句假话。
    const IMMUTABLE_SPLIT: &str = "ensemble\ttiny-model\t7\tr6-vec3\t316\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t58\t0\t-1\t-2\n\
leaf\t0\t0\t-1000\n\
leaf\t0\t1\t5000\n";

    const CAL: &str =
        "calibration\ttiny-cal\t3\tr6-vec3\nanchor\t50\t100\nanchor\t200\t400\ncap\t400\n";

    fn features(set: &[(usize, i64)]) -> Vec<i64> {
        let mut v = vec![0i64; 316];
        for (i, x) in set {
            v[*i] = *x;
        }
        v
    }

    #[test]
    fn a_layout_without_a_name_table_is_refused() {
        let m = MUTABLE_SPLIT.replace("r6-vec3\t316", "r6-vec1\t316");
        let c = CAL.replace("r6-vec3", "r6-vec1");
        let e = CalibratedTrees::parse(&m, &c).unwrap_err();
        assert!(format!("{e}").contains("不进证据链"), "{e}");
    }

    /// **旧布局必须被大声拒绝**（§8.1zj 升号的唯一理由）。
    /// 沿用 `r6-vec2` 的话，旧模型装载全部成功、分数照常输出，只是 400 棵树在按
    /// 一个含义被换掉的列打分 —— 那属于"偏且不报错"，本项目最防不了也最不该犯的那类。
    #[test]
    fn the_superseded_layout_is_refused_not_silently_rescored() {
        let m = MUTABLE_SPLIT.replace("r6-vec3", "r6-vec2");
        let c = CAL.replace("r6-vec3", "r6-vec2");
        let e = CalibratedTrees::parse(&m, &c)
            .expect_err("声明 r6-vec2 的模型必须拒载，不许静默按新列打分");
        let msg = format!("{e}");
        assert!(msg.contains("r6-vec2"), "报错要把那个旧 id 说出来：{msg}");
        assert!(msg.contains("不进证据链"), "{msg}");
    }

    #[test]
    fn model_and_table_must_agree_on_the_layout() {
        let e =
            CalibratedTrees::parse(MUTABLE_SPLIT, &CAL.replace("r6-vec3", "r6-vec1")).unwrap_err();
        assert!(format!("{e}").contains("布局"), "{e}");
    }

    #[test]
    fn a_dimension_mismatch_is_refused_not_padded() {
        let m = MUTABLE_SPLIT.replace("r6-vec3\t316", "r6-vec3\t3");
        let e = CalibratedTrees::parse(&m, CAL).unwrap_err();
        assert!(format!("{e}").contains("维"), "{e}");
    }

    #[test]
    fn a_seven_field_model_has_no_reference_time() {
        // 旧 `.mod` 一个字节都不用改：没有第 8 字段 ⇒ ref_unix=0 ⇒ 952/953 输出 0，
        // 与加时钟之前逐位相同。这条是"改格式不伤旧件"的唯一证据。
        let t = CalibratedTrees::parse(MUTABLE_SPLIT, CAL).unwrap();
        assert_eq!(t.reference_time(), 0);
        // 装载后仍能正常打分（不是只装载成功、跑起来才炸）
        assert!(t.read(&features(&[(9, 1_000)])).is_ok());
    }

    #[test]
    fn a_reference_time_without_clock_columns_is_refused() {
        // r6-vec3 没有任何 sig.* 列 ⇒ 声明训练时刻自相矛盾。
        // 允许它会制造一个"以为用了时钟、其实无处可用"的静默错配。
        let m = MUTABLE_SPLIT.replacen("sigmoid\n", "sigmoid\t1795000000\n", 1);
        let e = CalibratedTrees::parse(&m, CAL).unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("sig."), "报错要指出缺的是哪类列：{msg}");
    }

    #[test]
    fn a_malformed_reference_time_is_refused() {
        let m = MUTABLE_SPLIT.replacen("sigmoid\n", "sigmoid\tabc\n", 1);
        let e = CalibratedTrees::parse(&m, CAL).unwrap_err();
        assert!(format!("{e}").contains("参考时刻"), "{e}");
    }

    #[test]
    fn reading_carries_score_explanation_and_the_mutable_judgement() {
        let t = CalibratedTrees::parse(MUTABLE_SPLIT, CAL).unwrap();
        assert_eq!(t.layout(), crate::vec2::LAYOUT);
        assert_eq!(t.n_features(), 316);
        assert_eq!(t.label(), "tiny-model@v7+tiny-cal@v3");
        assert_eq!(t.anchors_text(), "50‰→100、200‰→400");

        let r = t.read(&features(&[(9, 1_000)])).unwrap();
        assert_eq!(r.raw, 5000);
        assert_eq!(r.base, 2000); // mean(-1000, 5000)
        assert_eq!(r.probability_permille, 993); // sigmoid(5.0)
        assert_eq!(r.contribution, 400);
        // 证据必须写**列名**，不是下标
        assert_eq!(r.top, vec![("coff.timestamp".to_string(), 3000)]);
        assert_eq!(r.mutable_share_permille, 1000);
        assert!(
            r.rests_only_on_mutable(),
            "只有可控列在往上推，却没这么说：{r:?}"
        );

        // 同一形状，分裂在内容列（第 58 维 = `hist[0]`）上 ⇒ 正向依据不是可控的。
        // 这一维在 §8.1zj 之后**才真的**算内容：它现在只覆盖节区原始数据，
        // 追加 overlay 推不动它（由 vec2.rs 的 appended_overlay… 那条测试钉住）。
        let t2 = CalibratedTrees::parse(IMMUTABLE_SPLIT, CAL).unwrap();
        let r2 = t2.read(&features(&[(58, 1_000)])).unwrap();
        assert_eq!(r2.top, vec![("hist[0]".to_string(), 3000)]);
        assert_eq!(r2.mutable_share_permille, 0);
        assert!(!r2.rests_only_on_mutable());
    }

    #[test]
    fn below_the_lowest_anchor_the_model_says_nothing() {
        // 把右叶子改到 -9000：sigmoid(-9) ≈ 0.123‰，落在最低锚点（50‰）之下 ⇒ 贡献 0。
        // 这条钉住"模型不确定时不许贡献分数"——校准表的第一档以下必须是 0，不是小正数。
        let m = MUTABLE_SPLIT.replace("leaf\t0\t1\t5000", "leaf\t0\t1\t-9000");
        let t = CalibratedTrees::parse(&m, CAL).unwrap();
        let r = t.read(&features(&[(9, 1_000)])).unwrap();
        assert!(r.probability_permille < 50, "{:?}", r.probability_permille);
        assert_eq!(r.contribution, 0);
        // 没有正向归因时不许说"全是可控列撑的"
        assert!(!r.rests_only_on_mutable());
    }

    #[test]
    fn contribution_never_reaches_the_block_tier() {
        let t = CalibratedTrees::parse(MUTABLE_SPLIT, CAL).unwrap();
        // 概率扫满 0..=1000，贡献永远够不到阻断门槛（这条在表的装载期已强制，
        // 这里再从"读数"这一侧看一遍：引擎拿到的就是这个字段）
        for lo in [0u16, 49, 50, 199, 200, 999, 1000] {
            assert!(
                t.cal.contribution(lo) < crate::calibration::BLOCK_MIN,
                "{lo}"
            );
        }
        assert_eq!(t.cap(), 400);
    }

    #[test]
    fn wrong_length_input_is_an_error() {
        let t = CalibratedTrees::parse(MUTABLE_SPLIT, CAL).unwrap();
        assert!(t.read(&[0; 315]).is_err());
    }
}
