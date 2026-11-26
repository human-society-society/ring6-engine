//! **输入面实测**：把"哪些特征列是攻击者可动的"从一张手写表变成一个带分母的测量。
//!
//! # 为什么这一层必须存在
//!
//! §4.6 第一关要求"模型的分数来自内容，而不是来自攻击者可单方修改的字段"。
//! 判据的实现是 [`crate::invariance`]（成对的元数据变体，读数必须几乎不动），
//! 而**推理期那道封顶**（`r6-ml` 的 `mutable_share_permille` / `rests_only_on_mutable`，
//! 也就是 I13"V2 以上须含不可变依据"的输入）靠的是一张**手写的列名表**。
//! 手写表的问题不是它可能写错几个名字，而是**没有任何东西核对它**：
//! 表漏一列，那一列的可变依赖就被算成"不可变依据"，而读数看起来完全正常。
//!
//! 这一层就是那个核对：对每个文件生成"只改元数据"的变体（复用
//! [`crate::adversarial::variants`]，与 `invariance` 同一批编辑，不另造一套），
//! 逐列 diff 定点向量，得到**经验可变列集合**，再与手写表对账。
//!
//! # 口径
//!
//! - 分母是**对数**（一个文件 × 一类编辑 = 一对），与 `invariance` 同口径：
//!   按文件数算会让"每类编辑各测了多少"看不见。
//! - 这一层**只认索引**，不认识列名与布局 —— 名字属于 `r6-ml`，
//!   `r6-eval` 不依赖它（与 `invariance` 用闭包注入打分器是同一条纪律）。
//! - 差集分两个方向，两个都要印：**表外**（实测会动而表说不可变 ⇒ 判据被高估）与
//!   **表内没动到**（表说可变而这批编辑碰不到 ⇒ 不是错，但说明表里有些条目这批编辑验不了）。
//! - 比较器自己也要有牙：同一份向量与自己比必须 0 列（`identity_is_empty`），
//!   否则"动了几列"这个数没有意义。
//! - **生成器自己也要有牙**：变体的字节若与原件完全相同，这一对什么都没量到，
//!   却会把分母撑大、把读数显得更平静。`adversarial` 的每个编辑都用
//!   `get_mut(..)` / `pe_layout(..)` 做边界保护，偏移对不上时是**静默不改**，
//!   所以在真实语料上"改了个寂寞"是完全可能的（例如节名本来就叫 `.vmp1`、
//!   时间戳本来就是 0）。这种对必须**剔出分母并单独计数**，不能当成"0 列被动到"。

use std::collections::BTreeSet;

/// 两个定点向量之间**实际动了的列**（索引，升序）。长度不等时按较短的一侧对位，
/// 并把"长度不一致"这件事交给调用方记账（那是布局漂移，不是可变性）。
pub fn changed(a: &[i64], b: &[i64]) -> Vec<usize> {
    let n = a.len().min(b.len());
    (0..n).filter(|&i| a[i] != b[i]).collect()
}

/// 一类编辑的累计。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edit {
    pub name: String,
    /// 这一类编辑量了多少对。
    pub pairs: usize,
    /// 这一类编辑**至少动过一次**的列。
    pub hits: BTreeSet<usize>,
    /// 每列被多少对动到（用来看"偶尔动"与"每次都动"的差别）。
    pub per_column: Vec<(usize, usize)>,
}

impl Edit {
    /// 所有列的被命中次数之和 = **平均每对动到几列** × 对数。
    /// 这个数必须与 `hits.len()`（并集列数）分开印：并集是"跨文件累计有哪些列动过"，
    /// 平均才是"改一次元数据，单个文件的读数动了多少"。二者差一个数量级时，
    /// 只报并集会把"某些文件上动一列"说成"这一列是可变的"。
    pub fn hits_total(&self) -> usize {
        self.per_column.iter().map(|(_, n)| n).sum()
    }
}

/// 一次输入面实测的累计结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Audit {
    /// 参与测量的文件数。
    pub files: usize,
    /// 成对数（各类编辑之和）。
    pub pairs: usize,
    /// 变体解析不出来而被跳过的次数（不计入分母，但必须记账）。
    pub skipped_variants: usize,
    /// 变体字节与原件**完全相同**而被剔出分母的次数（生成器在这个文件上没改到东西）。
    pub identical_variants: usize,
    /// 向量长度不一致的次数（布局漂移信号，不是可变性）。
    pub width_mismatch: usize,
    pub edits: Vec<Edit>,
    /// 所有编辑合起来动过的列。
    pub union: BTreeSet<usize>,
}

impl Audit {
    /// 记一对。`edit` 是编辑名（`mutable_only_all` 之类），`idx` 是这一对动到的列。
    pub fn record(&mut self, edit: &str, base_width: usize, variant_width: usize, idx: &[usize]) {
        if base_width != variant_width {
            self.width_mismatch += 1;
        }
        self.pairs += 1;
        let slot = match self.edits.iter_mut().find(|e| e.name == edit) {
            Some(e) => e,
            None => {
                self.edits.push(Edit {
                    name: edit.to_string(),
                    ..Default::default()
                });
                self.edits.last_mut().expect("刚 push 进去")
            }
        };
        slot.pairs += 1;
        for &i in idx {
            slot.hits.insert(i);
            self.union.insert(i);
            match slot.per_column.iter_mut().find(|(c, _)| *c == i) {
                Some((_, n)) => *n += 1,
                None => slot.per_column.push((i, 1)),
            }
        }
    }

    /// 记一个文件（分母的另一半：这些对来自多少个不同文件）。
    pub fn count_file(&mut self) {
        self.files += 1;
    }

    /// 记一次"编辑后字节与原件完全相同"：这一对**不进分母**（见模块头的第三条牙）。
    pub fn skip_identical(&mut self) {
        self.identical_variants += 1;
    }

    /// 分母的守恒式：每个文件都应当被每一类编辑各测一次，除了被剔除的那些。
    /// 返回还差多少对（0 = 守恒；负数 = 记多了，那是调用方的 bug）。
    pub fn missing_pairs(&self, edit_kinds: usize) -> isize {
        self.files as isize * edit_kinds as isize
            - (self.pairs + self.skipped_variants + self.identical_variants) as isize
    }

    pub fn union(&self) -> Vec<usize> {
        self.union.iter().copied().collect()
    }

    /// 与手写表对账，两个方向都返回：
    /// `.0` = **表外**（实测会动而表里没有 ⇒ 判据被高估的那些列），
    /// `.1` = **表内没动到**（表里有而这批编辑碰不到）。
    pub fn reconcile(&self, declared: &BTreeSet<usize>, width: usize) -> (Vec<usize>, Vec<usize>) {
        let outside = self.union.difference(declared).copied().collect();
        let untouched = declared
            .iter()
            .copied()
            .filter(|i| *i < width && !self.union.contains(i))
            .collect();
        (outside, untouched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_changes_nothing_and_a_single_column_is_found() {
        // 比较器自己的牙：这条不过，"动了几列"就没有意义
        let v = vec![1, 2, 3, 4];
        assert!(changed(&v, &v).is_empty());
        let w = vec![1, 9, 3, 4];
        assert_eq!(changed(&v, &w), vec![1]);
        // 长度不一致时按短的一侧对位（布局漂移由调用方记账，不在这里猜）
        assert_eq!(changed(&v, &[1, 9]), vec![1]);
    }

    #[test]
    fn pairs_are_counted_per_edit_and_the_union_is_deduplicated() {
        let mut a = Audit::default();
        a.record("ts", 4, 4, &[0, 1]);
        a.record("ts", 4, 4, &[1]);
        a.record("overlay", 4, 4, &[1, 2, 3]);
        a.count_file();
        a.count_file();
        assert_eq!(a.pairs, 3, "分母是对数，不是文件数");
        assert_eq!(a.files, 2);
        assert_eq!(a.union(), vec![0, 1, 2, 3], "并集不该重复计列");
        let ts = a.edits.iter().find(|e| e.name == "ts").unwrap();
        assert_eq!(ts.pairs, 2);
        assert_eq!(ts.hits.len(), 2);
        // 每列被几对动到：区分"偶尔动"与"每次都动"
        assert_eq!(ts.per_column.iter().find(|(c, _)| *c == 1).unwrap().1, 2);
        assert_eq!(ts.per_column.iter().find(|(c, _)| *c == 0).unwrap().1, 1);
        // 并集列数（2）与平均每对列数（3/2=1.5）说的是两件事，不能互相替代
        assert_eq!(ts.hits_total(), 3);
        assert_eq!(
            a.edits
                .iter()
                .find(|e| e.name == "overlay")
                .unwrap()
                .hits_total(),
            3
        );
    }

    #[test]
    fn reconciliation_reports_both_directions() {
        let mut a = Audit::default();
        a.record("ts", 6, 6, &[1, 4]);
        let declared: BTreeSet<usize> = [1usize, 2, 5].into_iter().collect();
        let (outside, untouched) = a.reconcile(&declared, 6);
        assert_eq!(outside, vec![4], "表外那一列就是判据被高估的地方");
        assert_eq!(
            untouched,
            vec![2, 5],
            "表里标了而这批编辑碰不到的也要说出来"
        );
    }

    #[test]
    fn a_width_mismatch_is_recorded_not_silently_aligned() {
        let mut a = Audit::default();
        a.record("ts", 316, 315, &[0]);
        assert_eq!(a.width_mismatch, 1);
        assert_eq!(a.pairs, 1, "宽度不一致的那一对仍然是一对，只是要被单独记着");
    }

    #[test]
    fn a_no_op_edit_leaves_the_denominator_and_is_counted() {
        // 生成器静默没改到东西时，这一对不能算进分母（否则读数会显得比真相平静），
        // 但也不能悄悄消失：守恒式必须把它算回来。
        let mut a = Audit::default();
        a.record("ts", 4, 4, &[1]);
        a.skip_identical(); // 同一个文件的第二类编辑改了个寂寞
        a.skipped_variants += 1; // 第三类编辑的变体解析不出来
        a.count_file();
        assert_eq!(a.pairs, 1);
        assert_eq!(a.identical_variants, 1);
        assert_eq!(
            a.missing_pairs(3),
            0,
            "1 对 + 1 剔除 + 1 跳过 = 1 文件 × 3 类编辑"
        );
        assert_eq!(a.missing_pairs(4), 1, "少一类编辑就要报出少了几对");
        a.record("ts", 4, 4, &[2]);
        assert_eq!(
            a.missing_pairs(3),
            -1,
            "记多了也要报出来（负数），不能被夹成 0"
        );
    }
}
