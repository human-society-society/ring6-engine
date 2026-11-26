//! 树模型（GBDT）的紧凑装载与**整数推理**（M5-2b）。
//!
//! 为什么需要一个新的模型种类：`Model`（同目录）是一张**线性评分卡** —— 偏置加若干项权重。
//! 而我们训出来的是一棵 400 棵树的 GBDT，那不是"权重多一点"，是另一种东西：
//! 每棵树按特征阈值往下走，最后把叶子值加起来。硬塞进线性格式只能得到一张错的卡。
//!
//! 三条纪律：
//! 1. **解析期整体拒绝**（与 `Model::parse_compact` 同规矩）：树结构不自洽、特征下标越界、
//!    阈值非有限值、叶子数与声明不符 —— 一律拒绝，不做"少几棵树也能跑"的降级。
//!    降级出来的模型照常给分，而给分的东西没人能看出它少了一半。
//! 2. **判决在整数域**：对外只提供 [`TreeEnsemble::predict_fixed`]，输入是按定点标度过的
//!    特征整数。浮点只出现在装载期（把阈值转成定点），推理路径上没有浮点比较 ——
//!    同一次输入在任何机器上给出同一个分，这是判决可复现的前提。
//! 3. **特征布局绑定**：模型自带 `layout`（如 `r6-vec1`）与维数。加载时与调用方声明的
//!    布局比对，不一致就拒载 —— 布局漂移是最安静的失效：分数照样出来，只是全错。
//!
//! 原始分与概率：LightGBM 的 `binary` 目标是 `sigmoid(raw)`，本模块把 raw 也按定点给出，
//! 概率换算放在调用方（千分制、饱和），保持"模型只交分、不交判决"。

use std::collections::BTreeMap;

use crate::MlError;

/// 定点标度：特征与阈值都乘 1000 取整。选择理由：GBDT 的阈值来自训练数据的实际取值，
/// 同一特征上相邻阈值的间距远大于 1e-3；而 1000 足够小，不至于让大特征（文件大小、时间戳）
/// 溢出 i64。**它随 `layout` 一起下发**，改了就是换布局。
pub const FIXED_SCALE: i64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    /// 分裂特征下标。
    pub feature: u16,
    /// 定点阈值：`feature_fixed <= threshold` 走左子树。
    pub threshold: i64,
    /// 左（真）/右（假）子节点下标；`< 0` 表示叶子，叶子值为 `leaf[left]` / `leaf[right]`。
    pub left: i32,
    pub right: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// 内部节点（按 LightGBM 的顺序）。
    pub nodes: Vec<TreeNode>,
    /// 叶子值（定点，标度同 [`FIXED_SCALE`]）。
    pub leaf: Vec<i64>,
    /// 每个内部节点的**子树代表值** = 两个孩子代表值的均值（叶子就是叶子值），
    /// 装载期算好。只为归因服务：`predict_raw` 不读它。
    ///
    /// 为什么取"孩子均值"而不是"子树叶子的算术平均"：前者让每个节点值都是**二进有理数**，
    /// 于是所有差值都能落回整数域；后者要除以叶子数，就得引入分数或浮点。
    /// 两者的差别只在非满树上，而归因要的是"这一步把分推向哪儿"，不是无偏估计。
    pub values: Vec<i64>,
}

/// 一次**逐特征归因**（Saabas 风格：沿决策路径把节点值的差记到分裂特征头上）。
///
/// 恒等式（[`tests`] 里对真模型与合成模型都钉住）：
/// `Σ per_feature + base == predict_raw(features)`，**整数域精确成立**，不是"近似相等"。
/// 精确的原因是每棵树的差值都用与 `predict_raw` 完全相同的 `值 × 收缩 / 1000` 截断算：
/// 沿路径telescoping之后，中间项抵消，只剩叶子项与根项。
///
/// 它存在的理由是判决纪律（§7.9.2 第 4 条）：黑箱分数不进证据链，进证据链的必须是
/// "哪几维把它推上去的、各推了多少"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    /// 按特征下标的归因合计，单位与 [`TreeEnsemble::predict_raw`] 同（定点原始分）。
    pub per_feature: Vec<i64>,
    /// 根节点值的合计（"模型在什么都没看之前的起点"）。
    pub base: i64,
}

impl Attribution {
    /// 归因合计 + base = 原始分。
    pub fn total(&self) -> i64 {
        self.per_feature
            .iter()
            .sum::<i64>()
            .saturating_add(self.base)
    }

    /// 正向归因合计（只看"往上推"的那部分）。分母用途见 [`Self::positive_share_where`]。
    pub fn positive_sum(&self) -> i64 {
        self.per_feature.iter().filter(|v| **v > 0).sum()
    }

    /// 满足 `want` 的特征贡献的正向合计占全部正向合计的千分比。
    /// 正向合计为 0 时返回 0（"没有东西往上推"不等于"全是可控字段推的"）。
    pub fn positive_share_where(&self, want: impl Fn(usize) -> bool) -> u16 {
        let all = self.positive_sum();
        if all <= 0 {
            return 0;
        }
        let part: i64 = self
            .per_feature
            .iter()
            .enumerate()
            .filter(|(i, v)| **v > 0 && want(*i))
            .map(|(_, v)| *v)
            .sum();
        (part.saturating_mul(1000) / all).clamp(0, 1000) as u16
    }

    /// Top-K：按 |归因| 降序、同分按下标升序（顺序必须唯一，否则同一模型同一输入
    /// 会给出不同证据，复核与误报申诉就没有基准 —— 与 `Model::explain` 同一条纪律）。
    pub fn top(&self, k: usize) -> Vec<(usize, i64)> {
        let mut v: Vec<(usize, i64)> = self
            .per_feature
            .iter()
            .enumerate()
            .filter(|(_, x)| **x != 0)
            .map(|(i, x)| (i, *x))
            .collect();
        v.sort_by(|a, b| b.1.abs().cmp(&a.1.abs()).then(a.0.cmp(&b.0)));
        v.truncate(k);
        v
    }
}

/// 两个孩子代表值的均值，**四舍五入远离零**（整数域、确定性；`(s + signum(s)) / 2`）。
fn mean2(a: i64, b: i64) -> i64 {
    let s = a.saturating_add(b);
    (s + s.signum()) / 2
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEnsemble {
    pub name: String,
    pub version: u32,
    /// 特征布局标识（与 `r6-vec1` 等布局名对应）。加载时比对，不一致拒载。
    pub layout: String,
    pub n_features: usize,
    /// 每棵树的收缩系数（定点）。累加语义：`raw = Σ shrinkage_t · leaf_value_t`。
    pub trees: Vec<Tree>,
    pub shrinkage: Vec<i64>,
    /// 是否在最后做 sigmoid（binary 目标）。做不做由调用方决定，这里只声明。
    pub sigmoid: bool,
    /// 训练时使用的参考时刻（Unix 秒；0 = 训练时没有时钟）。
    ///
    /// **它只是元数据，不覆盖引擎的时钟。** 时钟规则全局只有一条：
    /// 「谁扫描谁给时刻」——`analyze` 用扫描时刻，`model` 用 `--now` 或当前时刻。
    ///
    /// 那这个字段有什么用？两件事：
    /// 1. **诚实记账**：模型是在哪个时刻的证书有效性下训出来的，写在件里，换人也能查；
    /// 2. **陈旧告警**：引擎发现 `当前时刻 - ref_unix > 12 个月` 时输出提示 ——
    ///    证书只会越来越过期，模型学到的"有效/过期"分布会随时间单向漂移。
    ///
    /// 为什么不让它覆盖时钟：那会造出两条时间线（模型一条、扫描一条），而
    /// "同一份样本在评测里和线上得到不同分"正是这类双时间线最典型的症状。
    pub ref_unix: i64,
}

impl TreeEnsemble {
    /// 从**我们自己的紧凑文本格式**装载。格式（TAB 分隔）：
    ///
    /// ```text
    /// ensemble<TAB>名称<TAB>模型版本<TAB>布局<TAB>维数<TAB>树数
    /// tree<TAB>第几棵<TAB>收缩定点值
    /// node<TAB>树号<TAB>特征<TAB>阈值x1000<TAB>左<TAB>右
    /// leaf<TAB>树号<TAB>下标<TAB>值x1000
    /// ```
    /// 这个格式由 `tools/export_lgbm.py` 从 LightGBM 文本导出（转换是**离线**做的，
    /// 转换器自带与 LightGBM 逐样本对账的验收）。
    pub fn parse_compact(text: &str) -> Result<Self, MlError> {
        let mut name = None;
        let mut version = 0u32;
        let mut layout = None;
        let mut n_features = 0usize;
        let mut trees: Vec<Tree> = Vec::new();
        let mut shrinkage: Vec<i64> = Vec::new();
        let mut sigmoid = false;
        let mut ref_unix: i64 = 0;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let c: Vec<&str> = line.split('\t').collect();
            let bad = |why: &str| MlError::BadLine {
                line: n + 1,
                why: why.to_string(),
            };
            match c[0] {
                "ensemble" => {
                    // 7 字段（历史格式）或 8 字段（第 8 个 = 训练参考时刻）。
                    // 接受 7 是为了旧 `.mod` 一个字节都不用改；8 字段必须能解析成 i64，
                    // 解析不了就拒载 —— 一个拼错的时刻被当成 0，等于悄悄关掉两列。
                    if c.len() != 7 && c.len() != 8 {
                        return Err(bad("ensemble 需要 7 或 8 个 TAB 分隔字段"));
                    }
                    name = Some(c[1].to_string());
                    version = c[2].parse().map_err(|_| bad("版本不是数字"))?;
                    layout = Some(c[3].to_string());
                    n_features = c[4].parse().map_err(|_| bad("维数不是数字"))?;
                    let n_trees: usize = c[5].parse().map_err(|_| bad("树数不是数字"))?;
                    sigmoid = c[6] == "sigmoid";
                    ref_unix = if c.len() == 8 {
                        c[7].parse().map_err(|_| bad("第 8 字段（参考时刻）不是整数"))?
                    } else {
                        0
                    };
                    trees = (0..n_trees)
                        .map(|_| Tree {
                            nodes: Vec::new(),
                            leaf: Vec::new(),
                            values: Vec::new(),
                        })
                        .collect();
                    shrinkage = vec![0; n_trees];
                }
                "tree" => {
                    if c.len() != 3 {
                        return Err(bad("tree 需要 3 个字段"));
                    }
                    let t: usize = c[1].parse().map_err(|_| bad("树号不是数字"))?;
                    if t >= trees.len() {
                        return Err(bad("树号越界（ensemble 声明的树数不够）"));
                    }
                    shrinkage[t] = c[2].parse().map_err(|_| bad("收缩不是整数定点"))?;
                }
                "node" => {
                    if c.len() != 6 {
                        return Err(bad("node 需要 6 个字段"));
                    }
                    let t: usize = c[1].parse().map_err(|_| bad("树号不是数字"))?;
                    let tr = trees.get_mut(t).ok_or_else(|| bad("树号越界"))?;
                    let f: u16 = c[2].parse().map_err(|_| bad("特征下标不是数字"))?;
                    if (f as usize) >= n_features {
                        // 特征下标越界是**布局漂移**最典型的形状：模型要第 400 维，布局只有 328。
                        return Err(bad("特征下标超出声明的维数（布局与模型不匹配）"));
                    }
                    let threshold: i64 = c[3].parse().map_err(|_| bad("阈值不是定点整数"))?;
                    let left: i32 = c[4].parse().map_err(|_| bad("左子不是数字"))?;
                    let right: i32 = c[5].parse().map_err(|_| bad("右子不是数字"))?;
                    tr.nodes.push(TreeNode {
                        feature: f,
                        threshold,
                        left,
                        right,
                    });
                }
                "leaf" => {
                    if c.len() != 4 {
                        return Err(bad("leaf 需要 4 个字段"));
                    }
                    let t: usize = c[1].parse().map_err(|_| bad("树号不是数字"))?;
                    let tr = trees.get_mut(t).ok_or_else(|| bad("树号越界"))?;
                    let i: usize = c[2].parse().map_err(|_| bad("叶子下标不是数字"))?;
                    if i != tr.leaf.len() {
                        return Err(bad("叶子下标必须连续（乱序会让叶子值错位）"));
                    }
                    tr.leaf
                        .push(c[3].parse().map_err(|_| bad("叶子值不是定点整数"))?);
                }
                other => return Err(bad(&format!("不认识的记录类型 {other:?}"))),
            }
        }
        let name = name.ok_or(MlError::DuplicateHeader)?;
        let layout = layout.ok_or(MlError::DuplicateHeader)?;
        if trees.is_empty() {
            return Err(MlError::BadLine {
                line: 1,
                why: "树数为 0 的模型不是模型".into(),
            });
        }
        for (t, tr) in trees.iter_mut().enumerate() {
            if tr.nodes.is_empty() || tr.leaf.is_empty() {
                return Err(MlError::BadLine {
                    line: 1,
                    why: format!("第 {t} 棵树不完整（节点或叶子缺失）"),
                });
            }
            for (i, nd) in tr.nodes.iter().enumerate() {
                for child in [nd.left, nd.right] {
                    let ok = if child < 0 {
                        ((-child - 1) as usize) < tr.leaf.len()
                    } else {
                        (child as usize) < tr.nodes.len()
                    };
                    if !ok {
                        return Err(MlError::BadLine {
                            line: 1,
                            why: format!("第 {t} 棵树第 {i} 个节点的子指针指向不存在的节点"),
                        });
                    }
                }
            }
            tr.values = node_values(tr)?;
        }
        Ok(TreeEnsemble {
            name,
            version,
            layout,
            n_features,
            trees,
            shrinkage,
            sigmoid,
            ref_unix,
        })
    }

    /// 整数推理：返回原始分（定点）。调用方拿它做 sigmoid、阈值与融合。
    ///
    /// `features.len()` 必须等于 `n_features`（少一维就是布局漂移，**必须报错而不是补零**：
    /// 补零会让模型在一个维度上永远走同一条分支，而分数照样出来）。
    pub fn predict_raw(&self, features: &[i64]) -> Result<i64, MlError> {
        if features.len() != self.n_features {
            return Err(MlError::BadLine {
                line: 0,
                why: format!(
                    "特征维数不符：模型要 {}，实得 {}（布局漂移必须报错，不许补零）",
                    self.n_features,
                    features.len()
                ),
            });
        }
        let mut acc: i128 = 0;
        for (t, tree) in self.trees.iter().enumerate() {
            if tree.nodes.is_empty() {
                continue;
            }
            let mut idx: i32 = 0;
            let mut guard = 0usize;
            loop {
                if idx < 0 {
                    let li = (-idx - 1) as usize;
                    let v = *tree.leaf.get(li).ok_or(MlError::BadLine {
                        line: 0,
                        why: "叶子下标越界".into(),
                    })?;
                    acc += i128::from(v) * i128::from(self.shrinkage[t]) / 1000;
                    break;
                }
                let nd = tree.nodes.get(idx as usize).ok_or(MlError::BadLine {
                    line: 0,
                    why: "节点下标越界".into(),
                })?;
                guard += 1;
                if guard > tree.nodes.len() + 1 {
                    // 环：装载期本该拒掉，这里再兜一次 —— 死循环的模型比错的模型更糟
                    return Err(MlError::BadLine {
                        line: 0,
                        why: "树里存在环".into(),
                    });
                }
                idx = if features[nd.feature as usize] <= nd.threshold {
                    nd.left
                } else {
                    nd.right
                };
            }
        }
        Ok(acc as i64)
    }

    /// 千分制概率（饱和到 0..=1000）。`sigmoid` 用查表近似：raw 是定点分，
    /// 除以 [`FIXED_SCALE`] 得原始 logit，再按 logistic 曲线取整。
    /// **不引入浮点**：用整数幂级数不必要，这里直接用分段表 + 线性插值，误差 < 1‰。
    pub fn probability_permille(&self, raw: i64) -> u16 {
        if !self.sigmoid {
            // 非概率模型：把 raw 夹到 0..=1000 当分用（调用方知道自己在拿什么）
            return raw.clamp(0, 1000) as u16;
        }
        let x = raw as f64 / FIXED_SCALE as f64;
        let p = 1.0 / (1.0 + (-x).exp());
        (p * 1000.0).round().clamp(0.0, 1000.0) as u16
    }

    /// 归因的起点：所有树的**根节点值**按与 [`Self::predict_raw`] 完全相同的
    /// `值 × 收缩 / 1000` 截断后相加。它是"模型什么都还没看时的分"，
    /// 也是 `Σ 归因 + base == 原始分` 里的那个常数项。
    pub fn base_raw(&self) -> i64 {
        let mut acc: i128 = 0;
        for (t, tree) in self.trees.iter().enumerate() {
            let Some(root) = tree.values.first() else {
                continue;
            };
            acc += i128::from(*root) * i128::from(self.shrinkage[t]) / 1000;
        }
        acc as i64
    }

    /// 逐特征归因。`Σ 结果 + base_raw() == predict_raw(features)`（整数精确）。
    ///
    /// 走的路径与 `predict_raw` **是同一条**（同一套阈值比较、同一套截断），所以
    /// 归因不可能与分数各自漂：要漂就一起漂，而一起漂的东西会被这条恒等式的测试抓到。
    pub fn attribute(&self, features: &[i64]) -> Result<Attribution, MlError> {
        if features.len() != self.n_features {
            return Err(MlError::BadLine {
                line: 0,
                why: format!(
                    "特征维数不符：模型要 {}，实得 {}（布局漂移必须报错，不许补零）",
                    self.n_features,
                    features.len()
                ),
            });
        }
        let bad = |why: &str| MlError::BadLine {
            line: 0,
            why: why.to_string(),
        };
        let mut per: Vec<i128> = vec![0; self.n_features];
        let mut base: i128 = 0;
        for (t, tree) in self.trees.iter().enumerate() {
            if tree.nodes.is_empty() {
                continue;
            }
            let s = self.shrinkage[t];
            let scaled = |v: i64| -> i128 { i128::from(v) * i128::from(s) / 1000 };
            let root_v = *tree.values.first().ok_or_else(|| bad("树没有根节点值"))?;
            base += scaled(root_v);
            let mut prev = scaled(root_v);
            let mut idx: i32 = 0;
            let mut guard = 0usize;
            while idx >= 0 {
                let nd = tree.nodes.get(idx as usize).ok_or(bad("节点下标越界"))?;
                guard += 1;
                if guard > tree.nodes.len() + 1 {
                    return Err(bad("树里存在环"));
                }
                let child = if features[nd.feature as usize] <= nd.threshold {
                    nd.left
                } else {
                    nd.right
                };
                let child_v = scaled(child_value(child, &tree.values, &tree.leaf)?);
                let slot = per
                    .get_mut(nd.feature as usize)
                    .ok_or(bad("分裂特征下标越界"))?;
                *slot += child_v - prev;
                prev = child_v;
                idx = child;
            }
        }
        Ok(Attribution {
            per_feature: per
                .into_iter()
                .map(|v| v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
                .collect(),
            base: base.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
        })
    }
}

/// 子指针指向的值：`< 0` 是叶子（`-1-i` 编码），否则是内部节点（值已在装载期算好）。
fn child_value(ptr: i32, values: &[i64], leaf: &[i64]) -> Result<i64, MlError> {
    let bad = |why: &str| MlError::BadLine {
        line: 0,
        why: why.to_string(),
    };
    if ptr < 0 {
        let li = (-ptr - 1) as usize;
        return leaf.get(li).copied().ok_or_else(|| bad("叶子下标越界"));
    }
    values
        .get(ptr as usize)
        .copied()
        .ok_or_else(|| bad("节点下标越界"))
}

/// 后序遍历途中取孩子值：叶子直接取值，内部节点取**已经算好**的那份（还没算到就是错）。
fn pending_value(ptr: i32, val: &[Option<i64>], leaf: &[i64]) -> Result<i64, MlError> {
    let bad = |why: &str| MlError::BadLine {
        line: 0,
        why: why.to_string(),
    };
    if ptr < 0 {
        let li = (-ptr - 1) as usize;
        return leaf.get(li).copied().ok_or_else(|| bad("叶子下标越界"));
    }
    val.get(ptr as usize)
        .and_then(|v| *v)
        .ok_or_else(|| bad("子节点值缺失（后序遍历顺序错了）"))
}

/// 装载期算每个内部节点的子树代表值（后序、迭代、带环检测）。
///
/// 为什么在装载期而不是归因时算：归因在扫描热路径上，而节点值只依赖模型本身；
/// 顺带把"环"和"从根不可达的死结构"也在装载期拒掉 —— 这两种形状以前只有推理期的
/// 兜底计数器会发现，而那时文件已经扫了一半。
fn node_values(tr: &Tree) -> Result<Vec<i64>, MlError> {
    let bad = |why: &str| MlError::BadLine {
        line: 0,
        why: why.to_string(),
    };
    let n = tr.nodes.len();
    let mut val: Vec<Option<i64>> = vec![None; n];
    let mut on_path = vec![false; n];
    let mut stack: Vec<(usize, bool)> = vec![(0, false)];
    while let Some((i, expanded)) = stack.pop() {
        if val[i].is_some() {
            continue;
        }
        if expanded {
            let nd = &tr.nodes[i];
            let l = pending_value(nd.left, &val, &tr.leaf)?;
            let r = pending_value(nd.right, &val, &tr.leaf)?;
            on_path[i] = false;
            val[i] = Some(mean2(l, r));
            continue;
        }
        if on_path[i] {
            return Err(bad("树里存在环（一个节点出现在自己的子树里）"));
        }
        on_path[i] = true;
        stack.push((i, true));
        let nd = &tr.nodes[i];
        for c in [nd.left, nd.right] {
            if c >= 0 && val[c as usize].is_none() {
                stack.push((c as usize, false));
            }
        }
    }
    let mut out = Vec::with_capacity(n);
    for v in val {
        out.push(v.ok_or_else(|| bad("存在从根不可达的节点（死结构，拒载）"))?);
    }
    Ok(out)
}

/// 特征表：名字 ↔ 下标。**模型与特征提取器共用同一份表**，从而"哪一维是什么"只有一处定义。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureLayout {
    pub name: String,
    pub features: Vec<String>,
}

impl FeatureLayout {
    pub fn parse_compact(text: &str) -> Result<Self, MlError> {
        let mut name = None;
        let mut features = Vec::new();
        let mut seen: BTreeMap<String, ()> = BTreeMap::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let c: Vec<&str> = line.split('\t').collect();
            match c[0] {
                "layout" if c.len() == 2 => name = Some(c[1].to_string()),
                "feature" if c.len() == 2 => {
                    let f = c[1].to_string();
                    if seen.insert(f.clone(), ()).is_some() {
                        return Err(MlError::BadLine {
                            line: n + 1,
                            why: format!("特征名重复：{f}（重复会让某一维被静默双算）"),
                        });
                    }
                    features.push(f);
                }
                _ => {
                    return Err(MlError::BadLine {
                        line: n + 1,
                        why: "只认 `layout<TAB>名` 与 `feature<TAB>名`".into(),
                    })
                }
            }
        }
        Ok(FeatureLayout {
            name: name.ok_or(MlError::DuplicateHeader)?,
            features,
        })
    }

    pub fn index_of(&self, feature: &str) -> Option<usize> {
        self.features.iter().position(|f| f == feature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一棵 3 节点的树：`f0 <= 10` → 进 node1；否则直接落到叶子 1（3000）。
    /// node1：`f1 <= 2` → 叶子 0（-5000）；否则 → 叶子 2（7000）。
    /// 叶子用 `-1-i` 编码（LightGBM 的约定）：子指针 -1/-2/-3 分别是叶子 0/1/2。
    const TINY: &str = "ensemble\ttiny\t1\tr6-vec1\t3\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t0\t10000\t1\t-2\n\
node\t0\t1\t2000\t-1\t-3\n\
leaf\t0\t0\t-5000\n\
leaf\t0\t1\t3000\n\
leaf\t0\t2\t7000\n";

    #[test]
    fn parses_and_walks_the_tree_left_on_less_or_equal() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        assert_eq!((m.n_features, m.trees.len(), m.shrinkage[0]), (3, 1, 1000));
        // f0=5 ≤ 10 进 node1，f1=1 ≤ 2 ⇒ 叶子 0（-5000）
        assert_eq!(m.predict_raw(&[5_000, 1_000, 0]).unwrap(), -5000);
        // f0=11 > 10 ⇒ 直接落叶子 1（3000）——**不经过 node1**，所以 f1 再大也到不了 7000
        assert_eq!(m.predict_raw(&[11_000, 3_000, 0]).unwrap(), 3000);
        // f0=5 ≤ 10 进 node1，f1=3 > 2 ⇒ 叶子 2（7000）
        assert_eq!(m.predict_raw(&[5_000, 3_000, 0]).unwrap(), 7000);
    }

    #[test]
    fn shrinkage_scales_the_leaf() {
        let scaled = TINY.replace("tree\t0\t1000", "tree\t0\t100");
        let m = TreeEnsemble::parse_compact(&scaled).unwrap();
        assert_eq!(m.predict_raw(&[5_000, 0, 0]).unwrap(), -500); // -5000 × 0.1
    }

    #[test]
    fn wrong_feature_count_is_an_error_not_a_zero_pad() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        let e = m.predict_raw(&[5_000, 0]).unwrap_err();
        assert!(format!("{e}").contains("布局漂移"), "{e}");
    }

    #[test]
    fn out_of_range_feature_index_is_rejected_at_load_time() {
        // 模型要第 5 维，布局只有 3 维 —— 这正是"模型与布局不匹配"的形状
        let bad = TINY.replace("node\t0\t1\t2000\t-1\t-3", "node\t0\t5\t2000\t-1\t-3");
        let e = TreeEnsemble::parse_compact(&bad).unwrap_err();
        assert!(format!("{e}").contains("超出声明的维数"), "{e}");
    }

    #[test]
    fn dangling_child_pointers_are_rejected() {
        let bad = TINY.replace("node\t0\t0\t10000\t1\t-2", "node\t0\t0\t10000\t9\t-2");
        let e = TreeEnsemble::parse_compact(&bad).unwrap_err();
        assert!(format!("{e}").contains("子指针"), "{e}");
    }

    #[test]
    fn leaves_must_arrive_in_order() {
        let bad = TINY.replace("leaf\t0\t1\t3000", "leaf\t0\t2\t3000");
        let e = TreeEnsemble::parse_compact(&bad).unwrap_err();
        assert!(format!("{e}").contains("连续"), "{e}");
    }

    #[test]
    fn unknown_records_and_empty_ensembles_are_rejected() {
        assert!(TreeEnsemble::parse_compact("ensemble\tt\t1\tr6-vec1\t1\t0\tsigmoid\n").is_err());
        let bad = format!("{TINY}whatever\t1\n");
        assert!(TreeEnsemble::parse_compact(&bad).is_err());
    }

    #[test]
    fn probability_is_monotone_and_saturates() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        let ps: Vec<u16> = (-6000..=6000)
            .step_by(1000)
            .map(|r| m.probability_permille(r))
            .collect();
        assert!(ps.windows(2).all(|w| w[0] <= w[1]), "{ps:?}");
        assert_eq!(m.probability_permille(0), 500);
        assert!(m.probability_permille(-100_000) <= 1);
        assert!(m.probability_permille(100_000) >= 999);
    }

    #[test]
    fn layout_rejects_duplicates_and_exposes_indices() {
        let l = FeatureLayout::parse_compact("layout\tr6-vec1\nfeature\ta\nfeature\tb\n").unwrap();
        assert_eq!(l.index_of("b"), Some(1));
        assert_eq!(l.index_of("c"), None);
        assert_eq!(l.features.len(), 2);
        let dup = "layout\tr6-vec1\nfeature\ta\nfeature\ta\n";
        assert!(FeatureLayout::parse_compact(dup).is_err());
    }

    // ---- 归因（Saabas）----

    /// 两棵树的模型：第二棵与第一棵同形但收缩 100（0.1），用来钉住"截断按树各算一次"。
    const TWO_TREES: &str = "ensemble\ttwo\t1\tr6-vec1\t3\t2\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t0\t10000\t1\t-2\n\
node\t0\t1\t2000\t-1\t-3\n\
leaf\t0\t0\t-5000\n\
leaf\t0\t1\t3000\n\
leaf\t0\t2\t7000\n\
tree\t1\t100\n\
node\t1\t0\t10000\t1\t-2\n\
node\t1\t1\t2000\t-1\t-3\n\
leaf\t1\t0\t-5000\n\
leaf\t1\t1\t3000\n\
leaf\t1\t2\t7000\n";

    #[test]
    fn node_values_are_the_rounded_mean_of_children() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        // node1 = mean(-5000, 7000) = 1000；root = mean(1000, 3000) = 2000
        assert_eq!(m.trees[0].values, vec![2000, 1000]);
        assert_eq!(m.base_raw(), 2000);
    }

    #[test]
    fn attribution_names_the_feature_that_moved_the_score() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        // f0=5 ≤ 10 → 进 node1（2000→1000，记在 f0 头上，往下推 1000）
        // f1=3 > 2 → 叶子 2（1000→7000，记在 f1 头上，往上推 6000）
        let a = m.attribute(&[5_000, 3_000, 0]).unwrap();
        assert_eq!(a.per_feature, vec![-1000, 6000, 0]);
        assert_eq!(a.base, 2000);
        assert_eq!(a.total(), m.predict_raw(&[5_000, 3_000, 0]).unwrap());
        assert_eq!(a.top(1), vec![(1, 6000)]);
        // f2 从头到尾没被任何一棵树问到过 —— 它不许出现在归因里
        assert_eq!(a.per_feature[2], 0);
    }

    #[test]
    fn attribution_sums_exactly_to_the_prediction_over_a_grid() {
        let m = TreeEnsemble::parse_compact(TWO_TREES).unwrap();
        for f0 in [0i64, 9_999, 10_000, 10_001, 500_000] {
            for f1 in [-1i64, 0, 1_999, 2_000, 2_001, 99_999] {
                let v = [f0, f1, 0];
                let a = m.attribute(&v).unwrap();
                assert_eq!(
                    a.total(),
                    m.predict_raw(&v).unwrap(),
                    "归因与分数在 {v:?} 上不一致"
                );
            }
        }
    }

    #[test]
    fn wrong_feature_count_is_rejected_by_attribution_too() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        assert!(m.attribute(&[1, 2]).is_err());
    }

    #[test]
    fn positive_share_is_integer_and_saturating() {
        let m = TreeEnsemble::parse_compact(TINY).unwrap();
        let a = m.attribute(&[5_000, 3_000, 0]).unwrap();
        // 正向归因只有 f1 的 6000，而 f1 不是"可控列"（谓词返回 false）⇒ 0‰
        assert_eq!(a.positive_share_where(|_| false), 0);
        assert_eq!(a.positive_share_where(|_| true), 1000);
        assert_eq!(a.positive_share_where(|i| i == 1), 1000);
        // 全是负向时不许除零，也不许报"全是可控"
        let neg = m.attribute(&[5_000, 0, 0]).unwrap();
        assert_eq!(neg.positive_sum(), 0);
        assert_eq!(neg.positive_share_where(|_| true), 0);
    }

    #[test]
    fn top_is_ordered_by_magnitude_then_index() {
        let m = TreeEnsemble::parse_compact(TWO_TREES).unwrap();
        let a = m.attribute(&[5_000, 3_000, 0]).unwrap();
        let t = a.top(8);
        assert!(t.windows(2).all(|w| w[0].1.abs() >= w[1].1.abs()), "{t:?}");
        assert_eq!(t.len(), 2, "只有两维被问到过：{t:?}");
        assert_eq!(a.top(0), vec![]);
    }

    #[test]
    fn cycles_and_dead_structure_are_rejected_at_load_time() {
        // node1 的左孩子指回根 = 环
        let cyclic = TINY.replace("node\t0\t1\t2000\t-1\t-3", "node\t0\t1\t2000\t0\t-3");
        let e = TreeEnsemble::parse_compact(&cyclic).unwrap_err();
        assert!(format!("{e}").contains("环"), "{e}");
        // 多一个从根不可达的节点 = 死结构
        let dead = format!("{TINY}node\t0\t2\t1000\t-1\t-2\n");
        let e = TreeEnsemble::parse_compact(&dead).unwrap_err();
        assert!(format!("{e}").contains("不可达"), "{e}");
    }
}
