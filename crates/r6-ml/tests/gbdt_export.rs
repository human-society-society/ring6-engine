//! 树模型的**外部对账**：我们导出的紧凑模型 + 整数推理，必须复现 LightGBM 自己的概率。
//!
//! 这条测试存在的原因和 `impash` 那条一样：模型"能跑"不等于"跑的是同一个东西"。
//! 导出脚本（`tools/export_lgbm.py`）在写文件之前已经与 `predict(raw_score=True)` 对过一次
//! （500/500 逐位相同），这里验的是**另一段代码**：Rust 侧的定点遍历，拿同一批向量的定点表示
//! 重新走一遍，与 LightGBM 存档的概率比。
//!
//! 两个引用是分开的：
//! ① `tests/fixtures/vec1_lgbm_ref.tsv`（24 行，进仓库）—— 24 行的定点向量 + LightGBM 概率，
//!    它让**这条测试在没有语料时也能跑**；
//! ② `.corpus/train/vec1/r6-vec1-ember-gbdt-v1.mod`（995KB，不进仓库，仓库外）—— 真模型。
//!    缺它时测试打 `[not-run]` 而不是"通过"。
//!
//! 容差：定点 ×1000 之后的阈值比较，理论上只会在"特征恰好落在阈值 0.5e-3 之内"时翻转。
//! 24 行里若有翻转，允许概率差 ≤ 2‰（一次翻转影响的是单棵树的叶子差）；超过就是语义不对。

use std::path::PathBuf;

use r6_ml::trees::TreeEnsemble;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture() -> Vec<(Vec<i64>, u16)> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vec1_lgbm_ref.tsv");
    let text = std::fs::read_to_string(&p).expect("固定的 reference fixture 必须在场");
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let v: Vec<i64> = cols
            .next()
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().expect("定点整数"))
            .collect();
        let p: u16 = cols.next().unwrap().trim().parse().expect("千分制概率");
        out.push((v, p));
    }
    out
}

#[test]
fn the_exported_model_reproduces_lightgbms_own_probabilities() {
    let model_path = root().join(".corpus/train/vec1/r6-vec1-ember-gbdt-v1.mod");
    let Ok(text) = std::fs::read_to_string(&model_path) else {
        eprintln!(
            "[not-run] 缺 {} —— 这条测试**没跑**，不等于通过。\
             生成：python tools/export_lgbm.py .corpus/train/vec1/gbdt_v2_full.txt \
             --out .corpus/train/vec1/r6-vec1-ember-gbdt-v1.mod",
            model_path.display()
        );
        return;
    };
    let m = TreeEnsemble::parse_compact(&text).expect("导出的模型必须能被我们自己的装载器解析");
    assert_eq!(m.layout, "r6-vec1");
    assert_eq!(m.n_features, 328, "布局维数必须与 r6-vec1 一致");

    let rows = fixture();
    assert!(rows.len() >= 20, "对账样本太少（{}）", rows.len());
    let mut worst = 0u16;
    let mut flipped = 0usize;
    for (v, want) in &rows {
        let raw = m.predict_raw(v).expect("定点推理不该失败");
        let got = m.probability_permille(raw);
        let d = got.abs_diff(*want);
        if d > worst {
            worst = d;
        }
        if d > 0 {
            flipped += 1;
        }
    }
    eprintln!(
        "对账 {} 行：最大偏差 {worst}‰，有偏差的 {flipped} 行（容差 2‰）",
        rows.len()
    );
    assert!(
        worst <= 2,
        "整数推理与 LightGBM 的概率差到 {worst}‰ —— 语义不对，不是精度问题"
    );
}

#[test]
fn a_truncated_model_is_rejected_not_silently_short() {
    // 模型文件被截断（下发中断、磁盘写坏）是**真实会发生**的事故形态。
    // 截断后剩下的树仍然能走，只是分数全错 —— 所以装载器必须拒绝。
    let model_path = root().join(".corpus/train/vec1/r6-vec1-ember-gbdt-v1.mod");
    let Ok(text) = std::fs::read_to_string(&model_path) else {
        eprintln!("[not-run] 缺模型文件，截断测试没跑");
        return;
    };
    let full = TreeEnsemble::parse_compact(&text).expect("完整模型可解析");
    let cut: String = text
        .lines()
        .take(text.lines().count() / 2)
        .collect::<Vec<_>>()
        .join("\n");
    match TreeEnsemble::parse_compact(&cut) {
        // 截断到一半：叶子/节点不全 ⇒ 必须报错。若哪天它"解析成功"了，那才是缺陷。
        Ok(m) => panic!(
            "截断了一半的模型居然解析成功（{} 棵树）—— 离线降级会让分数静默全错",
            m.trees.len()
        ),
        Err(e) => eprintln!("截断模型被拒：{e}"),
    }
    assert!(full.trees.len() > 100);
}

/// 归因必须与分数**在真模型上**对得上：`Σ 归因 + base == predict_raw`。
///
/// 为什么非要在 400 棵真树上验一遍：合成小树只有几层、收缩系数是 1000，
/// 而真模型有真实深度分布与 0.05 之类的收缩（`值 × 收缩 / 1000` 的**截断**在每棵树各发生一次）。
/// 恒等式要是靠"没截断误差"才成立，它只会在真模型上破。破了就意味着证据链里的解释
/// 与判决用的分数是两回事 —— 那正是 §7.9.2 第 4 条要防的。
#[test]
fn attribution_telescopes_exactly_on_the_real_model() {
    let model_path = root().join(".corpus/train/vec1/r6-vec1-ember-gbdt-v1.mod");
    let Ok(text) = std::fs::read_to_string(&model_path) else {
        eprintln!("[not-run] 缺模型文件，归因对账没跑");
        return;
    };
    let m = TreeEnsemble::parse_compact(&text).expect("真模型必须能装载");
    let rows = fixture();
    let mut worst_gap = 0i64;
    let mut nonzero_features = 0usize;
    for (v, _) in &rows {
        let raw = m.predict_raw(v).unwrap();
        let a = m.attribute(v).unwrap();
        let gap = (a.total() - raw).abs();
        worst_gap = worst_gap.max(gap);
        assert_eq!(
            gap,
            0,
            "归因与分数差 {gap}（raw={raw}，Σ+base={}）",
            a.total()
        );
        nonzero_features = nonzero_features.max(a.per_feature.iter().filter(|x| **x != 0).count());
        // 同一输入两次归因必须逐位相同（确定性：证据可复算）
        assert_eq!(a, m.attribute(v).unwrap());
        assert!(
            !a.top(r6_ml::MAX_EXPLAIN).is_empty(),
            "一份没有任何特征可归因的读数"
        );
    }
    eprintln!(
        "归因对账 {} 行：最大偏差 {worst_gap}，单份读数最多 {nonzero_features} 维非零",
        rows.len()
    );
    // 归因不是"全 0 也能过"：真模型在真向量上必须真的点到若干维
    assert!(
        nonzero_features >= 8,
        "非零维数只有 {nonzero_features}，归因像是空的"
    );
}

/// 真模型 + 真校准表必须能绑成一个整体（M5-3 引擎要的就是这个类型）。
/// 缺文件时打 `[not-run]`：这条是**产物验收**，不是逻辑验收。
/// 路径随布局升号换掉（§8.1zj）：`r6-vec3-*` 由 §8.5-F1 第③步在原始字节语料上重训产出。
#[test]
fn the_real_model_binds_with_its_calibration_table() {
    let model_path = root().join(".corpus/train/vec3/r6-vec3-dike-gbdt-v1.mod");
    let cal_path = root().join(".corpus/train/r6-vec3-dike-gbdt-v1.cal");
    let (Ok(mt), Ok(ct)) = (
        std::fs::read_to_string(&model_path),
        std::fs::read_to_string(&cal_path),
    ) else {
        eprintln!(
            "[not-run] 缺 {} 或 {} —— vec3 绑定验收没跑（重训尚未产出，§8.5-F1 第③步）",
            model_path.display(),
            cal_path.display()
        );
        return;
    };
    let t = r6_ml::gbdt::CalibratedTrees::parse(&mt, &ct)
        .unwrap_or_else(|e| panic!("真 vec3 模型 + 真表必须能绑：{e}"));
    assert_eq!(t.layout(), r6_ml::vec2::LAYOUT);
    assert_eq!(t.n_features(), 316);
    assert!(
        t.cap() < r6_ml::calibration::BLOCK_MIN,
        "cap 顶到了阻断门槛"
    );
    let names = r6_ml::layouts::vec3_names();
    assert!(
        t.label().contains('+'),
        "label 要把校准表也写上：{}",
        t.label()
    );

    // 全 0 向量：不是"典型样本"，是一份**边界输入** —— 装载期钉了维数之后，
    // 推理不许 panic、不许越界，且解释出来的名字必须都在布局里。
    let zeros = vec![0i64; 316];
    let r = t.read(&zeros).expect("推理不该失败");
    let a = t.attribute(&zeros).expect("归因不该失败");
    assert_eq!(a.total(), r.raw, "真 vec3 模型上归因与分数不一致");
    assert_eq!(a.base, r.base);
    for (n, _) in &r.top {
        assert!(names.contains(&n.as_str()), "证据里的 {n:?} 不在布局中");
    }
    eprintln!(
        "vec3 绑定：{}，cap={}，全 0 向量 → 概率 {}‰、贡献 {}‰、可控占比 {}‰",
        t.label(),
        t.cap(),
        r.probability_permille,
        r.contribution,
        r.mutable_share_permille
    );
}

/// **旧口径的产物必须被拒**（§8.1zj 升号的验收面）。
/// 这条不是合成断言：`.corpus/train/vec2/` 里那份 400 棵树的真模型就是旧口径的产物，
/// 它装载成功 = 引擎在按"含义被换掉的 256 列"打分而没有任何一处报错 —— 那正是本项目
/// 最防不了的一类失效。缺那份文件时打 `[not-run]`（产物在不在场是环境事实，不是判据）。
#[test]
fn the_superseded_vec2_artifact_cannot_be_loaded() {
    let model_path = root().join(".corpus/train/vec2/r6-vec2-ember-gbdt-v2.mod");
    let cal_path = root().join(".corpus/train/r6-vec2-ember-gbdt-v2.cal");
    let (Ok(mt), Ok(ct)) = (
        std::fs::read_to_string(&model_path),
        std::fs::read_to_string(&cal_path),
    ) else {
        eprintln!("[not-run] 旧 vec2 产物不在场 —— 拒载这条没跑（不是通过）");
        return;
    };
    let e = r6_ml::gbdt::CalibratedTrees::parse(&mt, &ct)
        .expect_err("声明 r6-vec2 的旧模型必须拒载，不许静默按新口径打分");
    let msg = format!("{e}");
    assert!(msg.contains("r6-vec2"), "要把被拒的那个布局名说出来：{msg}");
}
