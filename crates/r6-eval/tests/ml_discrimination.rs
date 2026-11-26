//! 演示评分卡的可分辨性测量（报告 §7.9 的**下限验证**，不是检出率声称）。
//!
//! 没有带标注的恶意样本（§19-Q8）之前，任何"检出率"的说法都是编的。这一条门只声称三件
//! 能测的事：
//! 1. **真实良性语料上分数必须趴着**。评分卡在 6098 个系统镜像上如果普遍给出高分，
//!    那它学到的不是恶意性，是"系统的样子" —— 这种模型上线就是大面积误报。
//! 2. **结构性对抗必须抬头**。用 §7.4 的合成对抗语料（清缓解位、造 RWX 节、截断镜像…）。
//! 3. **只改可控字段的变体不得刷分**。这条在 ML 侧由 `r6_ml::MAX_MUTABLE_CONTRIB` 执行，
//!    和启发层的同名上限是两道独立的闸门 —— 训练期降权是承诺，推理期封顶是我们自己的那一半。
//!
//! 权重是**演示用的手工评分卡**，不是产品模型；它存在的意义是让上面三条变成可失败的断言。

use std::path::PathBuf;

use r6_eval::adversarial::variants;
use r6_eval::corpus::walk_samples;
use r6_ml::{extract, Model};
use r6_pe::PeView;

/// 演示评分卡：**稀疏、只挂异常形态特征、不挂稠密特征**。
///
/// 这不是随手选的：第一版卡把 `entropy_max`/`import_apis` 这类"良性镜像本来就会打满"的
/// 维度也配上权重，结果所有良性样本都被推到分数下限（钳到 0），结构性对抗反而抬不起分 ——
/// 判据被钳位吃掉，看起来像"模型没反应"，实际是工作点选错了。真实模型的输出是概率，
/// 良性趴在低位、恶意抬头才叫分得开；这里的稀疏卡是给这个性质一个可失败的形式。
const DEMO_CARD: &str = "model\tDemo:M-PE\t1\t1\t0\nterm\trwx_sections\t500\n\
term\ttls_callbacks\t150\nterm\toverlay_permille\t200\n\
term\tpacker_name_hint\t250\nterm\ttimestamp_zero\t150";

fn card() -> Model {
    Model::parse_compact(DEMO_CARD).expect("演示评分卡必须合法")
}

fn score_of(m: &Model, bytes: &[u8]) -> i32 {
    match PeView::parse(bytes) {
        Ok(pe) => m.score(&extract(&pe, bytes)),
        Err(_) => 0,
    }
}

fn system32() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
        .join("System32")
}

fn base_pe() -> Vec<u8> {
    let p = system32().join("kernel32.dll");
    if p.is_file() {
        return std::fs::read(&p).expect("可读");
    }
    r6_pe::synthetic_pe_for_test()
}

#[test]
fn demo_card_sits_low_on_the_real_benign_corpus() {
    let dir = system32();
    if !dir.is_dir() {
        panic!("缺少 {}，本条门不接受静默跳过", dir.display());
    }
    let (samples, _stats) = walk_samples(
        &[dir],
        r6_eval::corpus::WalkLimit {
            max_files: 400,
            max_file_bytes: 4 * 1024 * 1024,
            exts: None,
        },
    );
    assert!(samples.len() >= 200, "采样太少：{}", samples.len());
    let m = card();
    let mut scores: Vec<i32> = Vec::new();
    for s in &samples {
        let Ok(bytes) = std::fs::read(&s.path) else {
            continue;
        };
        scores.push(score_of(&m, &bytes));
    }
    scores.sort_unstable();
    let n = scores.len();
    assert!(n >= 200, "可评分样本太少：{n}");
    let max = scores[n - 1];
    let p95 = scores[(n * 95) / 100];
    let nonzero = scores.iter().filter(|s| **s > 0).count();
    println!(
        "演示评分卡 × {} 个真实镜像：max={max} p95={p95} 出分率={}‰",
        n,
        (nonzero * 1000) / n
    );
    // 绊线来自实测：良性面上出分就是误报，比例必须极低、绝对值必须够不到询问档
    assert!(
        (nonzero * 1000) / n <= 50,
        "良性语料出分率 {}‰ 超过 50‰，这张卡学到的是系统的样子而不是恶意性",
        (nonzero * 1000) / n
    );
    assert!(p95 <= 60, "良性 p95 = {p95}，太高");
    assert!(max <= 300, "良性最高分 {max} 够到询问档了");
}

/// 结构性对抗要能抬头，而**只改可控字段的变体不许**抬头 —— 后半句是推理期封顶的直接证明。
///
/// 断言只挑"这张稀疏卡看得见的"维度（RWX 节）逐个要求，其余只要求"至少有一项抬分"。
/// 不写成"每一项结构异常都必须被发现" —— 真实模型有上百个特征，这张演示卡只有五个，
/// 把断言写成前者就是在替一个还不存在的模型背书。
#[test]
fn demo_card_separates_structure_from_mutable_edits() {
    let b = base_pe();
    let m = card();
    let base_score = score_of(&m, &b);
    let mut raised = 0usize;
    let mut struct_total = 0usize;
    for v in variants(&b) {
        let s = score_of(&m, &v.bytes);
        if v.expect_raised {
            struct_total += 1;
            if v.name == "struct_rwx_sections" {
                assert!(
                    s > base_score && s >= 500,
                    "{} 是 RWX 节维度，卡直接建模它，却没抬分：{s} ≤ {base_score}",
                    v.name
                );
            }
            if s > base_score {
                raised += 1;
            }
        }
        if v.mutable_only {
            // 时间戳与节名都是 mutable 项：正向合计封 60‰
            assert!(
                s <= base_score + 60,
                "{} 只改可控字段就得到 {s} 分（基线 {base_score}），ML 侧的可控上限失效",
                v.name
            );
        }
    }
    assert!(struct_total >= 4, "结构性对抗样本太少：{struct_total}");
    assert!(
        raised >= 1,
        "无一结构对抗抬分，叠加机制可能失效（base={base_score}）"
    );
}

/// 敌意镜像喂进特征层与推理层都不得 panic，且分数永远落在 0..=1000。
#[test]
fn hostile_and_truncated_images_stay_in_range() {
    let b = base_pe();
    let m = card();
    let mut state = 0x8bad_f00du32;
    for i in 0..1200 {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let mut v = b.clone();
        let cuts = (state as usize) % v.len();
        if i % 3 == 0 {
            v.truncate(cuts);
        } else {
            for _ in 0..1 + (i % 7) {
                let p = (state.rotate_left(i as u32 % 32) as usize) % v.len();
                v[p] = v[p].wrapping_add(i as u8);
            }
        }
        if let Ok(pe) = PeView::parse(&v) {
            let vec = extract(&pe, &v);
            for f in r6_ml::FEATURES {
                let x = vec.get(f.name).unwrap_or(-1);
                assert!((0..=1000).contains(&x), "{} 归一化越界：{x}", f.name);
            }
            let s = m.score(&vec);
            assert!((0..=1000).contains(&s), "模型分数越界：{s}");
        }
    }
}
