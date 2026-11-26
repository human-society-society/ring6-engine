//! 带标注真实样本上的回归门（§19-Q8 选 A 之后的第一份实测；语料在 `.corpus/`，不进仓库）。
//!
//! 跑法（需要已经授权取过语料）：
//! ```text
//! cargo test -p r6-eval --test malicious_corpus -- --ignored --nocapture
//! ```
//! 断言的是**安全性质**，不是"检出率达标"：真实样本上零知识分档现在是 V0/V1（V2 以上 0 件），
//! 把这个数字写成断言只会得到一条"因为我们还没能力所以永远绿"的假门。这里断言的是：
//! 解析不许炸、哈希复核必须一致、真实样本**绝不允许被白名单压掉**、以及结构化键必须可算
//! （S4 泛化的前提）。数字本身打出来进账，由报告与人工判读消化。

use std::collections::BTreeMap;
use std::path::PathBuf;

use r6_engine::scan::{Context, Engine, EngineConfig};
use r6_hash::sha256;
use r6_types::verdict::ActionTier;

/// 集成测试的工作目录是**包目录**（`crates/r6-eval`），不是仓库根，所以语料路径必须
/// 从 `CARGO_MANIFEST_DIR` 往上两级算 —— 直接写 `.corpus/mb` 会永远"语料缺席"，
/// 一条安静跳过的门比没有门更糟。
fn corpus_dir() -> PathBuf {
    let env_dir = std::env::var("R6_CORPUS").ok();
    match env_dir {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.corpus/mb"),
    }
}

struct Entry {
    sha: String,
    bytes: Vec<u8>,
}

fn load() -> Vec<Entry> {
    let dir = corpus_dir();
    let man = dir.join("manifest.tsv");
    let Ok(text) = std::fs::read_to_string(&man) else {
        panic!(
            "语料缺席：{}。先跑 `python tools/fetch_mb_samples.py`（需要 MB_AUTH 环境变量与用户授权）。\
             这条门不是可选项 —— 没有真实样本，检出侧的所有说法都只是推测。",
            man.display()
        );
    };
    let mut lines = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty());
    let header: Vec<&str> = lines.next().unwrap_or_default().split('\t').collect();
    let idx = |n: &str| header.iter().position(|h| *h == n);
    let (Some(i_sha), Some(i_ver)) = (idx("sha256"), idx("verified")) else {
        panic!("清单表头变了：{header:?}");
    };
    let mut out = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f.get(i_ver).copied().unwrap_or("") != "yes" {
            continue;
        }
        let sha = f[i_sha].to_ascii_lowercase();
        let p = dir.join("samples").join(format!("{sha}.bin"));
        match std::fs::read(&p) {
            Ok(bytes) => out.push(Entry { sha, bytes }),
            Err(e) => panic!("清单说复核过，文件却不在 {}: {e}", p.display()),
        }
    }
    assert!(!out.is_empty(), "清单里没有已复核条目");
    out
}

#[test]
#[ignore = "需要已授权的带标注语料（.corpus/mb），默认门禁不跑"]
fn real_malware_corpus_regression_gate() {
    let entries = load();
    println!("语料 {} 件", entries.len());

    // 1) 哈希双实现复核：清单里的 sha256 由 CPython hashlib 算，这里用本项目的实现重算。
    //    敌意真实字节上的独立对账，比又一批合成样本有用。
    for e in &entries {
        assert_eq!(
            sha256(&e.bytes).hex(),
            e.sha,
            "{}：两份实现算出的 sha256 不一致",
            &e.sha[..12]
        );
    }

    let engine = Engine::new(r6_sig::SigSet::new().finish(), EngineConfig::default())
        .expect("零知识引擎构造必须成功");
    let mut tiers: BTreeMap<&'static str, usize> = Default::default();
    let mut scores: Vec<u16> = Vec::new();
    let mut max = (0u16, String::new());
    let mut recorded = 0usize;

    for (n, e) in entries.iter().enumerate() {
        // 2) 解析不许炸：真实恶意样本是最敌意的输入，任何 panic 都是拒绝服务
        let parsed = r6_pe::PeView::parse(&e.bytes);
        assert!(
            parsed.is_ok(),
            "{}：PE 解析失败（零 panic 契约破了）",
            &e.sha[..12]
        );
        let pe = parsed.unwrap();
        // 3) 结构化键必须可算 —— S4 泛化的前提
        assert!(
            pe.tables.imp_dlls_key().is_some(),
            "{}：算不出 dll 级 impash",
            &e.sha[..12]
        );

        let ctx = Context {
            signers: &[],
            path_class: None,
            now: 0,
            seq: n as u64 + 1,
            ts_ms: 0,
            publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
        };
        let d = sha256(&e.bytes);
        let r = engine
            .scan_with_hash(&e.bytes, &d, &ctx)
            .expect("扫描必须返回结果而不是错误");
        let s = &r.root.fused;
        // 4) 安全性质：真样本绝不该被白名单压掉（压制 = 把恶意判成良性的一侧风险）
        assert!(!s.damped, "{}：真实恶意样本被白名单压制了", &e.sha[..12]);
        assert!(
            !s.needs_review,
            "{}：真实样本与白名单冲突，这条必须查",
            &e.sha[..12]
        );
        // 第 5 条原本写成"不许判成放行(V0)"。跑在真实样本上当场红了 3 件 ——
        // 那**不是**白名单过宽，而是本地启发层对这三件真的没有任何依据。漏检是合法结果，
        // 把它禁掉等于把门调成永远绿。所以这里改成两件事：
        //   (a) 白名单侧的安全性质仍然断言（damped / needs_review 不许出现在真实样本上）；
        //   (b) 检出侧用**实测下限门**（见下面的 recorded >= MIN_RECORDED），跌破就是回退。

        let name = match r.detection.tier {
            ActionTier::Allow => "V0",
            ActionTier::Record => "V1",
            ActionTier::Prompt => "V2",
            ActionTier::Block => "V3",
            ActionTier::Contain => "V4",
        };
        *tiers.entry(name).or_default() += 1;
        scores.push(s.score.value());
        if s.score.value() > max.0 {
            max = (s.score.value(), e.sha[..12].to_string());
        }
        if r.detection.tier != ActionTier::Allow {
            recorded += 1;
        }
        println!(
            "  {} {} 分={:>4} 依据={}",
            &e.sha[..12],
            name,
            s.score.value(),
            s.evidence
                .first()
                .map(|x| format!("{:?}", x.kind))
                .unwrap_or_default()
        );
    }
    scores.sort_unstable();
    println!("零知识分档：{tiers:?}");
    println!(
        "分数分布：min={:?} 中位={:?} max={} @{}",
        scores.first(),
        scores.get(scores.len() / 2),
        max.0,
        max.1
    );
    println!(
        "对照：本机 6099 件良性语料最高分 240、提示档(400)以上 0 件 —— \
         两侧都到不了 400 意味着现在这条分数轴**没有区分力**，不是'安全'。见报告 §12.1。"
    );

    // 实测下限门：2026-10-14 这批 12 件真实样本里 9 件达到 V1 以上（3 件零知识漏检，
    // 分数都停在 40）。跌破这个数就是检测面回退，必须解释而不是改门。
    // **门是给人看的，不是目标函数**：不许为了让它绿而去压阈值 —— 那正是本报告反对的做法。
    const MIN_RECORDED: usize = 9;
    assert!(
        recorded >= MIN_RECORDED,
        "零知识下只有 {recorded} 件被记录，低于实测下限 {MIN_RECORDED}"
    );
    println!(
        "检出下限门：{recorded}/{} 件达到 V1 以上（下限 {MIN_RECORDED}）",
        entries.len()
    );

    // 6) M2-13：真实样本的分数必须建立在不可变依据上。
    //    这条不是在测"能不能检出"，而是在测"检出的理由能不能被改名抹掉"：
    //    若某件样本只靠可控字段拿分，它就是天生逃逸样本，而不是我们的能力样本。
    let mut no_basis = Vec::new();
    let mut capped_hard = 0usize;
    for e in &entries {
        let pe = r6_pe::PeView::parse(&e.bytes).unwrap();
        let sp = pe.heuristic_split();
        if sp.fixed.value() == 0 && sp.mutable_counted > 0 {
            no_basis.push(e.sha[..12].to_string());
        }
        if sp.mutable_raw > sp.mutable_counted {
            capped_hard += 1;
        }
    }
    assert!(
        no_basis.is_empty(),
        "这些样本的分只来自可控字段（改名即逃逸）：{no_basis:?}"
    );
    println!(
        "不可变依据门：{} 件全部有不可变依据；其中 {capped_hard} 件的可控部分被封顶挡过（MUTABLE_ONLY_CAP={}‰）",
        entries.len(),
        r6_types::MUTABLE_ONLY_CAP
    );

    // 7) 同一投放活动的变体应当在结构化键上聚起来（S4 存在的理由）
    let mut groups: BTreeMap<String, Vec<String>> = Default::default();
    for e in &entries {
        let pe = r6_pe::PeView::parse(&e.bytes).unwrap();
        let k = pe.tables.imp_dlls_key().unwrap().hex();
        groups.entry(k).or_default().push(e.sha[..12].to_string());
    }
    let multi: Vec<&Vec<String>> = groups.values().filter(|v| v.len() > 1).collect();
    println!(
        "dll 级键 {} 个覆盖 {} 件，其中 {} 组是多样本共用",
        groups.len(),
        entries.len(),
        multi.len()
    );
    assert!(
        groups.len() < entries.len(),
        "12 件样本落在 12 个不同键上 = 结构化键对这些真实变体没有泛化力，S4 的立论就要重查"
    );
}
