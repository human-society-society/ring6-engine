//! 真实脚本语料的误报门禁（L9 静态部分）。
//!
//! 新增一层"看什么都像混淆"的能力，最先该问的不是它能抓多少，而是它会不会把正常脚本
//! 顶到处置档。本机 PowerShell 模块目录里有几百个微软自己写的 `.ps1`/`.psm1`，
//! 还有 Windows/Program Files 下的 `.js`/`.vbs`/`.cmd` —— 它们事实上一律不该被处置。
//!
//! 跑法：`cargo test -p r6-engine --test script_corpus -- --nocapture`

use std::path::PathBuf;

use r6_engine::scan::{Context, Engine};
use r6_sig::SigSet;
use r6_types::verdict::ActionTier;

const EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "js", "vbs", "cmd", "bat", "wsf", "xml",
];

fn roots() -> Vec<PathBuf> {
    let sys = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
    let mut out = vec![
        sys.join("System32\\WindowsPowerShell\\v1.0\\Modules"),
        sys.join("System32\\WindowsPowerShell\\v1.0"),
        sys.join("WinSxS"),
        PathBuf::from("C:\\Program Files\\WindowsApps"),
    ];
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        out.push(PathBuf::from(pf));
    }
    out.into_iter().filter(|p| p.is_dir()).collect()
}

/// 递归收集脚本，深度与数量都设限（WinSxS 很深）。
fn collect(dir: &PathBuf, depth: usize, budget: &mut usize, out: &mut Vec<PathBuf>) {
    if depth > 4 || *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if *budget == 0 {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            collect(&path, depth + 1, budget, out);
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        if path.metadata().map(|m| m.len() > 4 << 20).unwrap_or(true) {
            continue;
        }
        out.push(path);
        *budget -= 1;
    }
}

#[test]
fn real_world_scripts_never_reach_action_tiers() {
    let mut budget = 400usize;
    let mut files = Vec::new();
    for r in roots() {
        collect(&r, 0, &mut budget, &mut files);
    }
    if files.len() < 20 {
        eprintln!(
            "跳过：本机只找到 {} 个脚本，样本不足以构成门禁",
            files.len()
        );
        return;
    }
    // 空特征库：这条门禁只考核"引擎自有能力会不会误伤"
    let engine = Engine::new(SigSet::new().finish(), Default::default()).expect("默认阈值必须自洽");
    let ctx = Context {
        signers: &[],
        path_class: Some("program-files"),
        now: 1_800_000_000,
        seq: 0,
        ts_ms: 0,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    };

    let mut scanned = 0usize;
    let mut with_obfuscation = 0usize;
    let mut max_score = 0u16;
    let mut max_path = String::new();
    let mut bands = [0usize; 5];
    let mut violations: Vec<String> = Vec::new();

    for path in &files {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let sha = r6_hash::sha256(&bytes);
        let Ok(r) = engine.scan_with_hash(&bytes, &sha, &ctx) else {
            continue;
        };
        scanned += 1;
        let score = r.root.fused.score.value();
        if r.root
            .fused
            .indicative
            .contains(&r6_types::verdict::Layer::Specialized)
        {
            with_obfuscation += 1;
        }
        if score > max_score {
            max_score = score;
            max_path = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
        }
        let band = match r.detection.tier {
            ActionTier::Allow => 0,
            ActionTier::Record => 1,
            ActionTier::Prompt => 2,
            ActionTier::Block => 3,
            ActionTier::Contain => 4,
        };
        bands[band] += 1;
        if r.detection.tier >= ActionTier::Prompt {
            let codes: Vec<String> = r
                .detection
                .evidence
                .iter()
                .filter_map(|e| match &e.kind {
                    r6_types::EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
                    _ => None,
                })
                .collect();
            violations.push(format!(
                "{} → {} score={} codes={:?}",
                path.display(),
                r.detection.tier,
                score,
                codes
            ));
        }
    }

    println!(
        "真实脚本语料：扫描 {scanned} 个；其中被判为含混淆形态 {with_obfuscation} 个；\n  档位分布 V0..V4 = {bands:?}\n  最高分 = {max_score} @ {max_path}"
    );
    for v in violations.iter().take(6) {
        println!("  {v}");
    }
    assert!(scanned >= 20, "样本太少（{scanned}），门禁没起作用");
    assert!(
        violations.is_empty(),
        "真实脚本被推到提示档以上：{} 例",
        violations.len()
    );
    // 混淆分上限是 400（< prompt_min 的 300？不 —— 400 > 300 会到 V2）。
    // 所以这里锁的是"纯混淆最多到 V2，且必须低于阻断档"。
    assert!(
        max_score < 500,
        "纯结构/混淆启发够到了阻断档：{max_score} @ {max_path}"
    );
}
