//! 最小可跑示例：给一个文件，打印判决与它成立的依据。
//!
//! ```text
//! cargo run --release -p r6-engine --example scan_one -- <文件> [content 目录]
//! ```
//!
//! content 目录默认取仓库根的 `content/`（含规则包、模型、校准表）。
//! 这个示例故意把装载步骤写全：规则是参数、模型是参数，两者都缺席时引擎照跑，
//! 只是只剩结构层信号 —— 这本身就是设计的一部分。

use std::path::{Path, PathBuf};

use r6_engine::scan::{Context, Engine, EngineConfig, PublisherTrust};
use r6_ml::gbdt::CalibratedTrees;
use r6_sig::SigSet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(target) = args.next() else {
        eprintln!("用法: cargo run --example scan_one -- <文件> [content 目录]");
        std::process::exit(2);
    };
    let content = PathBuf::from(args.next().unwrap_or_else(|| "content".into()));

    let mut cfg = EngineConfig::default();

    // 规则包：YARA 风格的 v2 文本，装成可扫描的 SigSet。
    let rules_path = content.join("enforce_v8.rules");
    let mut sig = SigSet::new();
    match std::fs::read_to_string(&rules_path) {
        Ok(text) => {
            let n = sig.load_rules_v2(&text)?;
            eprintln!("规则包 {} 条（{}）", n, rules_path.display());
        }
        Err(e) => eprintln!("[warn] 读不到规则包（{e}）：只剩结构层与启发式"),
    }

    // 模型 + 校准表：两者在装载期互相校验，布局/维数/单调性任何一项不符都整体拒绝。
    let mod_path = content.join("r6-vec1280-v13.mod");
    let cal_path = content.join("r6-vec1280-v13.cal");
    match (
        std::fs::read_to_string(&mod_path),
        std::fs::read_to_string(&cal_path),
    ) {
        (Ok(m), Ok(c)) => match CalibratedTrees::parse(&m, &c) {
            Ok(t) => {
                eprintln!(
                    "模型 {}（{} 棵树，cap={}‰，布局 {}）",
                    t.label(),
                    t.tree_count(),
                    t.cap(),
                    t.layout()
                );
                cfg.trees = Some(t);
            }
            Err(e) => eprintln!("[warn] 模型拒载（{e}）：L3 不参与"),
        },
        _ => eprintln!("[warn] 缺模型文件：L3 不参与"),
    }

    let engine = Engine::new(sig.finish(), cfg)?;

    let data = std::fs::read(Path::new(&target))?;
    let ctx = Context {
        signers: &[],
        path_class: None,
        now: 0,
        seq: 1,
        ts_ms: 0,
        publisher_trust: PublisherTrust::Unknown,
    };
    let d = engine.scan(&data, &ctx)?;

    println!("文件    {}", target);
    println!("字节    {}", data.len());
    let det = &d.detection;
    println!("档位    {:?}", det.tier);
    println!("分数    {}‰", det.score.value());
    println!("主责层  {}", det.layer);
    println!("成员    {} 个", d.members.len());
    println!("证据    {} 条", det.evidence.len());
    for e in &det.evidence {
        match &e.note {
            Some(note) => println!("  · {:?} — {note}", e.kind),
            None => println!("  · {:?}", e.kind),
        }
    }
    Ok(())
}
