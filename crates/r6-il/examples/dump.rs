//! 手工验收用：`cargo run -p r6-il --example dump -- <pe>`。
//!
//! 输出刻意做成"人能逐条核对"的形态：入口、覆盖率、sink 计数、前若干条字符串。

use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("用法: dump <pe>");
        return ExitCode::from(2);
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("读取失败: {e}");
            return ExitCode::from(2);
        }
    };
    let pe = match r6_pe::PeView::parse(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("不是 PE: {e:?}");
            return ExitCode::from(2);
        }
    };
    match r6_il::summarize(&pe, &data) {
        Ok(s) => {
            println!("runtime      : {}", s.runtime);
            println!("assembly     : {:?}", s.assembly);
            println!("entry        : {:?} (rooted={})", s.entry, s.rooted);
            println!(
                "methods      : total {} / body {} / parsed {} / failed {}",
                s.methods_total, s.methods_with_body, s.methods_parsed, s.methods_failed
            );
            println!(
                "calls        : sites {} / resolved {}",
                s.call_sites, s.call_tokens_resolved
            );
            println!(
                "coverage     : {:.1}% (ok={})",
                s.coverage() * 100.0,
                s.coverage_ok()
            );
            println!("reachable    : {}", s.reachable);
            println!("line         : {}", s.summary_line());
            println!("sinks        : {}", s.top_sinks(32));
            for hit in &s.sinks {
                println!(
                    "  {:>16}  x{:<4}  {}   <- {}",
                    hit.kind.label(),
                    hit.count,
                    hit.target,
                    hit.caller
                );
            }
            println!("strings      : {}", s.strings.len());
            for st in s.strings.iter().take(12) {
                println!("  {st:?}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("L5 拒绝: {e}");
            ExitCode::from(1)
        }
    }
}
