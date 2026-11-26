//! 批量评测：读一份路径清单，逐件跑 L5 摘要，输出 JSONL。
//!
//! 用途是把"解析率 / 覆盖率 / 可达弱 / sink 分布 / 单件耗时"变成可复算的数字，
//! 而不是拿几件样本讲故事。`catch_unwind` 是刻意的：评测要的是"哪一件把解析器
//! 打崩了"，不是整批停在第一件畸形样本上。

use std::io::{BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(list) = args.next() else {
        eprintln!("用法: batch <list.txt> [out.jsonl]");
        std::process::exit(2);
    };
    let out_path = args.next();
    let mut out: Box<dyn Write> = match &out_path {
        Some(p) => Box::new(std::io::BufWriter::new(std::fs::File::create(p).unwrap())),
        None => Box::new(std::io::stdout().lock()),
    };
    let f = std::fs::File::open(&list).expect("清单打不开");
    let mut n = 0u32;
    for line in std::io::BufReader::new(f).lines() {
        let line = line.unwrap_or_default();
        let path = line.trim();
        if path.is_empty() || path.starts_with('#') {
            continue;
        }
        n += 1;
        let t0 = Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let data = std::fs::read(path).map_err(|_| "read")?;
            let pe = r6_pe::PeView::parse(&data).map_err(|_| "not-pe")?;
            r6_il::summarize(&pe, &data).map_err(|e| e.0)
        }));
        let ms = t0.elapsed().as_millis();
        let rec = match res {
            Ok(Ok(s)) => {
                let mut sinks: Vec<(String, u32)> = s
                    .sink_counts()
                    .into_iter()
                    .map(|(k, v)| (k.label().to_string(), v))
                    .collect();
                sinks.sort();
                let rec_json = s
                    .recovered_lines(3)
                    .iter()
                    .map(|l| format!("\"{}\"", esc(l)))
                    .collect::<Vec<_>>()
                    .join(",");
                let ev_json = s
                    .call_lines(3)
                    .iter()
                    .map(|l| format!("\"{}\"", esc(l)))
                    .collect::<Vec<_>>()
                    .join(",");
                let sink_json = sinks
                    .iter()
                    .map(|(k, v)| format!("\"{k}\":{v}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let level = match s.evidence() {
                    r6_il::Evidence::Full => "full",
                    r6_il::Evidence::Partial => "partial",
                    r6_il::Evidence::Refused => "refused",
                };
                format!(
                    "{{\"path\":\"{}\",\"ok\":true,\"ms\":{},\"runtime\":\"{}\",\"asm\":\"{}\",\"level\":\"{}\",\"total\":{},\"body\":{},\"parsed\":{},\"failed\":{},\"calls\":{},\"resolved\":{},\"reachable\":{},\"weak\":{},\"cov_ok\":{},\"entry\":{},\"calls\":{},\"rec\":[{}],\"ev\":[{}],\"sinks\":{{{}}}}}",
                    esc(path),
                    ms,
                    esc(&s.runtime),
                    esc(s.assembly.as_deref().unwrap_or("")),
                    level,
                    s.methods_total,
                    s.methods_with_body,
                    s.methods_parsed,
                    s.methods_failed,
                    s.call_sites,
                    s.call_tokens_resolved,
                    s.reachable,
                    s.reachability_weak,
                    s.coverage_ok(),
                    s.entry.as_deref().map(|e| format!("\"{}\"", esc(e))).unwrap_or_else(|| "null".into()),
                    s.calls.len(),
                    rec_json,
                    ev_json,
                    sink_json
                )
            }
            Ok(Err(e)) => format!(
                "{{\"path\":\"{}\",\"ok\":false,\"ms\":{},\"err\":\"{}\"}}",
                esc(path),
                ms,
                esc(e)
            ),
            Err(_) => format!(
                "{{\"path\":\"{}\",\"ok\":false,\"ms\":{},\"err\":\"panic\"}}",
                esc(path),
                ms
            ),
        };
        let _ = writeln!(out, "{rec}");
    }
    eprintln!("done {n}");
}
