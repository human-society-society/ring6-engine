//! 诊断用：打印一份 PE 的导入 DLL / 函数名（只读，不进交付）。
use std::env;
use std::fs;

fn main() {
    for path in env::args().skip(1) {
        let Ok(bytes) = fs::read(&path) else { continue };
        let Ok(pe) = r6_pe::PeView::parse(&bytes) else {
            println!("{path}: 不是 PE");
            continue;
        };
        println!("=== {path} ===");
        println!("imports={} delay={} truncated={}",
                 pe.tables.imports.len(), pe.tables.delay_imports.len(),
                 pe.tables.imports_truncated);
        for i in pe.tables.imports.iter().chain(pe.tables.delay_imports.iter()).take(20) {
            let dll = String::from_utf8_lossy(i.dll);
            let names: Vec<String> = i.functions.iter().take(12)
                .map(|f| f.display()).collect();
            println!("  {:<40} delayed={} funcs={} {:?}", dll, i.delayed, i.functions.len(), names);
        }
    }
}
