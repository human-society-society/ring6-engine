fn main() {
    let p = std::env::args().nth(1).unwrap();
    let data = std::fs::read(&p).unwrap();
    let pe = match r6_pe::PeView::parse(&data) {
        Ok(p) => p,
        Err(e) => {
            println!("not pe: {e}");
            return;
        }
    };
    match r6_il::summarize(&pe, &data) {
        Ok(s) => {
            println!("{}", s.summary_line());
            for l in s.call_lines(24) {
                println!("  · {l}");
            }
            for l in s.recovered_lines(8) {
                println!("  ~ {l}");
            }
            println!("  strings={} calls={}", s.strings.len(), s.calls.len());
        }
        Err(e) => println!("ERR {e}"),
    }
}
