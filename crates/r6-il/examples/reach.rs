fn main() {
    let p = std::env::args().nth(1).unwrap();
    let data = std::fs::read(&p).unwrap();
    let pe = r6_pe::PeView::parse(&data).unwrap();
    let mut t = Vec::new();
    match r6_il::summarize_traced(&pe, &data, Some(&mut t)) {
        Ok(s) => {
            println!("{}", s.summary_line());
            for (n, r) in &t {
                if *r {
                    println!("  + {n}");
                }
            }
        }
        Err(e) => println!("ERR {e}"),
    }
}
