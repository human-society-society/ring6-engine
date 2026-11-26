use std::collections::BTreeSet;
fn main(){
    let mut mal: BTreeSet<String> = BTreeSet::new();
    let mut ben: BTreeSet<String> = BTreeSet::new();
    let mode = std::env::args().nth(1).unwrap();
    for p in std::env::args().skip(2) {
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        for imp in pe.tables.imports.iter() {
            for f in imp.functions.iter() {
                if let Some(n)=f.name {
                    let s=String::from_utf8_lossy(n).to_ascii_lowercase();
                    if mode=="mal" { mal.insert(s); } else { ben.insert(s); }
                }
            }
        }
    }
    let out: Vec<String> = if mode=="mal" { mal.into_iter().collect() } else { ben.into_iter().collect() };
    println!("{}", out.join("\n"));
}
