fn main(){
    for p in std::env::args().skip(1) {
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        let name=std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
        println!("== {name} ({} B)", b.len());
        for imp in pe.tables.imports.iter() {
            let dll=String::from_utf8_lossy(imp.dll);
            let funcs:Vec<String>=imp.functions.iter().take(40).map(|f| match f.name {
                Some(n)=>String::from_utf8_lossy(n).to_string(),
                None=>format!("#{:?}", f.ordinal),
            }).collect();
            println!("   {dll}: {}", funcs.join(","));
        }
    }
}
