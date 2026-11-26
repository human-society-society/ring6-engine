fn main(){
    let mut hit=0; let mut tot=0;
    for p in std::env::args().skip(1) {
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        tot+=1;
        let mut names: Vec<String> = Vec::new();
        for imp in pe.tables.imports.iter() {
            for f in imp.functions.iter() {
                if let Some(n)=f.name { names.push(String::from_utf8_lossy(n).to_ascii_lowercase()); }
            }
        }
        let has=|x:&str| names.iter().any(|n| n==x);
        let res_loader = (has("findresourcew")||has("findresourcea")) 
            && (has("loadresource")) && (has("lockresource"))
            && (has("virtualprotect")||has("virtualalloc"));
        let dyn_resolve = has("loadlibrarya")||has("loadlibraryw")||has("getprocaddress");
        if res_loader {
            hit+=1;
            let name=std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
            println!("  {name}  res_loader=true dyn_resolve={dyn_resolve}  .text/文件={:.2}%", {
                let t=pe.sections.iter().find(|s| s.name_str().contains("text")).map(|s|s.raw_size).unwrap_or(0);
                t as f64 / b.len() as f64 * 100.0
            });
        }
    }
    println!("资源加载组合命中: {hit}/{tot}");
}
