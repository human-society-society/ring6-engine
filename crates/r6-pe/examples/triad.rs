fn main(){
    let mut hit=0; let mut tot=0;
    for p in std::env::args().skip(1){
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        tot+=1;
        let mut names: Vec<String>=Vec::new();
        for imp in pe.tables.imports.iter(){
            for f in imp.functions.iter(){
                if let Some(n)=f.name { names.push(String::from_utf8_lossy(n).to_ascii_lowercase()); }
            }
        }
        let has=|x:&str| names.iter().any(|n| n==x);
        let enc = has("cryptencrypt");
        let enumf = has("findfirstfilew")||has("findfirstfilea")||has("findnextfilew")||has("findnextfilea");
        let del = has("removedirectoryw")||has("removedirectorya")||has("deletefilew")||has("deletefilea");
        let gen = has("cryptgenkey");
        if enc && enumf && del && gen {
            hit+=1;
            let name=std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
            println!("  命中三元组: {name}");
        }
    }
    println!("四元组(+CryptGenKey): {hit}/{tot}");
}
