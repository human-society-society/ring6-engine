fn main(){
    for p in std::env::args().skip(1){
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        let name=std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
        println!("{name:<26} has_signer={}", pe.tables.has_signer());
    }
}
