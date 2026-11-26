fn main(){
    for p in std::env::args().skip(1){
        let Ok(b)=std::fs::read(&p) else {continue};
        let Ok(pe)=r6_pe::PeView::parse(&b) else {continue};
        let name=std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
        let mut best_name=String::new();
        let mut best_len: usize = 0;
        let mut best_zr: f64 = 0.0;
        for s in pe.sections.iter(){
            let st=s.raw_pointer as usize; let len=s.raw_size as usize;
            if len<1024||st>=b.len(){continue}
            let end=(st+len).min(b.len());
            let sec=&b[st..end];
            if sec.is_empty(){continue}
            if len>262144 && len>best_len {
                let zeros=sec.iter().filter(|&&x|x==0).count();
                best_len=len;
                best_name=s.name_str();
                best_zr=zeros as f64*100.0/sec.len() as f64;
            }
        }
        if best_len>0 {
            println!("{name:<28} 大节={best_name} size={best_len:<8} 零占比={best_zr:.1}%");
        }
    }
}
