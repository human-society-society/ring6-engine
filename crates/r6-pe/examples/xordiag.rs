fn is_textish(b:u8)->bool{ matches!(b,0x09|0x0a|0x0d|0x20..=0x7e) }
fn shannon(d:&[u8])->f64{
    if d.is_empty(){return 0.0}
    let mut c=[0u64;256]; for &b in d {c[b as usize]+=1}
    let n=d.len() as f64; let mut h=0.0;
    for &v in c.iter(){ if v>0 {let p=v as f64/n; h-=p*p.log2();}}
    h
}
fn best_keys(win:&[u8],min_pr:u32)->Vec<(u8,u32)>{
    let mut c=[0u32;256];
    for &b in win { for k in 0..=255u16 { if is_textish(b^(k as u8)){c[k as usize]+=1;} } }
    let n=win.len() as u32; let mut r:Vec<(u32,u8)>=(0..256).filter(|&k|k!=0).map(|k|(c[k],k as u8)).collect();
    r.sort_by(|a,b|b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    r.into_iter().take(3).filter(|(c,_)|(*c as u64)*1000>=(n as u64)*(min_pr as u64)).map(|(c,k)|(k,(c*1000/n))).collect()
}
fn main(){
    let p=std::env::args().nth(1).unwrap();
    let b=std::fs::read(&p).unwrap();
    let pe=r6_pe::PeView::parse(&b).unwrap();
    for s in pe.sections.iter(){
        if s.is_executable(){continue}
        let st=s.raw_pointer as usize; let len=s.raw_size as usize;
        if len<128||st>=b.len(){continue}
        let end=(st+len).min(b.len()); let sec=&b[st..end];
        let e=shannon(sec);
        println!("--- {} 熵={:.2} len={} {}", s.name_str(), e, len, if (4.0..=7.6).contains(&e){"在扫描范围"}else{"跳过"});
        if !(4.0..=7.6).contains(&e) {continue}
        let mut off=0;
        while off<sec.len(){
            let take=512.min(sec.len()-off); if take<128{break}
            let win=&sec[off..off+take]; 
            for (k,pr) in best_keys(win,400){
                let dec:Vec<u8>=win.iter().map(|x|x^k).collect();
                let txt:String=dec.iter().map(|&x|if is_textish(x){x as char}else{'.'}).collect();
                println!("  off={} key=0x{:02X} pr={}‰ : {}", off, k, pr, &txt[..txt.len().min(120)]);
            }
            off+=256;
        }
    }
}
