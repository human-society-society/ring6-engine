fn is_textish(b:u8)->bool{ matches!(b,0x09|0x0a|0x0d|0x20..=0x7e) }
fn shannon(d:&[u8])->f64{
    if d.is_empty(){return 0.0}
    let mut c=[0u64;256]; for &b in d {c[b as usize]+=1}
    let n=d.len() as f64; let mut h=0.0;
    for &v in c.iter(){ if v>0 {let p=v as f64/n; h-=p*p.log2();}}
    h
}
fn best_keys(win:&[u8])->Vec<(u8,usize,usize)>{
    let mut cand:Vec<(usize,usize,u8)>=Vec::new();
    for k in 1..=255u8{
        let (mut run,mut best,mut bd)=(0usize,0usize,0usize);
        let mut seen=[false;256]; let mut dn=0usize;
        for &b in win{
            let c=b^k;
            if is_textish(c){ run+=1; if !seen[c as usize]{seen[c as usize]=true;dn+=1;}
                if run>best{best=run;bd=dn;} } else {run=0;seen=[false;256];dn=0;}
        }
        if best>=20 && bd>=8 {cand.push((best,bd,k));}
    }
    cand.sort_by(|a,b|b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    cand.into_iter().take(3).map(|(r,d,k)|(k,r,d)).collect()
}
fn main(){
    let p=std::env::args().nth(1).unwrap();
    let b=std::fs::read(&p).unwrap();
    let pe=r6_pe::PeView::parse(&b).unwrap();
    for s in pe.sections.iter(){
        let st=s.raw_pointer as usize; let len=s.raw_size as usize;
        if len<128||st>=b.len(){continue}
        let end=(st+len).min(b.len()); let sec=&b[st..end];
        let e=shannon(sec);
        let inrange=(4.0..=7.6).contains(&e);
        println!("--- {} exec={} 熵={:.2} len={} {}", s.name_str(), s.is_executable(), e, len, if inrange{"扫"}else{"跳过"});
        if !inrange{continue}
        let scan_len=if s.is_executable(){len.min(128*1024)}else{len};
        let mut off=0; let mut n=0;
        while off<scan_len {
            let take=512.min(scan_len-off); if take<128{break}
            let win=&sec[off..off+take];
            let keys=best_keys(win);
            if !keys.is_empty() && n<8 {
                println!("   off={} keys={:?}", off, keys);
                n+=1;
            }
            off+=256;
        }
    }
}
