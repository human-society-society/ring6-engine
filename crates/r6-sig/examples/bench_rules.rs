//! 规则装载 micro-benchmark：分离 parse / compile 计时，定位启动瓶颈。
use std::time::Instant;
fn main() {
    let path = std::env::args().nth(1).expect("需要规则包路径");
    let text = std::fs::read_to_string(&path).unwrap();
    eprintln!("规则包 {} 字节", text.len());
    let t = Instant::now();
    let rs = r6_sig::rulev2::RuleSet::parse(&text).expect("parse");
    let t_parse = t.elapsed();
    eprintln!("parse: {:?} ({} 条规则)", t_parse, rs.len());
    let t2 = Instant::now();
    let _m = r6_sig::RuleMatcher::compile(&rs).expect("compile");
    eprintln!("compile: {:?}", t2.elapsed());
}
