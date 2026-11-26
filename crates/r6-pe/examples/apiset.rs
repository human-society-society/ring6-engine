//! 诊断：批量统计 PE 导入表里指定的"能力族"组合，输出 TSV。
//! 用途：验证某个 API 组合判据在良性/恶意语料上的分离度。纯诊断。
use r6_pe::PeView;
use std::collections::BTreeSet;
use std::io::{self, BufRead};

fn has_api(pe: &PeView, names: &[&str]) -> bool {
    for imp in pe.tables.imports.iter() {
        for f in imp.functions.iter() {
            let Some(n) = f.name else { continue };
            let s = String::from_utf8_lossy(n);
            let low = s.to_ascii_lowercase();
            if names.iter().any(|x| low == *x) {
                return true;
            }
        }
    }
    false
}

fn main() {
    // 从 stdin 读文件路径（每行一个），输出: path<TAB>enc<TAB>enum<TAB>del<TAB>crypto_any<TAB>proc_inject
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(p) = line else { continue };
        let p = p.trim();
        if p.is_empty() { continue; }
        let Ok(b) = std::fs::read(p) else { continue };
        let Ok(pe) = PeView::parse(&b) else { continue; };
        let enc = has_api(&pe, &["cryptencrypt", "cryptencryptw", "cryptdecrypt", "cryptdecryptw"]);
        let gen = has_api(&pe, &["cryptgenkey", "cryptacquirecontextw", "cryptacquirecontexta"]);
        let enumf = has_api(&pe, &["findfirstfilew", "findfirstfilea", "findnextfilew", "findnextfilea"]);
        let del = has_api(&pe, &["deletefilew", "deletefilea", "removedirectoryw", "removedirectorya"]);
        let inject = has_api(&pe, &["virtualallocex", "writeprocessmemory", "createremotethread", "queueuserapc", "setthreadcontext"]);
        let hook = has_api(&pe, &["setwindowshookexa", "setwindowshookexw", "getasynckeystate"]);
        let net = has_api(&pe, &["urldownloadtofilea", "urldownloadtofilew", "socket", "connect", "wsastartup"]);
        let path = p.rsplit(['/', '\\']).next().unwrap_or(p);
        println!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", path, enc, gen, enumf, del, inject, hook, net);
    }
}
