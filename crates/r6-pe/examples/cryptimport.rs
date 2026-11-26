//! 一次性诊断：统计导入表含加密 API 位的规模（决定"敏感API触发仿真"的触发面）。
use r6_pe::PeView;
fn main() {
    for spec in std::env::args().skip(1) {
        let (label, dir) = spec.split_once('=').unwrap_or((&spec, &spec));
        let mut files: Vec<String> = std::fs::read_dir(dir).ok().map(|rd|
            rd.filter_map(|e| e.ok()).map(|e| e.path().to_string_lossy().to_string())
              .filter(|p| p.ends_with(".exe")||p.ends_with(".dll")).collect()).unwrap_or_default();
        files.sort(); files.truncate(500);
        let mut n=0; let mut crypt=0; let mut genkey=0; let mut full=0;
        for p in &files {
            let Ok(b)=std::fs::read(p) else{continue};
            let Ok(pe)=PeView::parse(&b) else{continue};
            let mut names: Vec<String> = Vec::new();
            for imp in pe.tables.imports.iter().chain(pe.tables.delay_imports.iter()) {
                for f in imp.functions.iter() { if let Some(n)=f.name { names.push(String::from_utf8_lossy(n).to_string()); } }
            }
            let has=|s:&str| names.iter().any(|x| x.contains(s));
            let cacq=has("CryptAcquireContext"); let ckey=has("CryptGenKey"); let cenc=has("CryptEncrypt")||has("CryptDecrypt");
            n+=1; if cacq||cenc {crypt+=1;} if ckey{genkey+=1;} if cacq&&ckey&&cenc{full+=1;}
        }
        println!("== {label}: n={n} has_crypt_acq_or_enc={crypt} has_genkey={genkey} full_import_chain={full}");
    }
}
