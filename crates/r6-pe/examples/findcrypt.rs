use r6_pe::PeView;
fn main(){
 for spec in std::env::args().skip(1){
  let dir=&spec;
  let files:Vec<String>=std::fs::read_dir(dir).ok().map(|rd|rd.filter_map(|e|e.ok()).map(|e|e.path().to_string_lossy().to_string()).filter(|p|p.ends_with(".exe")||p.ends_with(".dll")).collect()).unwrap_or_default();
  for p in files{
   let Ok(b)=std::fs::read(&p) else{continue}; let Ok(pe)=PeView::parse(&b) else{continue};
   let mut names:Vec<String>=Vec::new();
   for imp in pe.tables.imports.iter().chain(pe.tables.delay_imports.iter()){for f in imp.functions.iter(){if let Some(n)=f.name{names.push(String::from_utf8_lossy(n).to_string());}}}
   let has=|s:&str|names.iter().any(|x|x.contains(s));
   if has("CryptAcquireContext")&&has("CryptGenKey")&&(has("CryptEncrypt")||has("CryptDecrypt")){
    println!("{}",p);
   }
  }
 }
}
