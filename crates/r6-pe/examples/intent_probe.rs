fn main(){
    for p in std::env::args().skip(1) {
        let Ok(b) = std::fs::read(&p) else { continue };
        let Ok(pe) = r6_pe::PeView::parse(&b) else { continue };
        let has_code = pe.sections.iter().any(|s| s.is_executable());
        let r = r6_pe::import_intent::analyze(&pe.tables, has_code);
        let name = std::path::Path::new(&p).file_name().unwrap().to_string_lossy();
        println!("== {name} prior={} band={}", r.triage_prior, r.band);
        for f in &r.families {
            if f.distinct_rules>0 {
                println!("   {} all={} scoring={} rules={:?}", f.family.tag(), f.distinct_rules, f.scoring_rules, f.rules);
            }
        }
        if !r.lethal_pairs.is_empty() { println!("   LETHAL: {:?}", r.lethal_pairs); }
    }
}
