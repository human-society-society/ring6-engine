// 真值对照：匹配器自己说哪些规则命中了（原始字节面），供良性闸仪器对账。
// 2026-11-04 的教训：人读输出只印**主命中**那条规则的名字（实测同一件良性文件，
// 原始字节面真值 13 条命中，人读文本只露出 9 个名字，JSON 露出 17 个）⇒
// 良性闸必须读 --json，不能读人读文本。见 tools/rules_vet.py 的纪律 3。

use std::collections::BTreeSet;

#[test]
fn matcher_truth_for_known_benign_file() {
    let pack = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.corpus/rules/enforce_v8/partners.rules");
    let Ok(pack_text) = std::fs::read_to_string(&pack) else {
        println!("pack missing; skip");
        return;
    };
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.corpus/train/dike/DikeDataset-main/files/benign")
        .join("b8509895729b9ceded9f2c025c395c680b129be6817e1f9fc9ab779147851353.ole");
    let Ok(data) = std::fs::read(&file) else {
        println!("corpus file missing; skip");
        return;
    };

    let rs = r6_sig::rulev2::RuleSet::parse(&pack_text).expect("parse pack");
    let m = r6_sig::RuleMatcher::compile(&rs).expect("compile");
    let truth: BTreeSet<String> = m.eval(&data).into_iter().map(|h| h.name).collect();
    println!("matcher ground truth (raw face): {} rules", truth.len());
    for n in truth.iter() {
        println!("   {n}");
    }
    // 这条规则在原始字节面确实命中（xlsx 的中央目录里有它）—— 人读输出曾经看不见它。
    assert!(
        truth.contains("r6_p_00263"),
        "xl/media/image1.png 在原始字节面应当命中"
    );
}
