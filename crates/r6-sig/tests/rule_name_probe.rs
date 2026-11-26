// 复现用最小用例：两条规则（XML 声明 + xl/media/image1.png），扫一个真实 xlsx。
// 2026-11-04 的原始现象：把前一条规则的**名字**换掉，后一条规则的命中就回来了。
// 结论（已定位）：不是匹配器的锅 —— 命中一直在，是**报告层**只印主命中那条规则的名字。
//   r6-sig 的匹配器对两份包给出同样的命中集合（见本文件的断言）。
// 这个测试留在仓库里是为了钉住那条断言：改规则名不得改变别的规则是否命中。

const XMLDECL: &str =
    "$s1 = \"<?xml version=\\\"1.0\\\" encoding=\\\"UTF-8\\\" standalone=\\\"yes\\\"?>\"";
const PROBE: &str = "$s1 = \"xl/media/image1.png\"";

fn pack(name_a: &str) -> String {
    format!(
        "rule {a} {{\n    meta:\n        weight = 600\n        author = \"t\"\n    strings:\n        {x}\n    condition:\n        $s1\n}}\n\
         rule r6_p_00263 {{\n    meta:\n        weight = 600\n        author = \"t\"\n    strings:\n        {p}\n    condition:\n        $s1\n}}\n",
        a = name_a,
        x = XMLDECL,
        p = PROBE,
    )
}

/// 返回命中规则的**下标集合**（不是名字：名字本来就该随规则变）。
fn probe_hit_indexes(name_a: &str, data: &[u8]) -> Vec<usize> {
    let rs = r6_sig::rulev2::RuleSet::parse(&pack(name_a)).expect("parse");
    let m = r6_sig::RuleMatcher::compile(&rs).expect("compile");
    let mut v: Vec<usize> = m.eval(data).into_iter().map(|h| h.rule_idx).collect();
    v.sort_unstable();
    v
}

fn sample_bytes() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>");
    v.extend_from_slice(b"....");
    v.extend_from_slice(b"xl/media/image1.png");
    v
}

fn real_xlsx() -> Option<Vec<u8>> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.corpus/train/dike/DikeDataset-main/files/benign")
        .join("b8509895729b9ceded9f2c025c395c680b129be6817e1f9fc9ab779147851353.ole");
    std::fs::read(p).ok()
}

#[test]
fn rule_name_should_not_change_other_rule_hits() {
    let data = sample_bytes();
    assert_eq!(
        probe_hit_indexes("r6_p_00114", &data),
        probe_hit_indexes("t_xml", &data),
        "改规则名不该改别的规则的命中"
    );
}

#[test]
fn real_xlsx_probe_rule_hits_regardless_of_partner_name() {
    let Some(data) = real_xlsx() else {
        println!("corpus file missing; skip");
        return;
    };
    let long = probe_hit_indexes("r6_p_00114", &data);
    let short = probe_hit_indexes("t_xml", &data);
    println!("real xlsx long name  -> {long:?}");
    println!("real xlsx short name -> {short:?}");
    assert_eq!(long, short);
    assert!(
        long.contains(&1),
        "探针规则（xl/media/image1.png）应当命中原始字节面：{long:?}"
    );
}
