//! 规则形状：`evidence_breadth`（这条规则成立时最少需要几条不同的字符串）。
//!
//! 它是"发布者信任闸"的分拣依据：宽度 1 的规则是**单串**规则 ——
//! 一段通用串自己就成立 ⇒ 命中一个签名可信的厂商二进制时不足以定罪；
//! 宽度 ≥ 2 的规则要求两段互不相干的字面量同时成立 ⇒ 是两路证据，签名洗不掉。

use r6_sig::rulev2::RuleSet;

fn breadth(pack: &str) -> usize {
    let rs = RuleSet::parse(pack).expect("规则包必须可解析");
    assert_eq!(rs.len(), 1, "这个测试只放一条规则");
    rs.rules[0].evidence_breadth()
}

#[test]
fn a_single_string_rule_has_breadth_one() {
    let b = breadth(
        r#"
rule r6_bw_solo {
    meta:
        weight = 600
    strings:
        $s1 = "SOMETHING"
    condition:
        $s1
}
"#,
    );
    assert_eq!(b, 1, "单串规则的宽度必须是 1");
}

#[test]
fn a_conjunction_rule_has_breadth_two() {
    let b = breadth(
        r#"
rule r6_bw_conj {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
        $s2 = "BBB"
    condition:
        $s1 and $s2
}
"#,
    );
    assert_eq!(b, 2, "合取规则的宽度必须是 2");
}

#[test]
fn all_of_them_counts_every_string() {
    let b = breadth(
        r#"
rule r6_bw_all {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
        $s2 = "BBB"
        $s3 = "CCC"
    condition:
        all of them
}
"#,
    );
    assert_eq!(b, 3, "`all of them` 的宽度是字符串条数");
}

#[test]
fn any_of_them_is_still_only_one_string() {
    // `any of them` 只需要**一段**成立 ⇒ 它与单串规则是同一种证据形状。
    // 这一点弄错的话，"单串不足以定罪"这条闸就会漏掉一大类规则。
    let b = breadth(
        r#"
rule r6_bw_any {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
        $s2 = "BBB"
    condition:
        any of them
}
"#,
    );
    assert_eq!(b, 1, "`any of them` 的宽度是 1");
}

#[test]
fn filesize_and_negation_carry_no_string_evidence() {
    let b = breadth(
        r#"
rule r6_bw_size {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
    condition:
        $s1 and filesize < 1024
}
"#,
    );
    assert_eq!(b, 1, "filesize 不增加证据宽度");

    let b = breadth(
        r#"
rule r6_bw_not {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
    condition:
        not $s1
}
"#,
    );
    assert_eq!(b, 0, "否定式命中不构成内容证据");
}

#[test]
fn an_or_takes_the_narrowest_branch() {
    let b = breadth(
        r#"
rule r6_bw_or {
    meta:
        weight = 600
    strings:
        $s1 = "AAA"
        $s2 = "BBB"
        $s3 = "CCC"
    condition:
        $s1 or ($s2 and $s3)
}
"#,
    );
    assert_eq!(b, 1, "or 取最窄的一支（存在只靠一段字符串就成立的路）");
}
