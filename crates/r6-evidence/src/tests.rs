//! 账本的测试重心不是"能写能读"，而是**篡改必须失败**。
//!
//! 一本没人验证过的哈希链和一本普通日志的作用力相同 —— 都是零。所以这里的主要断言
//! 全部是攻击性的：改一个字节、删一行、换一行、提前两行、把整本按新链重做，
//! 每一种都要红。

use super::*;
use r6_types::json::JsonValue;

fn detail(k: &str, v: &str) -> JsonValue {
    JsonValue::obj(vec![
        ("note", JsonValue::str(v)),
        ("key", JsonValue::str(k)),
    ])
}

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn ledger_with(n: usize) -> Ledger {
    let mut l = Ledger::new();
    for i in 0..n {
        l.append(Entry::new(
            Action::Detection,
            1_700_000_000_000 + i as i64,
            format!("{:064x}", i),
            detail("k", "v"),
        ))
        .unwrap();
    }
    l
}

#[test]
fn append_is_the_only_way_in_and_the_chain_links() {
    let mut l = Ledger::new();
    assert_eq!(l.head(), GENESIS);
    let s0 = l
        .append(Entry::new(Action::Detection, 1, SHA_A, detail("a", "1")))
        .unwrap()
        .clone();
    assert_eq!(s0.prev, GENESIS);
    let s1 = l
        .append(Entry::new(Action::Quarantine, 2, SHA_A, detail("a", "2")))
        .unwrap()
        .clone();
    assert_eq!(s1.prev, s0.hash, "第二行必须指向第一行的哈希");
    assert_eq!(l.len(), 2);
    // 往返：写出去再读回来，必须逐字段一致（读回来这条路同时是验证）
    let text = l.to_text();
    let back = Ledger::load(&text).unwrap();
    assert_eq!(back.entries(), l.entries());
    assert_eq!(back.merkle_root(), l.merkle_root());
}

#[test]
fn a_single_flipped_byte_in_the_body_breaks_the_chain() {
    let l = ledger_with(3);
    let text = l.to_text();
    // 找正文里的 'v'（detail 的值），改成 'w'
    let tampered = text.replacen("\"v\"", "\"w\"", 1);
    assert_ne!(tampered, text, "样本里得有可改的东西");
    let e = Ledger::load(&tampered).unwrap_err();
    assert!(
        matches!(e, LedgerError::BadRowHash { .. }),
        "改一个字节居然通过了，或错到了别的类别：{e}"
    );
    // 报错必须指得出是哪一行，并给出去哪找正确值
    assert!(e.to_string().contains("第 1 行"), "{e}");
    assert!(e.to_string().contains("重算"), "{e}");
}

#[test]
fn editing_the_hash_field_alone_does_not_help() {
    // 最常见的"我以为改内容不改哈希就行"：正文不动，只把第二行的行哈希换掉。
    let l = ledger_with(2);
    let text = l.to_text();
    let real = l.entries()[1].hash.clone();
    let fake = format!(
        "{}{}",
        if &real[..1] == "0" { "1" } else { "0" },
        &real[1..]
    );
    assert_eq!(fake.len(), real.len());
    assert_ne!(fake, real);
    let tampered = text.replace(&real, &fake);
    assert_ne!(tampered, text, "样本里得真找得到那个哈希");
    let e = Ledger::load(&tampered).unwrap_err();
    assert!(
        matches!(e, LedgerError::BadRowHash { .. }),
        "改了行哈希居然过了，或错到了别的类别：{e}"
    );
    assert!(
        e.to_string().contains("重算"),
        "报错要说得出重算值与记录值：{e}"
    );
}

#[test]
fn forging_one_row_forces_forging_every_later_row() {
    // 这才是哈希链真正买到的东西：把某行的正文改掉**并且**把该行哈希重算成自洽值，
    // 这一行自己已经查不出来了（单独复核它会说"一致"），但它后面每一行的 prev
    // 都追不上新哈希——伪造一行等于必须伪造整条尾巴。
    let l = ledger_with(3);
    let text = l.to_text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    let (body, _hash_part) = lines[1].split_once('\t').unwrap();
    let tampered_body = body.replacen("\"v\"", "\"w\"", 1);
    assert_ne!(tampered_body, body, "样本里得有可改的东西");
    // prev 就是上一行的行哈希；重算 = sha256(prev 的 ASCII ‖ 正文)
    let prev = l.entries()[1].prev.clone();
    let new_hash = r6_hash::sha256(&[prev.as_bytes(), tampered_body.as_bytes()].concat()).hex();
    let forged = format!("{tampered_body}\t{{\"hash\":\"{new_hash}\"}}");
    let fixed: Vec<String> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 1 {
                forged.clone()
            } else {
                (*l).to_string()
            }
        })
        .collect();
    let doc = fixed.join("\n") + "\n";

    // 逐行独立复核第 2 行：正文与哈希对得上（说明"本行自洽"这件事本身不够）
    let (b2, h2) = fixed[1].split_once('\t').unwrap();
    assert!(h2.contains(&new_hash), "自证：伪造行必须自带自洽哈希");
    assert_eq!(
        r6_hash::sha256(&[prev.as_bytes(), b2.as_bytes()].concat()).hex(),
        new_hash,
        "伪造行必须能通过'只看这一行'的复核"
    );
    // 整本验必须红，而且红在第 3 行的 prev 上
    let e = Ledger::load(&doc).unwrap_err();
    assert!(
        matches!(e, LedgerError::BrokenChain { line: 3, .. }),
        "只改一行本该把下游全带崩，实际：{e}"
    );
    let msg = e.to_string();
    assert!(msg.contains("第 3 行"), "{msg}");
    assert!(
        msg.contains(&prev) || msg.contains(&new_hash),
        "报错要给出两边到底是谁：{msg}"
    );
}

#[test]
fn deleting_a_middle_line_is_detected_not_tolerated() {
    let l = ledger_with(4);
    let text = l.to_text();
    let lines: Vec<&str> = text.lines().collect();
    // 删掉第 2 行（下标 1）：第 3 行的 prev 就追不上第 1 行的哈希
    let dropped = format!("{}\n{}\n{}", lines[0], lines[2], lines[3]);
    let e = Ledger::load(&dropped).unwrap_err();
    assert!(matches!(e, LedgerError::BrokenChain { .. }), "{e}");
}

#[test]
fn swapping_two_lines_is_detected() {
    let l = ledger_with(3);
    let text = l.to_text();
    let lines: Vec<&str> = text.lines().collect();
    let swapped = format!("{}\n{}\n{}", lines[1], lines[0], lines[2]);
    assert!(Ledger::load(&swapped).is_err(), "换行序必须失败");
}

#[test]
fn truncating_the_tail_is_visible_only_by_the_head_not_by_the_chain() {
    // 诚实记账：**截断尾部在这本账内部是检不出来的**（剩下的部分仍然自洽）。
    // 能检出截断的只有外部锚定的链头（merkle_root 送到别处）。这条测试就是为了让
    // "这份账本证明得了什么、证明不了什么"在代码里留下书面证据。
    let l = ledger_with(5);
    let text = l.to_text();
    let lines: Vec<&str> = text.lines().take(3).collect();
    let truncated = format!("{}\n", lines.join("\n"));
    let back = Ledger::load(&truncated).expect("截尾在账本内部自洽，这是设计事实不是漏洞");
    assert_eq!(back.len(), 3);
    assert_ne!(
        back.merkle_root(),
        l.merkle_root(),
        "但链头/根必须不同 —— 外部锚点才是防截断的那一环"
    );
}

#[test]
fn garbage_at_the_door_is_refused_not_recorded() {
    let mut l = Ledger::new();
    // 脏主键：账本要能和别的系统 join，必须在门口拦
    assert!(matches!(
        l.append(Entry::new(
            Action::Detection,
            1,
            "not-a-hash",
            detail("k", "v")
        ))
        .unwrap_err(),
        LedgerError::BadSubject(_)
    ));
    // actor 里塞换行 = 破坏逐行结构 = 可以伪造一整行
    let bad = Entry::new(Action::Detection, 1, SHA_A, detail("k", "v")).by("a\nb");
    assert!(matches!(
        l.append(bad).unwrap_err(),
        LedgerError::BadActor(_)
    ));
    let quoted = Entry::new(Action::Detection, 1, SHA_A, detail("k", "v")).by("a\"b");
    assert!(l.append(quoted).is_err(), "引号会破坏 JSON 结构");
    assert!(l.is_empty(), "被拒的记录不得留下半条账");
    // 超大正文
    let huge = detail("k", &"x".repeat(MAX_ENTRY_BYTES + 10));
    let e = l
        .append(Entry::new(Action::Detection, 1, SHA_A, huge))
        .unwrap_err();
    assert!(matches!(e, LedgerError::TooLarge { .. }), "{e}");
    assert!(l.is_empty());
}

#[test]
fn the_same_entry_always_renders_the_same_bytes() {
    // 规范化必须稳定：字段顺序写死，不来自哈希表。否则同一条记录能算出两个哈希，
    // 而"验不过"就会被解释成"账本坏了"而不是"被改过"。
    let mut a = Ledger::new();
    let mut b = Ledger::new();
    for _ in 0..20 {
        a.append(Entry::new(Action::Restore, 7, SHA_B, detail("k", "v")))
            .unwrap();
        b.append(Entry::new(Action::Restore, 7, SHA_B, detail("k", "v")))
            .unwrap();
    }
    assert_eq!(a.to_text(), b.to_text());
    assert_eq!(a.merkle_root(), b.merkle_root());
}

#[test]
fn unknown_action_words_are_refused_on_read_back() {
    // 动作类别是闭集：读回一本写着 "delete-me" 的账必须失败，不能被"宽容接受"。
    let l = ledger_with(1);
    let text = l.to_text();
    let forged = text.replace("\"action\":\"detection\"", "\"action\":\"forget\"");
    let e = Ledger::load(&forged).unwrap_err();
    assert!(matches!(e, LedgerError::MalformedLine { .. }), "{e}");
}

#[test]
fn inclusion_proofs_verify_for_every_index_and_reject_a_borrowed_leaf() {
    for n in [1usize, 2, 3, 5, 8, 17] {
        let l = ledger_with(n);
        let root = l.merkle_root();
        for i in 0..n {
            let p = l.export_proof(i).unwrap();
            assert!(p.verify(&root), "{n} 条里的第 {i} 条证明不过");
        }
        // 越界没有证明
        assert!(l.export_proof(n).is_none());
        // 拿 A 本的叶子去验 B 本的根，必须不过
        let other = ledger_with(n + 1);
        let p = l.export_proof(0).unwrap();
        assert!(
            !p.verify(&other.merkle_root()) || other.merkle_root() == root,
            "证明居然跨账本也过了"
        );
    }
    // 空账本也有一个可引用的根，且它不等于任何有内容的根
    let empty = Ledger::new();
    assert_eq!(empty.merkle_root(), r6_hash::sha256(b"").hex());
    assert_ne!(empty.merkle_root(), ledger_with(1).merkle_root());
}

#[test]
fn proof_path_length_matches_the_tree_depth() {
    // 17 条 → 深度不是 log2 取整那么干净，这里直接数：路径长度必须等于压到根所需的层数
    let l = ledger_with(17);
    let mut level = l.leaves().len();
    let mut depth = 0;
    while level > 1 {
        level = level.div_ceil(2);
        depth += 1;
    }
    assert_eq!(l.export_proof(0).unwrap().path.len(), depth);
    assert_eq!(
        l.export_proof(16).unwrap().path.len(),
        depth,
        "最后一条也要能证"
    );
}

#[test]
fn verify_is_the_lightweight_entry_point() {
    let l = ledger_with(3);
    assert_eq!(Ledger::verify(&l.to_text()).unwrap(), 3);
    assert!(Ledger::verify("").unwrap() == 0, "空账本不是错误");
}

#[test]
fn a_line_without_its_hash_field_is_malformed() {
    let l = ledger_with(2);
    let text = l.to_text();
    let first = text.lines().next().unwrap();
    let body_only = first.split('\t').next().unwrap();
    assert!(matches!(
        Ledger::load(&format!("{body_only}\n")).unwrap_err(),
        LedgerError::MalformedLine { .. }
    ));
}

#[test]
fn action_tags_round_trip_through_the_closed_set() {
    for a in Action::ALL {
        assert_eq!(Action::parse(a.tag()), Some(a), "{} 没能原样读回", a.tag());
        // 标签必须是小写短横线形态：账本行是被别的系统 join 的
        assert!(
            a.tag().bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
            "{}",
            a.tag()
        );
    }
    assert_eq!(Action::parse("benign-please"), None);
}

#[test]
fn the_three_action_lists_agree() {
    // `enum` 变体、`tag()` 分支、`parse()` 分支是**三张表**。只靠人记得同步改，
    // 迟早出现"能写进去、读不回来"的动作 —— 那条动作在旧账本里就语义消失了。
    let src = include_str!("lib.rs");
    let cut = |from: &str, to: &str| -> String {
        let a = src
            .find(from)
            .unwrap_or_else(|| panic!("找不到 {from}：形状检查本身失效了"));
        let b = src[a..]
            .find(to)
            .map(|o| a + o)
            .unwrap_or_else(|| panic!("找不到 {to}"));
        src[a..b].to_string()
    };
    let tag_arms = cut("pub fn tag(self)", "pub fn parse")
        .matches("Action::")
        .count();
    let parse_arms = cut("pub fn parse(s: &str)", "\n}\n")
        .matches("Action::")
        .count();
    assert_eq!(
        tag_arms,
        Action::ALL.len(),
        "tag() 分支数与 ALL 不一致：加变体时漏了 tag()"
    );
    assert_eq!(
        parse_arms,
        Action::ALL.len(),
        "parse() 分支数与 ALL 不一致：加变体时漏了 parse()，旧账本就读不回来"
    );
    // 每个变体名都必须在两张表里各出现一次（不是"总共对得上"就行）
    for a in Action::ALL {
        let name = format!("{a:?}");
        assert_eq!(
            cut("pub fn tag(self)", "pub fn parse")
                .matches(&format!("Action::{name} =>"))
                .count(),
            1,
            "{name} 在 tag() 里不是恰好一次"
        );
        assert_eq!(
            cut("pub fn parse(s: &str)", "\n}\n")
                .matches(&format!("=> Action::{name},"))
                .count(),
            1,
            "{name} 在 parse() 里不是恰好一次"
        );
    }
    // 自检扫描器：不存在的变体必须一处都找不到，否则上面两条断言是空的
    assert_eq!(
        cut("pub fn tag(self)", "pub fn parse")
            .matches("Action::NoSuchActionX =>")
            .count(),
        0
    );
}

#[test]
fn failures_are_recorded_so_that_nothing_done_looks_like_nothing_found() {
    // §6.4 的纪律：处置失败必须进账。这条测试保证"失败"这个类别存在且可表达，
    // 而不是让上层用"没写日志"来表达"没做成"。
    let mut l = Ledger::new();
    l.append(Entry::new(
        Action::ActionFailed,
        9,
        SHA_A,
        JsonValue::obj(vec![
            ("attempted", JsonValue::str("quarantine")),
            ("why", JsonValue::str("目标文件正被占用")),
        ]),
    ))
    .unwrap();
    let text = l.to_text();
    assert!(text.contains("action-failed") && text.contains("占用"));
    assert_eq!(Ledger::verify(&text).unwrap(), 1);
}

// ─────────────────────────── 取证包（M3-3 / §6.6 固证） ───────────────────────────

use crate::package::{self as pkg, Object};

fn obj_for(n: usize, seed: u8) -> (String, Vec<u8>) {
    let bytes: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_add(seed)).collect();
    let h = r6_hash::sha256(&bytes).hex();
    (format!("{h}.bin"), bytes)
}

#[test]
fn a_package_round_trips_without_the_ledger() {
    // 独立可验是这块存在的全部理由：verify 只拿包字节，不碰账本、不碰隔离区。
    let l = ledger_with(5);
    let (name, bytes) = obj_for(1000, 7);
    let objs = [Object {
        name: name.clone(),
        bytes: &bytes,
    }];
    let p = pkg::export(&l, &[0, 1, 2], &objs, "cli", 1).unwrap();
    assert_eq!(p.entries, 3);
    assert_eq!(p.objects, 1);
    let s = pkg::verify(&p.bytes).expect("未改动的包必须验过");
    assert_eq!(s.entries, 3);
    assert_eq!(s.seqs, vec![0, 1, 2]);
    assert_eq!(s.ledger_len, 5, "全账长度必须如实带出，不能记成切片长度");
    assert_eq!(s.claimed_root, l.merkle_root());
    assert_eq!(s.chain_head, l.head());
    assert_eq!(s.objects_declared, 1);
    assert_eq!(s.objects_checked, 1);
    // 在盘核对按这个 `sha256` 找盘上的对象，而不是按包里的名字拼路径
    assert_eq!(s.objects.len(), 1);
    assert_eq!(s.objects[0].sha256, r6_hash::sha256(&bytes).hex());
    assert_eq!(s.objects[0].size, 1000);
    assert!(s.objects[0].included);
    assert_eq!(s.package_digest, p.digest);
}

#[test]
fn a_slice_keeps_proofs_against_the_whole_ledger_root() {
    // 只导出 1/9 行，证明仍必须是"在全账第 4 行、树内 9 叶"。
    // 若为切片重算一个根，切片包就与外部锚定过的根失去可比性 —— 那是伪造者想要的形态。
    let l = ledger_with(9);
    let p = pkg::export(&l, &[4], &[], "cli", 1).unwrap();
    let s = pkg::verify(&p.bytes).expect("单行包必须可验");
    assert_eq!(s.entries, 1);
    assert_eq!(s.seqs, vec![4]);
    assert_eq!(s.ledger_len, 9);
    assert_eq!(s.claimed_root, l.merkle_root());
    assert_eq!(s.objects_declared, 0);
    // 不连续的行号集合必须被自己说破
    let p2 = pkg::export(&l, &[0, 7], &[], "cli", 1).unwrap();
    let s2 = pkg::verify(&p2.bytes).unwrap();
    assert!(
        s2.not_proved().iter().any(|t| t.contains("不连续")),
        "非连续导出必须自带限制说明：{:?}",
        s2.not_proved()
    );
}

#[test]
fn one_edited_field_in_the_manifest_breaks_the_package() {
    // 包内不写正文、写字段：验证方用同一个规范化函数重建再算哈希。
    // 所以"改一个字段"必然让重建值 ≠ 记录值 —— 与账本自身的失效方式一致。
    let l = ledger_with(3);
    let p = pkg::export(&l, &[0, 1, 2], &[], "cli", 1).unwrap();
    let mut b = p.bytes.clone();
    let s = String::from_utf8(b.clone()).unwrap();
    let edited = s.replacen("\"actor\":\"cli\"", "\"actor\":\"clj\"", 1);
    assert_ne!(edited, s, "夹具里必须真有可改的字段");
    b.copy_from_slice(edited.as_bytes());
    let e = pkg::verify(&b).expect_err("改过一字的包居然验过了");
    assert!(
        matches!(e, pkg::PackageError::RowHash { seq: 0, .. }),
        "应当红在第 0 行的行哈希上，实际：{e}"
    );
    // 报错必须给得出重建值与记录值，否则一线无法判断改了什么
    assert!(e.to_string().contains("重建"), "{e}");
}

#[test]
fn a_tampered_embedded_object_is_caught_by_content_not_by_name() {
    let l = ledger_with(2);
    let (name, bytes) = obj_for(4096, 3);
    let objs = [Object {
        name: name.clone(),
        bytes: &bytes,
    }];
    let p = pkg::export(&l, &[0, 1], &objs, "cli", 1).unwrap();
    // 改对象区第 0 字节：魔数行与清单行之后的字节才是对象
    let mut b = p.bytes.clone();
    let nl = {
        let mut k = 0usize;
        for _ in 0..2 {
            k += b[k..]
                .iter()
                .position(|&c| c == b'\n')
                .expect("包内应有两行头")
                + 1;
        }
        k
    };
    b[nl] ^= 0xFF;
    let e = pkg::verify(&b).expect_err("改了内嵌对象居然验得过");
    assert!(matches!(e, pkg::PackageError::ObjectDigest { .. }), "{e}");
    assert!(e.to_string().contains("实测"), "{e}");
    // 未改动的原包仍必须能验（证明上面这一步的失败不是夹具坏了）
    assert!(pkg::verify(&p.bytes).is_ok());
}

#[test]
fn an_object_name_that_looks_like_a_path_is_refused_before_any_disk_check() {
    // 包是外部来的：清单里的 `name` 字段可能是 `..\..\evil.bin`。验证侧在盘核对
    // **只按 sha256 拼路径**，所以名字必须先是 `<sha256>.bin` —— 这一条让
    // "包里的名字"永远不可能是一个指向别处的路径。
    let l = ledger_with(2);
    let (name, bytes) = obj_for(64, 9);
    let objs = [Object {
        name: name.clone(),
        bytes: &bytes,
    }];
    let p = pkg::export(&l, &[0, 1], &objs, "cli", 1).unwrap();
    let text = String::from_utf8(p.bytes.clone()).unwrap();
    let evil = text.replacen(&name, "..\\\\..\\\\evil.bin", 1);
    assert_ne!(evil, text, "夹具里必须真有对象名可改");
    let e = pkg::verify(evil.as_bytes()).expect_err("路径形状的对象名居然验过了");
    assert!(
        matches!(e, pkg::PackageError::ObjectName { .. }),
        "应当红在对象名与哈希不符上，实际：{e}"
    );
    assert!(e.to_string().contains("内容名必须等于内容"), "{e}");
}

#[test]
fn truncation_and_splicing_are_both_refused() {
    let l = ledger_with(2);
    let (name, bytes) = obj_for(2048, 11);
    let objs = [Object {
        name: name.clone(),
        bytes: &bytes,
    }];
    let p = pkg::export(&l, &[0, 1], &objs, "cli", 1).unwrap();
    // 截掉对象尾部
    let cut = &p.bytes[..p.bytes.len() - 10];
    let e = pkg::verify(cut).expect_err("截断的包居然验过了");
    assert!(matches!(e, pkg::PackageError::Short { .. }), "{e}");
    assert!(e.to_string().contains("截断"), "{e}");
    // 尾部拼接未声明的字节
    let mut extra = p.bytes.clone();
    extra.extend_from_slice(b"look ma no manifest");
    let e2 = pkg::verify(&extra).expect_err("拼接过的包居然验过了");
    assert!(matches!(e2, pkg::PackageError::Trailing(_)), "{e2}");
    // 两个方向报的话不一样，而且拼接那一例不许谎报成"截断"：
    // 字节一个没少，只是多了东西。让人去找不存在的丢失段落就是误导处置。
    assert_ne!(e, e2, "截断与拼接不得共用一个错误类");
    assert!(!e2.to_string().contains("截断"), "{e2}");
    assert!(e2.to_string().contains("拼接"), "{e2}");
    assert!(e2.to_string().contains("19"), "{e2}");
}

#[test]
fn unknown_format_and_bad_magic_are_not_hard_decoded() {
    let l = ledger_with(2);
    let p = pkg::export(&l, &[0, 1], &[], "cli", 1).unwrap();
    let s = String::from_utf8(p.bytes.clone()).unwrap();
    // 版本升上去而语义可能已变：不得按本版本硬解
    let bumped = s.replace("\"format\":\"r6fp/1\"", "\"format\":\"r6fp/2\"");
    assert_ne!(bumped, s);
    let e = pkg::verify(bumped.as_bytes()).expect_err("未知版本必须拒");
    assert!(
        matches!(e, pkg::PackageError::UnknownFormat(ref v) if v == "r6fp/2"),
        "{e}"
    );
    // 魔数不对
    assert_eq!(
        pkg::verify(b"NOPE\n{}\n")
            .err()
            .map(|x| x.to_string())
            .unwrap(),
        pkg::PackageError::BadMagic.to_string()
    );
}

#[test]
fn an_object_whose_name_is_not_its_content_is_refused() {
    // 内容名即哈希是隔离区的命名纪律；包必须自己就把它查出来
    let l = ledger_with(1);
    let bytes: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
    let h = r6_hash::sha256(&bytes).hex();
    let wrong = format!("{}deadbeef.bin", &h[..56]);
    let objs = [Object {
        name: wrong.clone(),
        bytes: &bytes,
    }];
    let p = pkg::export(&l, &[0], &objs, "cli", 1).unwrap();
    let e = pkg::verify(&p.bytes).expect_err("名字与内容不符必须红");
    assert!(matches!(e, pkg::PackageError::ObjectName { .. }), "{e}");
}

#[test]
fn the_package_says_out_loud_what_it_did_not_prove() {
    // "没证明"必须写在包的分析结果里，而不是等读者自己想到。
    // 这跟 M2-9 的容器记账、M3-1 的末行盲区是同一个纪律：能力边界不得读成"已具备"。
    let l = ledger_with(3);
    let p = pkg::export(&l, &[0, 1, 2], &[], "cli", 1).unwrap();
    let s = pkg::verify(&p.bytes).unwrap();
    let limits = s.not_proved();
    assert!(limits.len() >= 4, "限制清单太短，像是漏项：{limits:?}");
    assert!(limits.iter().any(|t| t.contains("末行")), "{limits:?}");
    assert!(limits.iter().any(|t| t.contains("全部")), "{limits:?}");
    assert!(limits.iter().any(|t| t.contains("时钟")), "{limits:?}");
    // 没带对象时不得把"没带"读成"不存在"
    assert!(limits.iter().any(|t| t.contains("未内嵌")), "{limits:?}");
}
