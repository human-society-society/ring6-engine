//! OLE/CFB 容器在编排层的那一半（M6-1）：`.msi`/`.doc`/`.xls` 里的**流**能不能被看见。
//!
//! 夹具是 `r6-cfb` 手写、olefile 回读过的合成 CFB：一条流里藏着已知标记，另一条在嵌套存储下
//! （`VBA/dir`）。
//!
//! **一条必须写在前面的事实**：CFB **不压缩**，所以未压缩流的内容在整体字节里本来就在
//! （`cfb_is_not_a_compressing_container` 把它钉住）。因此这一步对**未压缩**流的收益是
//! **归属**（证据指向哪条流、成员作为独立对象再走一遍 L0/L2）与**深度**（MSI 里的 CAB 流、
//! 嵌套容器），而不是"从看不见变成看得见"。真正"从看不见变成看得见"的是**压缩流**
//! （Office 的 VBA 是 MS-OVBA 压缩的）—— 那要等宏提取那一步，这里不假装已经有。

use r6_cfb::Cfb;
use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask};
use r6_sig::{Literal, SigSet};
use r6_types::verdict::ActionTier;
use r6_types::EvidenceKind;

const OLE: &[u8] = include_bytes!("../../r6-cfb/tests/fixtures/cfb_marker.bin");
const MARKER: &[u8] = b"R6-OLE-MARKER-9C3F";
const MARK_NAME: &str = "Trojan:Win32/OleMark.A";

fn engine(expand: bool, weight: u16) -> Engine {
    let mut set = SigSet::new();
    set.literals
        .insert(Literal {
            id: 1,
            pattern: MARKER.to_vec(),
            nocase: false,
            name: MARK_NAME.to_string(),
            weight,
            rule_version: 1,
        })
        .expect("测试规则必须合法");
    let cfg = EngineConfig {
        enabled: LayerMask::all(),
        expand_containers: expand,
        max_nesting_depth: 1,
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
}

fn ctx<'a>() -> Context<'a> {
    Context {
        signers: &[],
        path_class: None,
        now: 1_000,
        seq: 9,
        ts_ms: 1_700_000_000_000,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

fn member_paths(r: &r6_engine::ScanResult) -> Vec<String> {
    r.detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::ContainerMember { path } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn cfb_is_not_a_compressing_container() {
    // 这条不是"顺带一提"：它决定了这一步的收益在哪里（见模块头）。
    assert!(
        OLE.windows(MARKER.len()).any(|w| w == MARKER),
        "CFB 不压缩 —— 整体字节里就该有流里的明文。没有的话，这个夹具在骗人"
    );
    let cfb = Cfb::parse(OLE).expect("夹具必须能解析");
    let payload = cfb.read(cfb.stream("Payload").expect("Payload")).unwrap();
    assert!(payload.windows(MARKER.len()).any(|w| w == MARKER));
}

/// 展开的价值在**归属**：证据要点出"这条结论来自哪条流"，而不是只给一个文件偏移。
#[test]
fn expansion_adds_the_stream_attribution() {
    let r = engine(true, 600).scan(OLE, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.tier, ActionTier::Block);
    let members = member_paths(&r);
    assert!(
        members.contains(&"Payload".to_string()),
        "证据必须点出是哪条流：{members:?}"
    );
    // 成员是**独立对象**：它自己那条 Literal 证据与整体那份分开（偏移 1000 = 流内偏移）
    let literals = r
        .detection
        .evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::Literal { .. }))
        .count();
    assert!(literals >= 2, "整体一次 + 成员一次，实得 {literals}");
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("OLE 容器：展开 2 条流")),
        "展开了几条流要记账：{:?}",
        r.root.notes
    );
    // 成员进账本（取证与统计都要能看到它们）
    assert_eq!(r.members.len(), 2);
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.contains(&"Payload") && labels.contains(&"VBA/dir"),
        "{labels:?}"
    );
}

/// 字节预算的第二把尺子：成员计数没满（2 条流），但预算小到装不下 —— 必须在**读流之前**
/// 就拒绝并记账。CFB 的流不压缩，但"读出来当独立对象扫一遍"仍按流长度计费。
#[test]
fn the_expansion_budget_refuses_streams_before_reading_them() {
    let cfg = EngineConfig {
        max_nesting_depth: 1,
        max_total_expanded_bytes: 10,
        ..Default::default()
    };
    let e = Engine::new(SigSet::new().finish(), cfg).expect("配置必须自洽");
    let r = e.scan(OLE, &ctx()).expect("扫描不应失败");
    assert!(
        r.members.is_empty(),
        "预算 10 字节却展开了流：{:?}",
        r.members
            .iter()
            .map(|m| m.label.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("超展开预算跳过 2")),
        "两条流都超预算却没逐条记账：{:?}",
        r.root.notes
    );
}

#[test]
fn without_expansion_the_members_are_not_looked_at_and_that_is_recorded() {
    let r = engine(false, 600).scan(OLE, &ctx()).expect("扫描不应失败");
    assert!(member_paths(&r).is_empty(), "没展开却有成员归属证据");
    assert!(r.members.is_empty());
    assert!(
        r.root.notes.iter().any(|n| n.contains("成员一个都没看")),
        "没展开却不说，等于把\"没看\"读成\"没有\"：{:?}",
        r.root.notes
    );
}

#[test]
fn a_corrupt_cfb_is_an_accounted_gap_not_a_crash() {
    let mut cut = OLE.to_vec();
    cut.truncate(700); // 头还在，扇区区被砍掉大半
    let r = engine(true, 600).scan(&cut, &ctx()).expect("扫描不应失败");
    assert!(
        r.root.notes.iter().any(|n| n.contains("CFB 解析失败")),
        "{:?}",
        r.root.notes
    );
}

/// 嵌套 zip 的**全局成员预算**：单层上限管不住乘法（512×512），所以有一条跨层的账。
/// 这里把预算调到 5，用一个"zip 里套 zip"的合成夹具让它必然触发。
#[test]
fn nested_containers_stop_at_the_global_member_budget() {
    // 内层 zip：3 个成员；外层 zip：3 个"内层 zip"成员
    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let nb = name.as_bytes();
            let off = out.len() as u32;
            out.extend_from_slice(b"PK");
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0]); // version/flags/method=0
            out.extend_from_slice(&[0, 0, 0, 0]); // time/date
            out.extend_from_slice(&(crc32(data)).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&(crc32(data)).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_len = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
    fn crc32(d: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for b in d {
            crc ^= *b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let inner = stored_zip(&[("a.txt", b"aaaa"), ("b.txt", b"bbbb"), ("c.txt", b"cccc")]);
    let outer = stored_zip(&[
        ("one.zip", &inner[..]),
        ("two.zip", &inner[..]),
        ("three.zip", &inner[..]),
    ]);
    let cfg = EngineConfig {
        max_nesting_depth: 3,
        max_total_members: 5,
        ..Default::default()
    };
    let e = Engine::new(SigSet::new().finish(), cfg).expect("配置必须自洽");
    let r = e.scan(&outer, &ctx()).expect("扫描不应失败");
    // 账本里是**所有层**的成员：3 个外层 zip + 前两个 zip 各展开 3 个 = 9；
    // 第三个 zip 因预算停下，所以 `a.txt` 恰好出现 2 次（而不是 3 次）。
    let expanded = r.members.iter().filter(|m| m.label == "a.txt").count();
    assert_eq!(
        expanded,
        2,
        "预算 5 下应当只展开前两个内层 zip（a.txt 出现 2 次），实得 {expanded}：{:?}",
        r.members
            .iter()
            .map(|m| m.label.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        r.members
            .iter()
            .any(|m| m.notes.iter().any(|n| n.contains("成员总数已达上限"))),
        "触发预算却没记账：{:?}",
        r.members
            .iter()
            .map(|m| m.label.clone())
            .collect::<Vec<_>>()
    );
    // 预算触发的是"不再展开"，不是"解出半截"：每个成员要么完整、要么没出现
    assert!(r.members.iter().all(|m| !m.label.is_empty()));
    // 触发原因是预算，就不许再附一句"开关关闭或已达嵌套深度"——那是在报错原因。
    let third = r
        .members
        .iter()
        .find(|m| m.label == "three.zip")
        .unwrap_or_else(|| {
            panic!(
                "third zip 未入账：{:?}",
                r.members
                    .iter()
                    .map(|m| m.label.clone())
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        !third
            .notes
            .iter()
            .any(|n| n.contains("开关关闭或已达嵌套深度")),
        "预算是触发原因，说明里却写了开关/深度：{:?}",
        third.notes
    );
}
