//! L4 在编排层的那一半：解壳后的内存能不能被 S2 看见，以及看见之后证据长什么样。
//!
//! 夹具是 `r6-emu` 里那份 MASM 写的自解码 PE：**明文只存在于运行时的内存里，文件字节中一个
//! 都没有**（文件里是 XOR 过的形态）。于是"关掉 L4 不命中、打开 L4 命中"这组对比就是这一层的
//! 交付证明 —— 不是我们把分数算高了，而是判决面上多出了一份内容。
//!
//! 另外三条同样重要：L4 自己的观察不许单独触发动作档；静态闸门关掉的仿真不许"假装跑过"；
//! 同一条规则在文件与在 dump 里各命中一次只能记一次。

use r6_engine::fuse::{fuse, Admission, Contribution, FusePolicy, Strength};
use r6_engine::scan::{
    Context, Engine, EngineConfig, LayerMask, UnpackConfig, MAX_EMU_STRUCT_SCORE, W_EMU_ANTIPROBE,
    W_EMU_DIRECT_SYSCALL, W_EMU_DYNAMIC_RESOLVE,
};
use r6_types::verdict::{ActionTier, Layer, Score};
use r6_types::{Detection, Evidence, EvidenceKind};

const PACKED: &[u8] = include_bytes!("../../r6-emu/tests/fixtures/selfdecode_x86.bin");

/// 明文里的 `mov eax, 11223300h` + `ret`。文件里存的是 XOR 过的 `e2 5a 69 78 4b 99`，
/// 所以这条规则在原始字节上不可能命中 —— 命中只可能来自解壳后的内存。
const PLAIN_MARK: [u8; 6] = [0xB8, 0x00, 0x33, 0x22, 0x11, 0xC3];
const ENC_MARK: [u8; 6] = [0xE2, 0x5A, 0x69, 0x78, 0x4B, 0x99];
const MARK_NAME: &str = "Trojan:Win32/L4Mark.A";

fn engine(always: bool, emulate_on: bool, weight: u16) -> Engine {
    let mut set = r6_sig::SigSet::new();
    set.literals
        .insert(r6_sig::Literal {
            id: 1,
            pattern: PLAIN_MARK.to_vec(),
            nocase: false,
            name: MARK_NAME.to_string(),
            weight,
            rule_version: 1,
        })
        .expect("测试规则必须合法");
    let cfg = EngineConfig {
        enabled: LayerMask::all().turned(Layer::Emulation, emulate_on),
        unpack: UnpackConfig {
            always,
            ..Default::default()
        },
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
}

fn ctx<'a>(signers: &'a [&'a str]) -> Context<'a> {
    Context {
        signers,
        path_class: None,
        now: 1_000,
        seq: 11,
        ts_ms: 1_700_000_000_000,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

fn anchors(d: &Detection) -> Vec<(u64, u32)> {
    d.evidence
        .iter()
        .filter_map(|e| match e.kind {
            EvidenceKind::EmulatedAnchor { offset, len } => Some((offset, len)),
            _ => None,
        })
        .collect()
}

/// 说明文本里带着这条规则命中的**出处**，这是判断"命中从哪来"的唯一现场证据。
fn notes_for(d: &Detection, name: &str) -> Vec<String> {
    d.evidence
        .iter()
        .filter(|e| {
            matches!(e.kind, EvidenceKind::Literal { .. })
                && e.note.as_deref().unwrap_or_default().contains(name)
        })
        .filter_map(|e| e.note.clone())
        .collect()
}

#[test]
fn fixture_plaintext_really_is_absent_from_the_file_bytes() {
    // 整组测试的立足点：明文只在运行时存在。这条一旦成立不了，下面的对比就毫无信息量。
    assert!(
        !PACKED.windows(6).any(|w| w == PLAIN_MARK),
        "文件里已经有明文，对照失效"
    );
    assert!(
        PACKED.windows(6).any(|w| w == ENC_MARK),
        "文件里应有 XOR 后的形态"
    );
}

#[test]
fn unpacked_bytes_reach_s2_and_the_hit_carries_an_emulated_anchor() {
    let r = engine(true, true, 600)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        r.detection.verdict.is_malicious(),
        "解壳后的明文里那条规则必须被看见；档位 {:?}",
        r.detection.tier
    );
    let a = anchors(&r.detection);
    assert!(!a.is_empty(), "命中必须带上\"这块内容来自仿真\"的锚点证据");
    // 锚点是**仿真地址**（池），不是文件偏移：落在镜像基址之外。
    assert!(
        a.iter().all(|(va, len)| *va >= 0x0100_0000 && *len > 0),
        "锚点该指向仿真分配的池，实为 {a:?}"
    );
    assert!(
        r.root.fused.definitive.contains(&Layer::Signature),
        "分数来自内容通道的 S2 规则，归属仍是 L2：{:?}",
        r.root.fused.definitive
    );
    assert!(
        notes_for(&r.detection, MARK_NAME)
            .iter()
            .any(|n| n.contains("脱壳后内存")),
        "证据必须说清命中在解壳后的内存里：{:?}",
        notes_for(&r.detection, MARK_NAME)
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("L4 仿真")),
        "跑过仿真必须留下记账：{:?}",
        r.root.notes
    );
}

/// 一个只装 v2 规则、强制仿真的引擎（这几条测试的公共装配）。
fn v2_rule_engine(text: &str) -> Engine {
    let mut set = r6_sig::SigSet::new();
    let n = set.load_rules_v2(text).expect("测试规则必须能装载");
    assert!(n > 0, "规则必须真的载进去了");
    let cfg = EngineConfig {
        enabled: LayerMask::all(),
        unpack: UnpackConfig {
            always: true,
            ..Default::default()
        },
        rules_mode: r6_engine::scan::RulesMode::Enforce,
        ..Default::default()
    };
    Engine::new(set.finish(), cfg).expect("阈值配置必须自洽")
}

fn rule_notes(d: &Detection) -> Vec<String> {
    d.evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::RuleHit { .. }))
        .filter_map(|e| e.note.clone())
        .collect()
}

/// v2 条件规则也要走脱壳 dump 面（M5-3b）：与字面串那条路求值面一致，
/// 否则"规则不命中打包样本"与"解壳后确实没有那些字节"分不开。
/// 夹具的明文只在运行时内存里，所以命中只可能来自 dump。
#[test]
fn a_v2_rule_can_hit_the_unpacked_dump_and_carries_the_anchor() {
    let text = "rule l4_dump_mark {\n\
                    meta:\n\
                        weight = 600\n\
                    strings:\n\
                        $a = \"\\xb8\\x00\\x33\\x22\\x11\\xc3\"\n\
                    condition:\n\
                        $a\n\
                }\n";
    let r = v2_rule_engine(text)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        r.detection.verdict.is_malicious(),
        "解壳后明文里的规则必须被看见；档位 {:?}",
        r.detection.tier
    );
    let a = anchors(&r.detection);
    assert!(
        !a.is_empty(),
        "规则命中在 dump 里，锚点必须跟着走（只留规则名会让人以为命中的是文件字节）"
    );
    let notes = rule_notes(&r.detection);
    assert!(
        notes.iter().any(|n| n.contains("脱壳后内存")),
        "证据必须说清命中在解壳后的内存里：{notes:?}"
    );
}

/// 同一条规则在文件与 dump 里各命中一次**只记一次**（M5-3b 的记账与字面串同规矩）。
/// 造法：一条规则带两条字符串，一条在文件里（`$enc`）、一条只在解壳后出现（`$plain`），
/// 条件 `any of them` ⇒ 两个面都会命中，但只许出一条证据、且出处是原始字节。
#[test]
fn a_v2_rule_hitting_file_and_dump_is_counted_once() {
    assert!(
        PACKED.windows(6).any(|w| w == ENC_MARK),
        "前提：文件里得有 $enc 那条字符串"
    );
    let text = "rule both_faces {\n\
                    meta:\n\
                        weight = 600\n\
                    strings:\n\
                        $enc = \"\\xe2\\x5a\\x69\\x78\\x4b\\x99\"\n\
                        $plain = \"\\xb8\\x00\\x33\\x22\\x11\\xc3\"\n\
                    condition:\n\
                        any of them\n\
                }\n";
    let r = v2_rule_engine(text)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(r.detection.verdict.is_malicious());
    let notes = rule_notes(&r.detection);
    assert_eq!(notes.len(), 1, "同一条规则跨面计了不止一次：{notes:?}");
    assert!(
        notes[0].contains("原始字节"),
        "先命中的是文件字节，出处该记它：{notes:?}"
    );
    assert!(
        anchors(&r.detection).is_empty(),
        "既然记在原始字节上，就不该再冒出一条脱壳锚点"
    );
}

#[test]
fn turning_off_emulation_loses_the_hit_because_the_content_is_then_invisible() {
    // 同一条规则、同一个文件，只关掉 L4。命中消失**不是**因为我们改了分数，
    // 而是因为那份内容在没有仿真的判决面上根本不存在 —— 这就是这一层存在的全部理由。
    let r = engine(true, false, 600)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        !r.detection.verdict.is_malicious(),
        "关掉 L4 还命中，说明命中不是来自解壳后的内存"
    );
    assert!(anchors(&r.detection).is_empty(), "没仿真就不该有脱壳锚点");
    assert!(
        r.root.notes.iter().any(|n| n.contains("L4 仿真层已被关停")),
        "关停必须如实记账，不能静默少一层：{:?}",
        r.root.notes
    );
}

#[test]
fn the_static_gate_keeps_ordinary_executables_out_of_the_emulation_budget() {
    // 默认（always=false）只在静态形态"像被保护过"时仿真。这份夹具的节熵与导入表都正常，
    // 于是走"没跑"那一支 —— 命中也必须跟着消失。这里还能命中就说明闸门是装饰，
    // 全盘扫描会对每个 PE 花一份仿真预算。
    let r = engine(false, true, 600)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        !r.detection.verdict.is_malicious(),
        "静态闸门没放行却仍然命中：闸门是装饰"
    );
    assert!(anchors(&r.detection).is_empty());
}

#[test]
fn a_packer_section_name_opens_the_gate_without_anyone_forcing_it() {
    // 闸门反过来也要成立：静态形态像壳（段名 .UPX1）时，即使 always=false（全盘默认那档）
    // 也必须仿真。否则"该花的预算"永远花不到真样本上，而这条只能靠两边各测一次才看得见。
    let mut bytes = PACKED.to_vec();
    let at = bytes
        .windows(6)
        .position(|w| w == b".text\0")
        .expect("夹具的节表里有 .text");
    bytes[at..at + 6].copy_from_slice(b".UPX1\0");
    let r = engine(false, true, 600)
        .scan(&bytes, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        r.detection.verdict.is_malicious(),
        "形态像壳却没仿真：{:?}",
        r.root.notes
    );
    assert_eq!(anchors(&r.detection).len(), 1, "命中必须带着脱壳锚点");
    // 同一段名改动在**关掉仿真**时必须让命中一起消失：证明起作用的是闸门 + 仿真，不是段名本身。
    let off = engine(false, false, 600)
        .scan(&bytes, &ctx(&[]))
        .expect("扫描不应失败");
    assert!(
        !off.detection.verdict.is_malicious(),
        "关掉仿真还能命中，那条命中就不是来自解壳"
    );
}

// 这三项相加必须触到封顶，否则那道封顶是摆设。三个数都是常量，所以这条让编译器来验：
// 改权重时当场编译失败，比等一个测试跑到这一行更早。
const _: () =
    assert!(W_EMU_DIRECT_SYSCALL + W_EMU_DYNAMIC_RESOLVE + W_EMU_ANTIPROBE > MAX_EMU_STRUCT_SCORE);

#[test]
fn emulation_observations_alone_cannot_reach_an_action_tier() {
    // L4 的结构性观察全部拉满（直接 syscall + API hashing + 探针），合计仍压在询问档之下：
    // "它在仿真里做了这些"只能把一份**已经有依据**的判决往下推一格，不能自己触发动作。
    let policy = FusePolicy::default();
    assert!(
        MAX_EMU_STRUCT_SCORE < policy.prompt_min,
        "上限 {MAX_EMU_STRUCT_SCORE} 必须低于询问档 {}",
        policy.prompt_min
    );
    let raw = vec![Contribution::new(
        Layer::Emulation,
        Strength::Indicative,
        Score::from_permille(MAX_EMU_STRUCT_SCORE),
        None,
        vec![Evidence::new(EvidenceKind::Anomaly {
            code: "emu.direct_syscall".into(),
            mutable: false,
        })],
    )];
    let fused = fuse(&raw, &Admission::default(), &policy);
    assert!(
        fused.tier <= ActionTier::Record,
        "单靠 L4 的观察拿到了处置档：{:?} score={}",
        fused.tier,
        fused.score.value()
    );
}

#[test]
fn hit_weight_means_the_same_whether_it_came_from_the_file_or_from_a_dump() {
    // 出处不改变权重语义：同一条 600‰ 的规则，命中在文件字节上写"原始字节"，
    // 命中在解壳后的内存上写"脱壳后内存"，并且只多一条锚点证据。
    // 对照侧是把明文追加成 overlay 后**关掉仿真**扫 —— 同一个规则库、同一个权重。
    let mut in_file = PACKED.to_vec();
    in_file.extend_from_slice(&PLAIN_MARK);
    let dumped = engine(true, true, 600)
        .scan(PACKED, &ctx(&[]))
        .expect("扫描不应失败");
    let plain = engine(false, false, 600)
        .scan(&in_file, &ctx(&[]))
        .expect("扫描不应失败");
    let dn = notes_for(&dumped.detection, MARK_NAME);
    let pn = notes_for(&plain.detection, MARK_NAME);
    assert_eq!(dn.len(), 1, "脱壳侧应恰好一条字面串证据：{dn:?}");
    assert_eq!(pn.len(), 1, "对照侧应恰好一条字面串证据：{pn:?}");
    assert!(
        dn[0].contains("S2 权重 600") && pn[0].contains("S2 权重 600"),
        "{dn:?} vs {pn:?}"
    );
    assert!(pn[0].contains("原始字节"), "对照侧出处写错：{pn:?}");
    assert!(dumped.detection.verdict.is_malicious() && plain.detection.verdict.is_malicious());
    assert_eq!(anchors(&dumped.detection).len(), 1, "脱壳侧多一条锚点证据");
    assert!(anchors(&plain.detection).is_empty(), "关掉仿真就不该有锚点");
}

#[test]
fn the_same_rule_hitting_file_and_dump_is_counted_once() {
    // 反刷分：明文标记**同时**出现在文件字节与解壳后的内存里（打包样本的常见形态），
    // 同一条规则只能记一次。否则"再套一层壳"就是一次免费的加分。
    let mut bytes = PACKED.to_vec();
    bytes.extend_from_slice(&PLAIN_MARK);
    let r = engine(true, true, 600)
        .scan(&bytes, &ctx(&[]))
        .expect("扫描不应失败");
    let n = notes_for(&r.detection, MARK_NAME).len();
    assert_eq!(
        n, 1,
        "同一条规则命中两处只该记一次，实为 {n}：{:?}",
        r.detection.evidence
    );
}
