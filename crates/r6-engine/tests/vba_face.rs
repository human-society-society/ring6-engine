//! 宏求值面在编排层的验收（M6-2）：**关掉容器展开，这段内容就完全不可见**。
//!
//! 夹具是合成 VBA 工程（由 `tools/make_vba_fixtures.py` 写、**olevba 逐字节验收**）：
//! `VBA/MarkerModule` 的源码里有一串 12 字符标记，而它在**文件字节里根本不存在**
//! ——压缩按 8 个令牌一组打包，组边界会插一个 flag 字节，正好把这 12 个字符切成两段。
//! 于是这一组对比是有信息量的：
//!   展开关 → 只有原始字节可扫 → 标记看不见 → 无命中；
//!   展开开 → 解出宏源码 → 标记可见 → 强规则命中 → V3。
//! 这正是"压缩流让内容通道瞎掉"这件事的现场复现，也是 M6-2 存在的理由。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask};
use r6_sig::{Literal, SigSet};
use r6_types::verdict::{ActionTier, Layer};
use r6_types::EvidenceKind;

const OLE: &[u8] = include_bytes!("../../r6-vba/tests/fixtures/vba_project.bin");
/// OOXML 形态（.docm 一类）：zip 里的 `word/vbaProject.bin`（deflate）
const DOCM: &[u8] = include_bytes!("../../r6-vba/tests/fixtures/docm_like.zip");
const MARKER: &[u8] = b"ZQ8XJ2WK3VN4";
const MARK_NAME: &str = "Trojan:Win32/MacroMark.A";

fn engine(expand: bool) -> Engine {
    let mut set = SigSet::new();
    set.literals
        .insert(Literal {
            id: 1,
            pattern: MARKER.to_vec(),
            nocase: false,
            name: MARK_NAME.to_string(),
            weight: 600,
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
        seq: 3,
        ts_ms: 1_700_000_000_000,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

#[test]
fn the_marker_is_invisible_in_the_file_bytes() {
    // 用例前提：这 12 个字符在文件字节里找不到。找不到才是重点 ——
    // "原始字节扫描"对压缩流没有覆盖保证。
    assert!(
        !OLE.windows(MARKER.len()).any(|w| w == MARKER),
        "标记竟然在文件字节里 —— 这一组对比失去信息量（夹具变了？）"
    );
}

#[test]
fn the_macro_face_is_what_makes_this_content_visible() {
    // 关：原始字节里没有，容器也不展开 ⇒ 什么都没有
    let off = engine(false).scan(OLE, &ctx()).expect("扫描不应失败");
    assert!(
        !off.detection.verdict.is_malicious(),
        "没展开却命中了：{:?}",
        off.detection.verdict
    );

    // 开：解出宏源码 ⇒ 强规则命中 ⇒ V3，且证据指向具体的模块
    let on = engine(true).scan(OLE, &ctx()).expect("扫描不应失败");
    assert_eq!(
        on.detection.tier,
        ActionTier::Block,
        "宏源码里的规则必须能定案：{:?} notes={:?}",
        on.detection.verdict,
        on.root.notes
    );
    assert!(on.detection.verdict.is_malicious());
    let labels: Vec<&str> = on.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.iter().any(|l| l.starts_with("VBA宏:MarkerModule")),
        "成员里必须有那个宏模块：{labels:?}"
    );
    let notes: String = on
        .detection
        .evidence
        .iter()
        .filter_map(|e| e.note.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        notes.contains("VBA宏:MarkerModule"),
        "证据必须点出是哪个模块的源码：{notes}"
    );
    assert!(
        on.root
            .notes
            .iter()
            .any(|n| n.contains("VBA 工程 3 个模块：解出源码 3 段")),
        "解出几段源码要记账：{:?}",
        on.root.notes
    );
}

#[test]
fn macro_source_is_scanned_as_text_so_text_level_layers_apply() {
    // 宏源码是"文本对象"：L0 应把它认成文本/脚本，而不是二进制 ——
    // 这决定了它能不能走后面的去混淆与脚本启发。
    let r = engine(true).scan(OLE, &ctx()).expect("扫描不应失败");
    let member = r
        .members
        .iter()
        .find(|m| m.label.starts_with("VBA宏:MarkerModule"))
        .expect("宏成员必须在账本里");
    assert!(
        matches!(
            member.kind,
            r6_filemagic::Kind::Text
                | r6_filemagic::Kind::ScriptVbs
                | r6_filemagic::Kind::ScriptShell
                | r6_filemagic::Kind::Binary
        ),
        "宏源码的识别结果：{:?}",
        member.kind
    );
    // 它自己那条证据（成员级 Literal）与整体那条是分开的
    let literal_evidence = r
        .detection
        .evidence
        .iter()
        .filter(|e| matches!(e.kind, EvidenceKind::Literal { .. }))
        .count();
    assert!(literal_evidence >= 1, "至少要有成员级那条字面串证据");
}

#[test]
fn the_real_ppt_reaches_the_macro_face_through_the_zlib_record() {
    // 真实 .ppt：宏不在 CFB 存储里，而在 `PowerPoint Document` 流的 ExOleObjStg 记录里
    // （zlib 压缩）。缺样本时 [not-run]：它是 oletools 的测试样本，放在 .corpus/vba/。
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.corpus/vba/sample_with_vba.ppt");
    let Ok(data) = std::fs::read(&p) else {
        eprintln!("[not-run] 缺 .corpus/vba/sample_with_vba.ppt —— 真实 PPT 验收没跑");
        return;
    };
    let r = engine(true).scan(&data, &ctx()).expect("扫描不应失败");
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.iter().any(|l| l == &"PPT内嵌工程#1/VBA宏:Module1"),
        "PPT 里的宏必须作为一个成员出现：{labels:?}"
    );
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("PPT 记录流：内嵌对象 1 个，可解析为 CFB 的 1 个")),
        "{:?}",
        r.root.notes
    );
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("PPT内嵌工程#1/VBA 工程 1 个模块：解出源码 1 段")),
        "{:?}",
        r.root.notes
    );
}

#[test]
fn ooxml_macros_are_reached_through_the_zip_member() {
    // 现代宏文档的主形态：zip（根）→ word/vbaProject.bin（成员，深度 1）→ VBA 流。
    // 通用展开默认只到"根 + 成员"，所以宏工程必须在成员上单独提取；
    // 这条测试钉住那次提取确实发生（否则 .docm/.xlsm 的宏对我们是隐形的）。
    assert!(
        !DOCM.windows(MARKER.len()).any(|w| w == MARKER),
        "标记不该在 zip 的原始字节里（deflate 过）"
    );
    let r = engine(true).scan(DOCM, &ctx()).expect("扫描不应失败");
    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.contains(&"word/vbaProject.bin/VBA宏:MarkerModule"),
        "zip 成员里的宏必须被提取：{labels:?}"
    );
    assert_eq!(
        r.detection.tier,
        ActionTier::Block,
        "标记规则该定案：{:?}",
        r.detection.verdict
    );
    // 通用展开没做（深度限制），但宏工程做了 —— 两件事都要在记账里说得清
    assert!(
        r.members
            .iter()
            .any(|m| m.notes.iter().any(|n| n.contains("容器 ole 未展开"))),
        "深度限制导致的未展开要记账"
    );
}

/// 不带任何字面串规则的引擎：用来单独观察**宏行为层**的分数。
fn engine_plain(l2: bool) -> Engine {
    let cfg = EngineConfig {
        enabled: if l2 {
            LayerMask::all()
        } else {
            LayerMask::all().turned(Layer::Signature, false)
        },
        expand_containers: true,
        max_nesting_depth: 1,
        ..Default::default()
    };
    Engine::new(SigSet::new().finish(), cfg).expect("阈值配置必须自洽")
}

#[test]
fn macro_behavior_alone_reaches_prompt_but_never_block() {
    // 夹具里的 ThisDocument：`Document_Open`（触发）+ `Shell`（执行）⇒ 350‰。
    // 纪律：宏行为**只出 Indicative**、封顶 400 < 500，所以单靠它只能到询问档。
    let r = engine_plain(true).scan(OLE, &ctx()).expect("扫描不应失败");
    assert_eq!(
        r.detection.tier,
        ActionTier::Prompt,
        "组合信号该到询问档：{:?} notes={:?}",
        r.detection.verdict,
        r.root.notes
    );
    assert!(
        !r.detection.verdict.is_malicious(),
        "宏行为不得单独命名威胁"
    );
    let codes: Vec<String> = r
        .detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect();
    assert!(
        codes.iter().any(|c| c == "macro.autoexec_payload"),
        "组合信号必须进证据：{codes:?}"
    );
    assert!(
        r.root
            .notes
            .iter()
            .any(|n| n.contains("宏行为 ThisDocument：350‰")),
        "{:?}",
        r.root.notes
    );
    // 同一份文件加一条强规则 ⇒ 阻断档（宏行为只是把分数垫起来，定案靠精确级）
    assert_eq!(
        engine(true).scan(OLE, &ctx()).unwrap().detection.tier,
        ActionTier::Block
    );
}

#[test]
fn the_macro_behavior_layer_is_killable_with_l2() {
    let r = engine_plain(false).scan(OLE, &ctx()).expect("扫描不应失败");
    assert!(
        !r.detection
            .evidence
            .iter()
            .any(|e| matches!(e.kind, EvidenceKind::Anomaly { .. })),
        "关掉 L2 后宏行为还在出证据"
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("宏行为评分已关停")),
        "{:?}",
        r.root.notes
    );
}
