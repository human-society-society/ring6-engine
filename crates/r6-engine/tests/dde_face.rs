//! DDE 公式/字段在编排层的验收（M6-11）。
//!
//! 真样本：oletools 的 `dde-test.xlsm/.xlsb/.docm`，`msodde` 的解出值是
//! `cmd /c calc.exe` 与 `DDEAUTO c:\windows\system32\cmd.exe "/k calc.exe"`。
//! 纪律：DDE 链接 100‰、命令解释器/`/c`/`DDEAUTO` 再 +300‰，**合计封顶 400 < 500**
//! ⇒ 单靠 DDE 只能到询问档。普通 DDE（如服务名 excel）只值 100‰，不该到询问档。

use r6_engine::scan::{Context, Engine, EngineConfig, LayerMask};
use r6_sig::SigSet;
use r6_types::verdict::{ActionTier, Layer};
use r6_types::EvidenceKind;

fn engine(l2: bool) -> Engine {
    let cfg = EngineConfig {
        enabled: if l2 {
            LayerMask::all()
        } else {
            LayerMask::all().turned(Layer::Signature, false)
        },
        expand_containers: true,
        max_nesting_depth: 2,
        ..Default::default()
    };
    Engine::new(SigSet::new().finish(), cfg).expect("阈值配置必须自洽")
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

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".corpus/vba")
        .join(name);
    std::fs::read(p).ok()
}

fn codes(r: &r6_engine::scan::ScanResult) -> Vec<String> {
    r.detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect()
}

fn note(r: &r6_engine::scan::ScanResult, needle: &str) -> bool {
    r.root.notes.iter().any(|n| n.contains(needle))
}

/// 极简 stored zip（与 xlm_face 同形；只为合成一个 Office 容器）。
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let crc = r6_hash::crc32(data);
        let off = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&[0u8; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0u8; 8]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn real_dde_samples_reach_prompt_with_two_codes() {
    for name in ["dde-test.xlsm", "dde-test.xlsb", "dde-test.docm"] {
        let Some(bytes) = corpus(name) else {
            eprintln!("[not-run] 缺 .corpus/vba/{name}");
            continue;
        };
        let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
        assert_eq!(
            r.detection.score.value(),
            400,
            "{name}: score={} notes={:?}",
            r.detection.score.value(),
            r.root.notes
        );
        assert_eq!(r.detection.tier, ActionTier::Prompt, "{name}");
        let c = codes(&r);
        assert!(c.iter().any(|x| x == "office.dde_link"), "{name}: {c:?}");
        assert!(c.iter().any(|x| x == "office.dde_exec"), "{name}: {c:?}");
        assert!(note(&r, "DDE："), "{name}: {:?}", r.root.notes);
    }
}

#[test]
fn a_benign_dde_service_is_only_a_link() {
    let xml = br#"<externalLink><ddeLink ddeService="excel" ddeTopic="sheet1"/></externalLink>"#;
    let zip = stored_zip(&[("xl/externalLinks/externalLink1.xml", xml)]);
    let r = engine(true).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 100, "{:?}", r.root.notes);
    assert_eq!(r.detection.tier, ActionTier::Record);
    let c = codes(&r);
    assert!(c.iter().any(|x| x == "office.dde_link"), "{c:?}");
    assert!(!c.iter().any(|x| x == "office.dde_exec"), "{c:?}");
}

#[test]
fn an_inline_worksheet_dde_formula_is_exec() {
    let sheet = br#"<worksheet><sheetData><row r="1"><c r="A1"><f>cmd|' /C calc'!A0</f></c></row></sheetData></worksheet>"#;
    let zip = stored_zip(&[("xl/worksheets/sheet1.xml", sheet)]);
    let r = engine(true).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 400, "{:?}", r.root.notes);
    assert_eq!(r.detection.tier, ActionTier::Prompt);
    assert!(codes(&r).iter().any(|x| x == "office.dde_exec"));
}

#[test]
fn a_binary_member_starting_with_equals_is_not_dde() {
    // 本机 CFB 语料里真撞到过：成员以 `=` 开头、恰好含 `|`，服务名不是命令解释器。
    let junk: &[u8] = b"=\x01@DGKNRUY\\`cgjnqux |\x02\x04\x07";
    let zip = stored_zip(&[("payload.bin", junk)]);
    let r = engine(true).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 0, "{:?}", r.root.notes);
    assert!(!note(&r, "DDE："), "{:?}", r.root.notes);
}

#[test]
fn a_formula_only_csv_with_dde_is_exec() {
    let Some(bytes) = corpus("dde-in-csv.csv") else {
        eprintln!("[not-run] 缺 .corpus/vba/dde-in-csv.csv");
        return;
    };
    let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 400, "{:?}", r.root.notes);
    assert_eq!(r.detection.tier, ActionTier::Prompt);
    assert!(codes(&r).iter().any(|x| x == "office.dde_exec"));
    let off = engine(false).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(off.detection.score.value(), 0);
    assert!(note(&off, "DDE 评分已关停"), "{:?}", off.root.notes);
}

#[test]
fn dde_scoring_is_killable_with_l2_and_notes_it() {
    let Some(bytes) = corpus("dde-test.xlsm") else {
        eprintln!("[not-run] 缺 .corpus/vba/dde-test.xlsm");
        return;
    };
    let r = engine(false).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 0);
    assert!(r
        .detection
        .evidence
        .iter()
        .all(|e| !matches!(e.kind, EvidenceKind::Anomaly { .. })));
    assert!(note(&r, "DDE 评分已关停"), "{:?}", r.root.notes);
}

#[test]
fn ordinary_ooxml_without_dde_stays_at_zero() {
    let Some(bytes) = corpus("sample_with_external_link_to_doc.xlsm") else {
        eprintln!("[not-run] 缺 .corpus/vba/sample_with_external_link_to_doc.xlsm");
        return;
    };
    let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert!(!note(&r, "DDE："), "普通外链被误当 DDE：{:?}", r.root.notes);
}
