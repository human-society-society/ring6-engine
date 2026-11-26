//! XLM（Excel 4.0 宏表）在编排层的验收（M6-10）。
//!
//! 三件事必须同时成立：
//! 1. 三种包法都**看得见**：BIFF8 `.xls`（Workbook 流 + FORMULA 令牌）、
//!    OOXML `.xlsm`（`xl/macrosheets/sheet1.xml` 明文公式）、XLSB（`sheet1.bin` 的
//!    BIFF12 公式记录）；
//! 2. 只有 `Auto_Open` + `EXEC` 的组合到询问档（350‰），单独的 `ALERT/HALT` 停在 V1；
//! 3. 关掉 L2 后这条评分完全消失（I1），且**不静默**。
//!
//! 真实样本在 `.corpus/vba/`（仓库外，oletools 的 excel4 样本）；缺样本时 skip。
//! 恶意组合用**合成 zip**（无压缩、自己写中央目录）验证，不依赖外部样本。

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

fn anomaly_codes(r: &r6_engine::scan::ScanResult) -> Vec<String> {
    r.detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect()
}

fn has_note(r: &r6_engine::scan::ScanResult, needle: &str) -> bool {
    r.root.notes.iter().any(|n| n.contains(needle))
}

/// 极简 stored zip（只为测试造一个 `.xlsm`；不引第三方写包器）。
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let crc = r6_hash::crc32(data);
        let off = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // made by
        central.extend_from_slice(&20u16.to_le_bytes()); // needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // stored
        central.extend_from_slice(&0u16.to_le_bytes()); // time
        central.extend_from_slice(&0u16.to_le_bytes()); // date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central.extend_from_slice(&0u32.to_le_bytes()); // external attr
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
fn an_xlsm_with_auto_open_and_exec_reaches_prompt_but_never_block() {
    let workbook = br#"<workbook><definedNames>
        <definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName>
    </definedNames></workbook>"#;
    let macrosheet = br#"<xm:macrosheet><sheetData>
        <row r="1"><c r="A1" t="b"><f>EXEC("cmd.exe /c calc.exe")</f><v>0</v></c></row>
        <row r="2"><c r="A2" t="b"><f>HALT()</f><v>1</v></c></row>
    </sheetData></xm:macrosheet>"#;
    let zip = stored_zip(&[
        ("xl/workbook.xml", workbook),
        ("xl/macrosheets/sheet1.xml", macrosheet),
    ]);
    let r = engine(true).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(
        r.detection.tier,
        ActionTier::Prompt,
        "Auto_Open + EXEC 应该到询问档：score={} notes={:?}",
        r.detection.score.value(),
        r.root.notes
    );
    assert!(
        !r.detection.verdict.is_malicious(),
        "宏行为不得单独命名威胁"
    );
    assert_eq!(r.detection.score.value(), 350);
    let codes = anomaly_codes(&r);
    assert!(codes.iter().any(|c| c == "macro.autoexec"), "{codes:?}");
    assert!(codes.iter().any(|c| c == "macro.exec"), "{codes:?}");
    assert!(
        codes.iter().any(|c| c == "macro.autoexec_payload"),
        "{codes:?}"
    );
    assert!(
        has_note(&r, "XLM::宏表") || has_note(&r, "XLM：宏表"),
        "{:?}",
        r.root.notes
    );

    let off = engine(false).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(off.detection.score.value(), 0, "关掉 L2 后不该还有分");
    assert!(
        off.detection
            .evidence
            .iter()
            .all(|e| !matches!(e.kind, EvidenceKind::Anomaly { .. })),
        "关掉 L2 后仍在出行为证据"
    );
    assert!(has_note(&off, "宏行为评分已关停"), "{:?}", off.root.notes);
}

fn varint(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

fn xlsb_rec(typ: u32, data: &[u8]) -> Vec<u8> {
    let mut out = varint(typ);
    out.extend_from_slice(&varint(data.len() as u32));
    out.extend_from_slice(data);
    out
}

/// 造一个最小的 XLSB 宏表部件：BrtRowHdr(0) + BrtFmlaBool(EXEC("calc!"))。
fn xlsb_exec_sheet() -> Vec<u8> {
    let mut stream = xlsb_rec(0x0000, &0u32.to_le_bytes());
    let mut rgce = vec![0x17, 5, 0];
    for u in "calc!".encode_utf16() {
        rgce.extend_from_slice(&u.to_le_bytes());
    }
    rgce.extend_from_slice(&[0x42, 1, 0x6E, 0x00]);
    let mut rec = vec![0u8; 8]; // cell: col/style
    rec.push(0); // bBool
    rec.extend_from_slice(&[0, 0]); // grbitFlags
    rec.extend_from_slice(&(rgce.len() as u32).to_le_bytes());
    rec.extend_from_slice(&rgce);
    rec.extend_from_slice(&[0, 0]); // rgcb
    stream.extend_from_slice(&xlsb_rec(0x000A, &rec));
    stream
}

#[test]
fn a_synthetic_xlsb_with_auto_open_and_exec_also_reaches_prompt() {
    let mut workbook = Vec::new();
    for u in "Auto_Open".encode_utf16() {
        workbook.extend_from_slice(&u.to_le_bytes());
    }
    let macro_bin = xlsb_exec_sheet();
    let zip = stored_zip(&[
        ("xl/workbook.bin", &workbook),
        ("xl/macrosheets/sheet1.bin", &macro_bin),
        // 同目录的索引部件不该被当成宏表
        ("xl/macrosheets/binaryIndex1.bin", b"\x00"),
    ]);
    let r = engine(true).scan(&zip, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 350, "{:?}", r.root.notes);
    assert_eq!(r.detection.tier, ActionTier::Prompt);
    let codes = anomaly_codes(&r);
    assert!(codes.iter().any(|c| c == "macro.exec"), "{codes:?}");
    assert!(
        has_note(&r, "XLM：宏表 1 张（xl/macrosheets/sheet1.bin"),
        "{:?}",
        r.root.notes
    );
    assert!(
        !has_note(&r, "binaryIndex1.bin 没解出公式"),
        "索引部件被误当宏表：{:?}",
        r.root.notes
    );
}

#[test]
fn the_real_xlsb_sample_is_extracted_and_scored_as_autoexec_only() {
    let Some(bytes) = corpus("excel4_sample_macro.xlsb") else {
        eprintln!("[not-run] 缺 .corpus/vba/excel4_sample_macro.xlsb");
        return;
    };
    let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(
        r.detection.score.value(),
        100,
        "只有 Auto_Open：{:?}",
        r.root.notes
    );
    assert!(anomaly_codes(&r).iter().any(|c| c == "macro.autoexec"));
    assert!(has_note(&r, "XLM：宏表 1 张"), "{:?}", r.root.notes);
    assert!(has_note(&r, "Auto_Open=true"), "{:?}", r.root.notes);

    // 直接从 xlsb 的宏表部件验证公式确实解出来了（不是只靠 workbook.bin 的触发面）。
    let zip = r6_filemagic::zip_entries(&bytes);
    let part = zip
        .entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case("xl/macrosheets/sheet1.bin"))
        .expect("样本应有宏表部件");
    let raw = &bytes[part.offset.unwrap() as usize
        ..part.offset.unwrap() as usize + part.compressed_size as usize];
    let bin = match part.method {
        0 => raw.to_vec(),
        8 => r6_inflate::inflate(raw, 1 << 20).expect("宏表部件解压"),
        m => panic!("未知压缩方式 {m}"),
    };
    let sheet = r6_vba::xlm::extract_xlsb_sheet(&bin, "sheet1");
    let text: Vec<&str> = sheet.cells.iter().map(|c| c.formula.as_str()).collect();
    assert!(
        text.iter()
            .any(|f| f.contains("ALERT") && f.contains("sample Excel 4 macro")),
        "XLSB 公式没解出来：{text:?} incomplete={}",
        sheet.incomplete_cells
    );
    assert!(text.contains(&"HALT()"), "{text:?}");
}

#[test]
fn the_real_xlsm_sample_is_extracted_from_the_macrosheet_part() {
    let Some(bytes) = corpus("excel4_sample_macro.xlsm") else {
        eprintln!("[not-run] 缺 .corpus/vba/excel4_sample_macro.xlsm");
        return;
    };
    let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 100, "{:?}", r.root.notes);
    assert!(has_note(&r, "Auto_Open=true"), "{:?}", r.root.notes);
    assert!(
        r.members
            .iter()
            .any(|m| m.label.eq_ignore_ascii_case("xl/macrosheets/sheet1.xml")),
        "宏表成员没进账本：{:?}",
        r.members.iter().map(|m| &m.label).collect::<Vec<_>>()
    );
}

#[test]
fn the_real_slk_sample_is_extracted_from_text() {
    let Some(bytes) = corpus("excel4_sample_macro.slk") else {
        eprintln!("[not-run] 缺 .corpus/vba/excel4_sample_macro.slk");
        return;
    };
    let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
    assert_eq!(r.detection.score.value(), 100, "{:?}", r.root.notes);
    assert_eq!(r.detection.tier, ActionTier::Record);
    assert!(has_note(&r, "SLK 宏表 1 张"), "{:?}", r.root.notes);
    assert!(has_note(&r, "Auto_Open=true"), "{:?}", r.root.notes);
}

#[test]
fn the_real_biff8_and_biff5_samples_are_extracted() {
    for name in [
        "excel4_sample_macro.xls",
        "excel4_sample_macro_excel5_format.xls",
    ] {
        let Some(bytes) = corpus(name) else {
            eprintln!("[not-run] 缺 .corpus/vba/{name}");
            continue;
        };
        let r = engine(true).scan(&bytes, &ctx()).expect("扫描不应失败");
        assert_eq!(r.detection.score.value(), 100, "{name}: {:?}", r.root.notes);
        assert!(has_note(&r, "XLM：宏表 1 张"), "{name}: {:?}", r.root.notes);
        assert!(has_note(&r, "Auto_Open=true"), "{name}: {:?}", r.root.notes);
        assert!(
            r.members.iter().any(|m| m.label.contains("XLM宏表:Macro1")),
            "{name}: 宏表成员没进账本：{:?}",
            r.members.iter().map(|m| &m.label).collect::<Vec<_>>()
        );
    }
}
