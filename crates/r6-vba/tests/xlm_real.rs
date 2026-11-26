//! XLM 提取的真实文件对账：BIFF8 与 BIFF5 各一份（oletools 测试样本）。
//!
//! 期望公式来自 `oletools` 的 `plugin_biff`（同一份样本）与同源 .xlsm 孪生文件：
//!   Macro1!A1 = ALERT("This is a sample Excel 4 macro")
//!   Macro1!A2 = HALT()
//! 并带内建名 `Auto_Open`（built-in id 1）。
//!
//! 语料在仓库外；缺样本时标 `[not-run]`，不假装通过。

use r6_cfb::Cfb;
use r6_vba::xlm;

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".corpus/vba")
        .join(name);
    std::fs::read(p).ok()
}

fn workbook_of(bytes: &[u8], stream: &str) -> Option<Vec<u8>> {
    let cfb = Cfb::parse(bytes).ok()?;
    let s = cfb.stream(stream)?;
    cfb.read(s).ok()
}

fn check(name: &str, stream: &str) {
    let Some(bytes) = corpus(name) else {
        eprintln!("[not-run] 缺 .corpus/vba/{name}");
        return;
    };
    let wb = workbook_of(&bytes, stream).expect("读工作簿流");
    let x = xlm::extract(&wb);
    eprintln!(
        "{name}: version={:#06x} sheets={:?} names={:?} auto_open={} notes={:?}",
        x.biff_version,
        x.sheets
            .iter()
            .map(|s| (&s.name, s.cells.len()))
            .collect::<Vec<_>>(),
        x.names
            .iter()
            .map(|n| (&n.name, n.builtin))
            .collect::<Vec<_>>(),
        x.auto_open,
        x.notes
    );
    for s in &x.sheets {
        for c in &s.cells {
            eprintln!(
                "  {} {}:{} = {}  fns={:?} strs={:?} complete={}",
                s.name,
                c.row + 1,
                c.col + 1,
                c.formula,
                c.functions,
                c.strings,
                c.complete
            );
        }
    }
    assert_eq!(x.sheets.len(), 1, "{name}: 应该只有一张宏表");
    let s = &x.sheets[0];
    assert_eq!(s.name, "Macro1");
    assert_eq!(s.cells.len(), 2);
    assert_eq!(s.cells[0].row, 0);
    assert_eq!(s.cells[0].col, 0);
    assert!(
        s.cells[0].formula.contains("ALERT")
            && s.cells[0]
                .formula
                .contains("This is a sample Excel 4 macro"),
        "A1 公式不对：{}",
        s.cells[0].formula
    );
    assert_eq!(s.cells[1].formula, "HALT()");
    assert!(x.auto_open, "{name}: 应识别内建 Auto_Open");
}

#[test]
fn biff8_and_biff5_xlm_samples_match_the_oracle() {
    check("excel4_sample_macro.xls", "Workbook");
    check("excel4_sample_macro_excel5_format.xls", "Book");
}

#[test]
fn the_slk_sample_matches_the_oracle() {
    let Some(bytes) = corpus("excel4_sample_macro.slk") else {
        eprintln!("[not-run] 缺 .corpus/vba/excel4_sample_macro.slk");
        return;
    };
    let (src, auto_open, auto_close) = xlm::slk_source(&bytes);
    eprintln!("SLK source:\n{src}");
    assert!(auto_open && !auto_close);
    assert!(
        src.contains("ALERT(\"This is a sample Excel 4 macro\")"),
        "{src}"
    );
    assert!(src.contains("HALT()"), "{src}");
}
