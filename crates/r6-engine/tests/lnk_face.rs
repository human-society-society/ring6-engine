//! LNK 在编排层的验收（M6-12）。
//!
//! 夹具由 PowerShell `WScript.Shell` 写、再由它读回（`crates/r6-lnk/tests/fixtures`），
//! 这里只验**行为档位**与证据：
//! - 正常 notepad → 0；管理员 notepad → 80（V1）；
//! - `cmd /c calc` → 150（只有执行面，不到询问档）；
//! - `powershell -nop -w hidden -enc ...`、`mshta http://...`、`wscript "%TEMP%\a.vbs"`
//!   → 400（V2，封顶 < 500）；
//! - UNC 目标 → 100（V1）。
//!
//! 另有一条**本机 Start Menu 良性基线**：真实快捷方式不应到询问档。缺目录时 `[not-run]`。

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

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../r6-lnk/tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("读 {}：{e}", p.display()))
}

fn scan(name: &str, l2: bool) -> (u16, ActionTier, Vec<String>, Vec<String>) {
    let r = engine(l2)
        .scan(&fixture(name), &ctx())
        .expect("扫描不应失败");
    let codes = r
        .detection
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect();
    (
        r.detection.score.value(),
        r.detection.tier,
        codes,
        r.root.notes,
    )
}

#[test]
fn the_lnk_fixtures_land_on_the_expected_tiers() {
    let cases = [
        ("notepad.lnk", 0, ActionTier::Allow),
        ("admin_notepad.lnk", 80, ActionTier::Record),
        ("cmd_calc.lnk", 150, ActionTier::Record),
        ("unc.lnk", 100, ActionTier::Record),
        ("ps_enc.lnk", 400, ActionTier::Prompt),
        ("mshta_url.lnk", 400, ActionTier::Prompt),
        ("wscript_temp.lnk", 400, ActionTier::Prompt),
    ];
    for (name, want, tier) in cases {
        let (score, got_tier, codes, notes) = scan(name, true);
        assert_eq!(score, want, "{name}: score；notes={notes:?}");
        assert_eq!(got_tier, tier, "{name}: tier；notes={notes:?}");
        if want == 400 {
            assert!(
                codes.iter().any(|c| c == "lnk.exec_target"),
                "{name}: {codes:?}"
            );
            assert!(
                codes.iter().any(|c| c == "lnk.suspicious_args"),
                "{name}: {codes:?}"
            );
            assert!(
                notes.iter().any(|n| n.contains("LNK：400‰")),
                "{name}: {notes:?}"
            );
        }
    }
    let (_, _, codes, _) = scan("mshta_url.lnk", true);
    assert!(
        codes.iter().any(|c| c == "lnk.script_target"),
        "mshta 的 .hta 参数应被当脚本面：{codes:?}"
    );
}

#[test]
fn lnk_scoring_is_killable_with_l2() {
    let (score, _, codes, notes) = scan("ps_enc.lnk", false);
    assert_eq!(score, 0);
    assert!(codes.is_empty(), "{codes:?}");
    assert!(
        notes.iter().any(|n| n.contains("LNK 评分已关停")),
        "{notes:?}"
    );
}

#[test]
fn real_start_menu_shortcuts_do_not_reach_prompt() {
    let Ok(appdata) = std::env::var("APPDATA") else {
        eprintln!("[not-run] 没有 APPDATA");
        return;
    };
    let root = std::path::PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu");
    let mut files = Vec::new();
    collect_lnks(&root, &mut files, 60);
    if files.is_empty() {
        eprintln!("[not-run] Start Menu 下没有 .lnk");
        return;
    }
    let e = engine(true);
    let mut max = 0u16;
    let mut n = 0usize;
    for p in files {
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let Ok(r) = e.scan(&bytes, &ctx()) else {
            continue;
        };
        n += 1;
        max = max.max(r.detection.score.value());
        assert!(
            !matches!(
                r.detection.tier,
                ActionTier::Prompt | ActionTier::Block | ActionTier::Contain
            ),
            "本机良性快捷方式被推到询问档：{} score={} notes={:?}",
            p.display(),
            r.detection.score.value(),
            r.root.notes
        );
    }
    eprintln!("Start Menu 良性 .lnk：n={n} max={max}");
    assert!(n > 0);
}

fn collect_lnks(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>, max: usize) {
    if out.len() >= max {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        if out.len() >= max {
            return;
        }
        let p = e.path();
        if p.is_dir() {
            collect_lnks(&p, out, max);
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
            out.push(p);
        }
    }
}
