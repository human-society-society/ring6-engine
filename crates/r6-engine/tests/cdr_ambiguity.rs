//! P0-3 格式歧义多解释展开：端到端验证引擎把**两套中央目录**的成员都展开。
//!
//! oracle 在 `tools/make_cdr_fixtures.py` 里由 Python zipfile 独立产出；
//! 这里只验证引擎分派确实走到了"所有解释都展开"，不验证解压字节（那是 r6-archive 的职责）。

use std::path::PathBuf;

use r6_engine::scan::{Context, Engine, EngineConfig, PublisherTrust};
use r6_sig::SigSet;

fn ctx() -> Context<'static> {
    Context {
        signers: &[],
        path_class: None,
        now: 1_700_000_000_000,
        seq: 1,
        ts_ms: 0,
        publisher_trust: PublisherTrust::Unknown,
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace 根")
        .join("r6-filemagic/tests/fixtures/cdr")
        .join(name)
}

#[test]
fn concatenated_zip_expands_member_from_first_interpretation() {
    // [流式 zip（含 EICAR）][junk][普通 zip] —— 最后一个 EOCD 属于后者。
    // 改动前 A 的本地头尺寸为 0 且 CD 只属于 B ⇒ eicar.com 成员完全消失。
    let blob = std::fs::read(fixture("concat_AB.zip")).expect("夹具");
    let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).expect("Engine");
    let r = engine.scan(&blob, &ctx()).expect("扫描不应失败");

    let labels: Vec<&str> = r.members.iter().map(|m| m.label.as_str()).collect();
    assert!(
        labels.contains(&"eicar.com"),
        "第一套解释的成员被漏掉：{labels:?}; notes={:?}",
        r.root.notes
    );
    assert!(
        labels.contains(&"readme.txt"),
        "第二套解释的成员被漏掉：{labels:?}"
    );
    assert!(
        r.root.notes.iter().any(|n| n.contains("格式歧义")),
        "歧义必须记账，不能静默展开：{:?}",
        r.root.notes
    );
}

#[test]
fn over_many_interpretations_reports_cap_instead_of_clean() {
    // 18 个独立 zip 拼接 ⇒ 超出 16 套解释上限：必须触顶报警，不宣布干净。
    let blob = std::fs::read(fixture("many_zip.zip")).expect("夹具");
    let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).expect("Engine");
    let r = engine.scan(&blob, &ctx()).expect("扫描不应失败");
    assert!(
        r.root.notes.iter().any(|n| n.contains("超过上限")),
        "触顶未记账，等于宣布干净：{:?}",
        r.root.notes
    );
}
