//! AES-zip 端到端：真实 43 件样本，配口令表，验证引擎能展开出成员。
//! oracle 侧由 aeszip_oracle.rs 对账过 sha256；这里验证**引擎分派**确实走到了 AES 路径。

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

#[test]
#[ignore = "夹具不随源码分发：case 明文取自真实样本语料。\
            自备 AES-zip 样本后按 r6-archive 的说明生成 aeszip_fixtures 即可复跑"]
fn aes_zip_member_is_expanded_with_password() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace 根")
        .join("r6-archive/tests/aeszip_fixtures");
    let cases: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    assert!(!cases.is_empty(), "先生成 aeszip_fixtures");

    let mut checked = 0usize;
    for dir in cases.iter().take(5) {
        let blob = std::fs::read(dir.join("blob.zip")).unwrap();
        let cfg = EngineConfig {
            container_passwords: vec![b"infected".to_vec()],
            ..Default::default()
        };
        let engine = Engine::new(SigSet::new().finish(), cfg).unwrap();
        let r = engine.scan(&blob, &ctx()).expect("扫描不应失败");
        // 有成员被展开（members 非空），且没有"method 99 未支持"的记账
        assert!(
            !r.members.is_empty(),
            "AES-zip 没展开出成员：notes={:?}",
            r.root.notes
        );
        let no_aes_reject = r.root.notes.iter().all(|n| !n.contains("未展开"));
        assert!(no_aes_reject, "AES 成员仍被拒绝：notes={:?}", r.root.notes);
        checked += 1;
    }
    assert!(checked > 0);
}
