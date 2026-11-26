//! P1-3 TNEF/winmail.dat 解码对账：期望值由第三方 tnefparse 1.4.0 独立算出，
//! 夹具由 `tools/make_tnef_fixtures.py` 手写 MS-TNEF 二进制 + tnefparse 解析验证。
//! Rust 侧只对着「TNEF 字节 + manifest」验收，不参与期望值计算（禁自证）。
//!
//! 覆盖：单附件(EICAR)、多附件、穿越名(../evil.exe)、PE 头载荷。
//! 缺夹具时 [not-run]。

use std::path::PathBuf;

use r6_hash::sha256;
use r6_mime::tnef::{decode_tnef, is_tnef};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("tnef_fixtures")
}

#[test]
fn tnef_attachments_match_the_tnefparse_oracle() {
    let mpath = dir().join("manifest.tsv");
    if !mpath.exists() {
        eprintln!("[not-run] 缺 tnef_fixtures/manifest.tsv，先跑 tools/make_tnef_fixtures.py");
        return;
    }
    let manifest = std::fs::read_to_string(&mpath).expect("读 manifest");
    let mut by_dat: std::collections::BTreeMap<String, Vec<Vec<String>>> =
        std::collections::BTreeMap::new();
    for line in manifest.lines().skip(1) {
        let f: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(f.len(), 6, "manifest 行格式意外：{line:?}");
        by_dat.entry(f[0].clone()).or_default().push(f);
    }
    let mut checked = 0usize;
    for (dat, rows) in by_dat {
        let blob = std::fs::read(dir().join(&dat)).unwrap_or_else(|e| panic!("读 {dat}: {e}"));
        assert!(is_tnef(&blob), "{dat}: signature 识别");
        let (parts, _notes, _trunc) = decode_tnef(&blob);
        assert_eq!(parts.len(), rows.len(), "{dat}: 内嵌附件数");
        for (i, row) in rows.iter().enumerate() {
            let name = &row[2];
            let size: usize = row[3].parse().expect("size");
            let sha = &row[4];
            let traversal = row[5] == "1";
            let p = &parts[i];
            assert_eq!(p.data.len(), size, "{dat}[{i}] 解码字节数");
            assert_eq!(sha256(&p.data).hex(), *sha, "{dat}[{i}] sha256（tnefparse oracle）");
            assert!(p.attachment, "{dat}[{i}] 附件标记");
            assert_eq!(p.path_traversal, traversal, "{dat}[{i}] 路径穿越标记");
            if !traversal {
                assert_eq!(&p.name, name, "{dat}[{i}] 文件名");
            } else {
                assert!(!p.name.contains(".."), "{dat}[{i}] 原始 .. 不进标签");
            }
            checked += 1;
        }
    }
    assert!(checked >= 5, "内嵌附件太少：{checked}");
    eprintln!("TNEF: {checked} 个内嵌附件与 tnefparse oracle 逐字节一致");
}

#[test]
fn malformed_size_never_panics_or_ooms() {
    // 敌意 size：超大、恰好越界、checksum 段缺失 —— 都不许 panic。
    let sig: &[u8] = &[0x78, 0x9F, 0x3E, 0x22, 0, 0];
    let cases: [&[u8]; 3] = [
        &[0x02, 0x0F, 0x80, 0x00, 0xFF, 0xFF, 0xFF, 0x7F], // size 巨大
        &[0x02, 0x0F, 0x80, 0x00, 0x09, 0, 0, 0, 1, 2, 3], // payload 越界
        &[0x02, 0x10, 0x80, 0x00, 0x00, 0, 0, 0],          // 缺 checksum
    ];
    for c in cases {
        let mut blob = sig.to_vec();
        blob.extend_from_slice(c);
        let _ = decode_tnef(&blob);
    }
}
