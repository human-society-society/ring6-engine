//! 7z-store oracle 对账：Windows bsdtar/libarchive 解出的明文 sha256 写死在 meta.json，
//! Rust 解析器解同一份 .7z 后按 sha256 核对。不接受自解自造。
//!
//! 跑法：`cargo test -p r6-archive --test sevenz_store_oracle -- --nocapture`

use std::path::PathBuf;

use r6_archive::sevenz::extract;
use r6_hash::sha256;

struct Meta { plain_len: usize, plain_sha256: String }

fn read_meta(dir: &PathBuf) -> Meta {
    let text = std::fs::read_to_string(dir.join("meta.json"))
        .unwrap_or_else(|e| panic!("{} 缺 meta.json: {e}", dir.display()));
    let num = |key: &str| -> usize {
        let pat = format!("\"{key}\": ");
        let i = text.find(&pat).unwrap();
        let rest = &text[i + pat.len()..];
        rest[..rest.find([',', '\n']).unwrap()].trim().parse().unwrap()
    };
    let strf = |key: &str| -> String {
        let pat = format!("\"{key}\": \"");
        let i = text.find(&pat).unwrap();
        let rest = &text[i + pat.len()..];
        rest[..rest.find('"').unwrap()].to_string()
    };
    Meta { plain_len: num("plain_len"), plain_sha256: strf("plain_sha256") }
}

fn fixtures() -> Vec<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("sevenz_store_fixtures");
    assert!(root.is_dir(), "先跑 python tools/make_7z_fixtures.py");
    let mut v: Vec<PathBuf> = std::fs::read_dir(root).unwrap()
        .filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    v.sort();
    v
}

#[test]
#[ignore = "夹具不随源码分发：43 件 case 的明文是真实恶意 PE，公开仓库不承载此类衍生数据。\
            自备 7z-store 样本后按 README「夹具自建」一节生成即可复跑"]
fn bsdtar_oracle_7z_store() {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for dir in fixtures() {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let blob = std::fs::read(dir.join("blob.7z")).unwrap();
        let meta = read_meta(&dir);
        let limit = meta.plain_len.max(1024) + 1024;
        match extract(&blob, limit) {
            Err(e) => failed.push(format!("{name}: {e}")),
            Ok(u) => {
                if u.members.len() != 1 { failed.push(format!("{name}: 成员数 {}", u.members.len())); continue; }
                let d = &u.members[0].data;
                if d.len() != meta.plain_len {
                    failed.push(format!("{name}: 长度 {} ≠ {}", d.len(), meta.plain_len));
                    continue;
                }
                let got = sha256(d).hex();
                if got != meta.plain_sha256 {
                    failed.push(format!("{name}: sha {} ≠ {}", &got[..16], &meta.plain_sha256[..16]));
                    continue;
                }
                passed += 1;
            }
        }
    }
    println!("7z-store oracle 通过 {passed} 个");
    if !failed.is_empty() {
        panic!("失败 {} 项，前 8 条:\n  {}", failed.len(), failed.iter().take(8).cloned().collect::<Vec<_>>().join("\n  "));
    }
    assert!(passed >= 40, "通过数不足 40：{passed}");
}

#[test]
fn bad_magic_reported() {
    assert!(matches!(extract(b"not a 7z", 1024), Err(r6_archive::ArchiveError::BadMagic)));
}
