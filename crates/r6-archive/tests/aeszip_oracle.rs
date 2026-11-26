//! AES-zip oracle 对账：7z.exe（`7z x -pinfected`）解的明文 sha256 写死在 meta.json，
//! Rust 用 zip crate 的 AES 路径解密后核对。不接受自解自造。
//!
//! 跑法：`cargo test -p r6-archive --test aeszip_oracle -- --nocapture`

use std::path::PathBuf;

use r6_archive::aeszip::decrypt_aes_member;
use r6_hash::sha256;

fn fixtures() -> Vec<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("aeszip_fixtures");
    assert!(root.is_dir(), "先生成 aeszip_fixtures");
    let mut v: Vec<PathBuf> = std::fs::read_dir(root).unwrap()
        .filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    v.sort();
    v
}

fn meta(dir: &PathBuf) -> (usize, String, String) {
    let t = std::fs::read_to_string(dir.join("meta.json")).unwrap();
    let val = |k: &str| -> String {
        let pat = format!("\"{k}\": \"");
        let i = t.find(&pat).unwrap();
        let r = &t[i + pat.len()..];
        r[..r.find('"').unwrap()].to_string()
    };
    let n = |k: &str| -> usize {
        let pat = format!("\"{k}\": ");
        let i = t.find(&pat).unwrap();
        let r = &t[i + pat.len()..];
        r[..r.find([',', '\n']).unwrap()].trim().parse().unwrap()
    };
    (n("plain_len"), val("plain_sha256"), val("password"))
}

#[test]
#[ignore = "夹具不随源码分发：case 明文取自真实样本语料。\
            自备 AES-zip 样本后按 README「夹具自建」一节生成即可复跑"]
fn aes256_zip_oracle() {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for dir in fixtures() {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let blob = std::fs::read(dir.join("blob.zip")).unwrap();
        let (len, sha, pw) = meta(&dir);
        // 从 zip 里读成员名（不需要口令就能列名字）
        let member = {
            let z = zip::ZipArchive::new(std::io::Cursor::new(&blob)).unwrap();
            let first = z.file_names().next().unwrap().unwrap().to_string();
            first
        };
        let passwords = vec![pw.into_bytes()];
        match decrypt_aes_member(&blob, &member, &passwords) {
            Err(e) => failed.push(format!("{name}: {e}")),
            Ok(None) => failed.push(format!("{name}: 口令未解开")),
            Ok(Some((plain, _idx))) => {
                if plain.len() != len { failed.push(format!("{name}: 长度 {} ≠ {len}", plain.len())); continue; }
                let got = sha256(&plain).hex();
                if got != sha { failed.push(format!("{name}: sha {} ≠ {}", &got[..16], &sha[..16])); continue; }
                passed += 1;
            }
        }
    }
    println!("AES-zip oracle 通过 {passed} 个");
    if !failed.is_empty() {
        panic!("失败 {} 项，前 8 条:\n  {}", failed.len(), failed.iter().take(8).cloned().collect::<Vec<_>>().join("\n  "));
    }
    assert!(passed >= 40, "通过数不足 40：{passed}");
}

// 测试 crate 需要 zip 依赖来列成员名
