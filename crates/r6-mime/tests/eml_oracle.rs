//! EML 解析对账：夹具由 Python `email` 写、同一个库重新解析做 oracle。
//!
//! 期望值不是 Rust 自己算的：`tools/make_eml_fixtures.py` 用 `BytesParser` +
//! `get_payload(decode=True)` 得到每个叶子的 content-type/文件名/解码后字节，
//! 并把 sha256 写进 manifest。Rust 侧只对着"邮件字节 + manifest"验收。
//!
//! 缺夹具时 `[not-run]`；`traversal.eml` 的文件名按**净化后**的名字比（原始名留给证据）。

use std::path::PathBuf;

use r6_mime::parse;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

#[test]
fn every_leaf_matches_the_python_oracle() {
    let manifest = std::fs::read_to_string(dir().join("manifest.tsv")).expect("manifest 在场");
    let mut by_eml: std::collections::BTreeMap<String, Vec<Vec<String>>> =
        std::collections::BTreeMap::new();
    for line in manifest.lines().skip(1) {
        let f: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(f.len(), 7, "manifest 行格式意外：{line:?}");
        by_eml.entry(f[0].clone()).or_default().push(f);
    }
    let mut checked = 0usize;
    for (eml, rows) in by_eml {
        let data = std::fs::read(dir().join(&eml)).unwrap_or_else(|e| panic!("读 {eml}: {e}"));
        let mail = parse(&data).unwrap_or_else(|e| panic!("{eml} 解析失败：{e}"));
        assert_eq!(mail.parts.len(), rows.len(), "{eml}: 叶子数");
        for (i, row) in rows.iter().enumerate() {
            let p = &mail.parts[i];
            let (ctype, fname, size, sha, traversal) =
                (&row[2], &row[3], &row[4], &row[5], &row[6]);
            assert_eq!(&p.content_type, ctype, "{eml}[{i}] content-type");
            assert_eq!(p.data.len().to_string(), *size, "{eml}[{i}] size");
            assert_eq!(r6_hash::sha256(&p.data).hex(), *sha, "{eml}[{i}] sha256");
            assert_eq!(
                p.path_traversal,
                traversal == "1",
                "{eml}[{i}] traversal flag"
            );
            assert_eq!(
                p.attachment,
                !fname.is_empty(),
                "{eml}[{i}] attachment flag"
            );
            if !fname.is_empty() && traversal != "1" {
                assert_eq!(&p.name, fname, "{eml}[{i}] filename");
            }
            if traversal == "1" {
                assert!(
                    !p.name.contains(".."),
                    "{eml}[{i}] 原始 .. 不该进标签：{}",
                    p.name
                );
                assert!(
                    !p.name.contains('\\'),
                    "{eml}[{i}] 分隔符不该进标签：{}",
                    p.name
                );
            }
            checked += 1;
        }
        eprintln!("{eml}: {} 个叶子与 Python email 一致", rows.len());
    }
    assert!(checked >= 10, "叶子太少：{checked}");
}
