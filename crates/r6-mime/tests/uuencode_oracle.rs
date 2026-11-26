//! P1-3 uuencode 解码对账：期望值由 CPython `binascii.a2b_uu` 独立算出，
//! 夹具由 `tools/make_uuencode_fixtures.py` 生成。Rust 侧只对着
//! 「邮件字节 + manifest.tsv」验收，不自己算期望值（禁自证）。
//!
//! 覆盖：老式 begin/end 帧、x-uuencode CTE 头、普通文本保真、begin 名含 `../`（穿越门）。
//! 缺夹具时 [not-run]。

use std::path::PathBuf;

use r6_mime::parse;
use r6_hash::sha256;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("uu_fixtures")
}

#[test]
fn uuencode_parts_match_the_python_oracle() {
    let mpath = dir().join("manifest.tsv");
    if !mpath.exists() {
        eprintln!("[not-run] 缺 uu_fixtures/manifest.tsv，先跑 tools/make_uuencode_fixtures.py");
        return;
    }
    let manifest = std::fs::read_to_string(&mpath).expect("读 manifest");
    let mut checked = 0usize;
    for line in manifest.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "manifest 行格式意外：{line:?}");
        let (eml, _idx, name, size, sha, traversal) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        let data = std::fs::read(dir().join(eml)).unwrap_or_else(|e| panic!("读 {eml}: {e}"));
        let mail = parse(&data).unwrap_or_else(|e| panic!("{eml} 解析失败：{e}"));
        assert_eq!(mail.parts.len(), 1, "{eml}: uuencode 夹具应只有 1 个解码部件");
        let p = &mail.parts[0];
        assert_eq!(p.data.len().to_string(), size, "{eml}: 解码字节数");
        assert_eq!(sha256(&p.data).hex(), sha, "{eml}: 解码内容 sha256（与 a2b_uu oracle）");
        assert_eq!(
            p.path_traversal,
            traversal == "1",
            "{eml}: 路径穿越标记"
        );
        assert!(p.attachment, "{eml}: uuencode 附件");
        if traversal != "1" {
            assert_eq!(&p.name, name, "{eml}: 附件名");
        } else {
            // 原始 .. 不进标签
            assert!(!p.name.contains(".."), "{eml}: 原始 .. 不该进标签：{}", p.name);
        }
        checked += 1;
    }
    assert!(checked >= 4, "夹具太少：{checked}");
    eprintln!("uuencode: {checked} 个部件与 binascii.a2b_uu oracle 逐字节一致");
}

#[test]
fn truncated_uuencode_frame_does_not_panic() {
    // 敌意输入：begin 帧缺 end、长度字符越界、孤立 begin —— 都不许 panic/OOM。
    let cases: [&[u8]; 4] = [
        b"begin 644 x.bin\nM6#5/(5 E0\n",
        b"begin 644 x.bin\n_\n",
        b"begin 999\nM6#5/(5 E0\n`\nend\n",
        b"begin 644 ../x.bin\nM6#5/(5 E0\n`\nend\n",
    ];
    let mut mail_head = b"From: a@b.c\nSubject: x\nContent-Type: text/plain\n\n".to_vec();
    for c in cases {
        let mut m = mail_head.clone();
        m.extend_from_slice(c);
        // 只要不 panic 即可；解析结果可为 0 个或多个部件。
        let _ = parse(&m);
    }
    mail_head.clear();
}
