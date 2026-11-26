//! CAB 目录表与外部权威的对账。
//!
//! 期望值来自 `tools/make_cab_fixtures.py`：包由 **Microsoft 的 makecab** 写，
//! 成员集合由 **expand -D**（微软自己的读取器）认过，目录表字段由一份**独立写的 Python 读取器**
//! 取出。Rust 侧的 `cab_scan` 必须逐字给出同一份清单 —— 这里验的是"解析"，
//! 解压与成员内容在 r6-engine 那侧的门里对账（`cab_expansion.rs`）。
//!
//! 跑法：`cargo test -p r6-filemagic --test cab_oracle -- --nocapture`
//! 重新生成：`python tools/make_cab_fixtures.py`

use std::path::PathBuf;

use r6_filemagic::{cab_scan, CabScan};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("cab")
}

fn manifest() -> Vec<(String, bool, String, u64, String)> {
    let p = fixture_dir().join("manifest.tsv");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| {
        panic!(
            "缺 {}：{e}（先跑 python tools/make_cab_fixtures.py）",
            p.display()
        )
    });
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 5, "manifest 行格式意外：{line:?}");
        rows.push((
            c[0].to_string(),
            c[1] == "1",
            c[2].to_string(),
            c[3].parse().expect("尺寸是数字"),
            c[4].to_string(),
        ));
    }
    rows
}

fn scan_of(cab: &str) -> CabScan {
    let path = fixture_dir().join(cab);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("读 {}：{e}", path.display()));
    cab_scan(&bytes)
}

#[test]
fn cab_listing_matches_the_external_authority() {
    let rows = manifest();
    assert!(rows.len() >= 8, "manifest 太少：{}", rows.len());
    let mut diffs: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (cab, supported, name, size, _sha) in &rows {
        seen.insert(cab.clone());
        let scan = scan_of(cab);
        assert_eq!(scan.malformed, None, "{cab}: 结构被判非法");
        assert!(!scan.truncated, "{cab}: 清单被截断，不得当完整清单用");
        let found = scan.files.iter().find(|f| &f.name == name);
        let Some(f) = found else {
            diffs.push(format!(
                "{cab}: 没列出成员 {name:?}；实际 {:?}",
                scan.files
                    .iter()
                    .map(|f| f.name.clone())
                    .collect::<Vec<_>>()
            ));
            continue;
        };
        if &f.size != size {
            diffs.push(format!("{cab}: {name} 尺寸 Rust={} 期望={size}", f.size));
        }
        if f.attribs & 0x80 != 0 && !f.name_is_utf8 {
            diffs.push(format!("{cab}: {name} 的 UTF 标志位与字段不一致"));
        }
        for folder in &scan.folders {
            if folder.supported != *supported {
                diffs.push(format!(
                    "{cab}: typeCompress={:#06x} supported={}，期望 supported={supported}",
                    folder.type_compress, folder.supported
                ));
            }
        }
    }
    let cab_count: usize = seen.len();
    assert!(cab_count >= 2, "至少要有一份能解的和一份不能解的");
    // LZX 那份从 M6-9 起是**支持**的（解码器在 r6-lzx）；清单与解压验收在那边与引擎测试里。
    let lzx = scan_of("lzx.cab");
    assert!(
        !lzx.has_unsupported,
        "LZX 现在是支持的压缩类型，不该再记成不支持"
    );
    assert!(lzx.folders.iter().all(|f| f.supported));
    assert!(
        !lzx.files.is_empty(),
        "清单必须列出来（与压缩是否支持无关）"
    );
    let mszip = scan_of("mszip.cab");
    assert!(!mszip.has_unsupported, "MSZIP 那份不该有不支持记账");
    assert!(mszip.folders.iter().all(|f| f.supported));
    let none = scan_of("none.cab");
    assert!(!none.has_unsupported, "type 0（原样存储）不该再记不支持");
    assert!(none.folders.iter().all(|f| f.supported));
    assert!(!none.files.is_empty());
    assert!(diffs.is_empty(), "与外部权威不一致：\n{}", diffs.join("\n"));
}

/// Quantum 与 LZX 的窗口字段在同一位置（高字节），只判高字节会把 Quantum 送进
/// LZX 解码器。低字节必须一起看：2=Quantum、3=LZX。
#[test]
fn quantum_is_not_mistaken_for_lzx() {
    let path = fixture_dir().join("lzx.cab");
    let mut bytes = std::fs::read(&path).unwrap();
    let at = 0x24 + 6;
    let tcomp = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    assert_eq!(tcomp & 0xFF, 3, "夹具应是 LZX（实际 {tcomp:#06x}）");
    // 高字节不动（窗口位），只把低字节改成 Quantum 的 2
    bytes[at] = 2;
    let scan = cab_scan(&bytes);
    assert_eq!(scan.folders.len(), 1);
    assert_eq!(scan.folders[0].type_compress, (tcomp & 0xFF00) | 2);
    assert!(!scan.folders[0].supported, "Quantum 不得被当成 LZX 支持");
    assert!(scan.has_unsupported);
}

/// 空成员与 `..` 逃逸都必须存在：**makecab 只写 basename**（实测事实，见生成器注释），
/// 所以带路径的名字没有外部 fixture —— 这里对真实包做**等长原地改名**
/// （`payload.ini` → `..\..\a.ini`，两者都是 11 字节，不移动任何后续条目），
/// 模拟"包里就存了逃逸路径"的敌意包。
#[test]
fn empty_member_survives_and_mutated_name_is_flagged_as_traversal() {
    let path = fixture_dir().join("mszip.cab");
    let mut bytes = std::fs::read(&path).unwrap();
    let scan = cab_scan(&bytes);
    let empty = scan
        .files
        .iter()
        .find(|f| f.name == "empty.dat")
        .expect("0 字节成员不能消失");
    assert_eq!(empty.size, 0);

    // payload.ini -> ..\..\a.ini 同为 11 字节；字节级原地替换，不移动任何后续条目
    let hit = find_name(&bytes, b"payload.ini").expect("fixture 里应有 payload.ini 这个名字");
    bytes[hit..hit + 11].copy_from_slice(b"..\\..\\a.ini");
    let after = cab_scan(&bytes);
    let f = after
        .files
        .iter()
        .find(|f| f.name.contains(".."))
        .unwrap_or_else(|| {
            panic!(
                "改名后没读到 .. 成员：{:?}",
                after.files.iter().map(|x| &x.name).collect::<Vec<_>>()
            )
        });
    assert!(
        f.path_traversal,
        "CAB 成员名带 .. 必须判成逃逸（与 zip-slip 同一道门）"
    );
}

fn find_name(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}

/// 敌意输入：截断与逐字节翻转都不能 panic，也不能"看起来是合法空包"。
#[test]
fn hostile_cabs_never_panic() {
    let path = fixture_dir().join("mszip.cab");
    let full = std::fs::read(&path).unwrap();
    for n in (0..full.len()).step_by(97) {
        let s = cab_scan(&full[..n]);
        // 截断必须被记下来，或者结构被判非法 —— 二者必居其一，不许"静默空清单"
        if s.files.is_empty() {
            assert!(
                s.truncated || s.malformed.is_some(),
                "截断到 {n} 字节却给出空清单且没有任何记账"
            );
        }
    }
    let mut state = 0x243f_6a88u32;
    for i in 0..1500 {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let mut v = full.clone();
        for _ in 0..1 + (i % 8) {
            let p = (state.rotate_left(i % 31) as usize) % v.len();
            v[p] ^= 1 << (i % 8) as u8;
        }
        let _ = cab_scan(&v);
    }
}
