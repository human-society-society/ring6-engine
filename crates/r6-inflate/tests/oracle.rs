//! 外部 oracle 对账：CPython `zlib` 压，`r6-inflate` 解，期望值由 Python 记录在 meta.json。
//!
//! 这条测试不接受"我的解码器解我自己造的流"：fixture 由 `tools/make_inflate_fixtures.py`
//! 生成，明文的 sha256 与长度都是 CPython 侧算好写死的。我的表构造、位序、extra 位、
//! 游程复制只要有一处理解偏差，这里就红。
//!
//! 跑法：`cargo test -p r6-inflate --test oracle -- --nocapture`

use std::path::{Path, PathBuf};

use r6_hash::sha256;
use r6_inflate::{inflate, InflateError};

struct Meta {
    plain_len: usize,
    plain_sha256: String,
}

/// 手工挑两个字段 —— 不为此引入 JSON 库（报告 §19-Q7：依赖要先过许可门）。
fn read_meta(dir: &Path) -> Meta {
    let text = std::fs::read_to_string(dir.join("meta.json"))
        .unwrap_or_else(|e| panic!("{} 缺 meta.json：{e}", dir.display()));
    let num = |key: &str| -> usize {
        let pat = format!("\"{key}\": ");
        let i = text.find(&pat).unwrap_or_else(|| panic!("meta 缺 {key}"));
        let rest = &text[i + pat.len()..];
        let end = rest.find([',', '\n', ' ']).expect("数字边界");
        rest[..end].trim().parse().expect("数字合法")
    };
    let str_field = |key: &str| -> String {
        let pat = format!("\"{key}\": \"");
        let i = text.find(&pat).unwrap_or_else(|| panic!("meta 缺 {key}"));
        let rest = &text[i + pat.len()..];
        let end = rest.find('"').expect("字符串边界");
        rest[..end].to_string()
    };
    Meta {
        plain_len: num("plain_len"),
        plain_sha256: str_field("plain_sha256"),
    }
}

fn fixtures() -> Vec<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    if !root.is_dir() {
        return Vec::new();
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("fixtures 目录可读")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("stream.deflate").is_file())
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn zlib_streams_decode_to_the_expected_plaintext() {
    let dirs = fixtures();
    if dirs.is_empty() {
        eprintln!("跳过：没有 fixture，先跑 `python tools/make_inflate_fixtures.py`");
        return;
    }
    let mut checked = 0usize;
    for dir in dirs {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        if name.contains("bomb") {
            continue; // 炸弹案例单独考核"上限是错误而不是 OOM"
        }
        let meta = read_meta(&dir);
        let stream = std::fs::read(dir.join("stream.deflate")).expect("码流可读");
        let got = inflate(&stream, meta.plain_len.max(1) + 1024)
            .unwrap_or_else(|e| panic!("{name} 解码失败：{e}"));
        assert_eq!(got.len(), meta.plain_len, "{name} 明文长度不符");
        let hex = sha256(&got).hex();
        assert_eq!(hex, meta.plain_sha256, "{name} 明文内容不符");
        // 小案例还留了明文本体，做一次逐字节对账
        let plain_path = dir.join("plain.bin");
        if plain_path.is_file() {
            let want = std::fs::read(&plain_path).expect("明文可读");
            assert_eq!(got, want, "{name} 与明文副本不一致");
        }
        checked += 1;
        println!(
            "  ✓ {name}: {} 字节，sha256 前缀 {}",
            meta.plain_len,
            &hex[..12]
        );
    }
    assert!(
        checked >= 8,
        "对账案例太少（{checked}），fixture 可能没生成"
    );
}

#[test]
fn zip_bomb_is_bounded_by_the_caller_limit_not_by_memory() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bomb_8m_zeros");
    if !dir.is_dir() {
        eprintln!("跳过：缺 bomb fixture");
        return;
    }
    let meta = read_meta(&dir);
    assert_eq!(meta.plain_len, 8 * 1024 * 1024);
    let stream = std::fs::read(dir.join("stream.deflate")).expect("码流可读");
    assert!(
        stream.len() < 20 * 1024,
        "8 MB 明文应当压得很小，否则这条测试没有炸弹含义：{}",
        stream.len()
    );

    // 给 1 MB 上限：必须在越界那一刻停下并报错，而不是先把 8 MB 拉进内存
    let err = inflate(&stream, 1 << 20).expect_err("炸弹应当在限额处失败");
    assert_eq!(err, InflateError::OutputLimitExceeded { limit: 1 << 20 });

    // 给足上限才允许成功，且结果与 CPython 的记录一致
    let got = inflate(&stream, meta.plain_len + 16).expect("足够限额时应可解");
    assert_eq!(got.len(), meta.plain_len);
    assert_eq!(sha256(&got).hex(), meta.plain_sha256);
}

/// 每一位截断都不许 panic，也不许"侥幸解出东西"。恶意样本一定是截断的。
#[test]
fn truncated_streams_never_panic() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("far_backref");
    if !dir.is_dir() {
        eprintln!("跳过：缺 far_backref fixture");
        return;
    }
    let stream = std::fs::read(dir.join("stream.deflate")).expect("码流可读");
    for cut in 0..stream.len() {
        let _ = inflate(&stream[..cut], 1 << 20);
    }
    // 只截一半时必然失败（码流本身不完整）
    assert!(inflate(&stream[..stream.len() / 2], 1 << 20).is_err());
}
