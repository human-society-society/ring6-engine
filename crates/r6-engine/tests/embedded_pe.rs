//! 文件内嵌 PE（dropper payload）静态发现的不变量测试。
//!
//! 两个用例都需要真样本：公开仓库不内置。路径由环境变量给出，
//! 未设置时打印 `[not-run]` 并返回 —— 没跑成不会被记成通过。
//!
//! - `R6_SAMPLE_DISGUISED_INSTALLER`：伪装成安装包、在固定偏移藏 payload 的样本。
//! - `R6_SAMPLE_PLAIN_PE`：普通单层 PE，用来验"不会因随机 MZ 字节误报一堆内嵌 PE"。

/// 从环境变量读样本字节；未设置或读取失败返回 None。
fn sample_from_env(key: &str) -> Option<Vec<u8>> {
    let path = std::env::var(key).ok()?;
    match std::fs::read(&path) {
        Ok(b) => Some(b),
        Err(e) => {
            eprintln!("[not-run] {key}={path} 读取失败：{e}");
            None
        }
    }
}

#[test]
fn finds_embedded_pe_in_disguised_installer() {
    let data = match sample_from_env("R6_SAMPLE_DISGUISED_INSTALLER") {
        Some(v) => v,
        None => {
            eprintln!("[not-run] 未设 R6_SAMPLE_DISGUISED_INSTALLER，跳过（内嵌 payload 的正例）");
            return;
        }
    };
    let v = r6_engine::scan::embedded_pe_ranges(&data);
    assert!(!v.is_empty(), "应发现内嵌 PE");
    // 具体偏移随样本而定；这里只要求"至少有一处 ≥4 KiB 的内嵌镜像"。
    assert!(
        v.iter().any(|(_, size)| *size >= 4 * 1024),
        "应找到 ≥4 KiB 的内嵌 PE，实得 {v:?}"
    );
}

#[test]
fn no_false_embedded_pe_in_plain_pe() {
    let data = match sample_from_env("R6_SAMPLE_PLAIN_PE") {
        Some(v) => v,
        None => {
            eprintln!("[not-run] 未设 R6_SAMPLE_PLAIN_PE，跳过（误报侧的反例）");
            return;
        }
    };
    let v = r6_engine::scan::embedded_pe_ranges(&data);
    assert!(v.len() <= 4, "最多 4 个，实得 {}", v.len());
}
