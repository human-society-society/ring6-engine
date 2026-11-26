//! impash 的外部对账：`tools/pe_oracle.py --impash` 是**另一份独立实现**（Python，
//! 自己解析导入表、自己按同一份口径规范化），Rust 侧必须逐字给出同样的哈希。
//!
//! 为什么不"自己算两遍"就算数：泛化特征的杀伤力在于**稳定性** —— 规范化口径差一点
//! （大小写、`.dll` 取舍、排序、分隔符、序号写法），哈希就整体漂移，而漂移是静默的：
//! 规则命中不到，看起来像"这个家族没见过"，实际上是我把键算错了。
//! 两侧独立实现 + 真实二进制集合，才把这类错按死。
//!
//! 跑法：`cargo test -p r6-pe --test impash_oracle -- --nocapture`
//! 需要 Python（可用 `R6_PYTHON` 指定解释器）。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use r6_pe::PeView;

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

/// 覆盖面要广：dll、exe、sys，以及 PE32 与 PE32+ 混合 —— 两种镜像的 thunk 位宽不同，
/// 序号标志位也不同，只测 64 位会让 32 位侧的序号解析错误溜过去。
fn corpus() -> Vec<PathBuf> {
    let root = system_root();
    let candidates = [
        "System32/kernel32.dll",
        "System32/notepad.exe",
        "System32/user32.dll",
        "System32/wintrust.dll",
        "System32/amsi.dll",
        "System32/drivers/tcpip.sys",
        "System32/drivers/dxgkrnl.sys",
        "SysWOW64/kernel32.dll",
        "SysWOW64/user32.dll",
        "SysWOW64/notepad.exe",
    ];
    candidates
        .iter()
        .map(|p| root.join(p))
        .filter(|p| p.is_file())
        .collect()
}

#[test]
fn rust_impash_matches_the_independent_python_oracle() {
    let files = corpus();
    if files.is_empty() {
        eprintln!("跳过：找不到真实 PE 语料");
        return;
    }
    let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tools")
        .join("pe_oracle.py");
    assert!(tool.is_file(), "找不到 oracle 脚本 {}", tool.display());
    let py = std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into());
    let mut cmd = Command::new(&py);
    cmd.arg(&tool).arg("--impash").args(files.iter());
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            // 只有"解释器根本不存在"才允许跳过：本机装不了 Python 不是代码的问题。
            eprintln!("跳过：无法启动 {py}（{e}）");
            return;
        }
    };
    if !out.status.success() {
        panic!(
            "oracle 运行失败（{}）：
{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut want: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() == 3 {
            want.insert(
                cols[0].to_string(),
                (cols[1].to_string(), cols[2].to_string()),
            );
        }
    }
    assert!(!want.is_empty(), "oracle 没有输出任何行");

    let mut checked = 0usize;
    let mut empty_cases = 0usize;
    let mut mismatches: Vec<String> = Vec::new();
    for path in &files {
        let key = path.to_string_lossy().into_owned();
        let Some((want_dll, want_full)) = want.get(&key) else {
            mismatches.push(format!("{key}: oracle 没有给出结果"));
            continue;
        };
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let pe = match PeView::parse(&bytes) {
            Ok(p) => p,
            Err(e) => {
                mismatches.push(format!("{key}: Rust 解析失败 {e}"));
                continue;
            }
        };
        let got_dll = pe.tables.impash_dlls();
        let got_full = pe.tables.impash_full();
        // 空导入的一侧必须是 None，而不是"空串的 MD5" —— 否则所有无导入 PE 撞在同一个锚点上
        if want_dll.is_empty() {
            empty_cases += 1;
            if got_dll.is_some() {
                mismatches.push(format!("{key}: oracle 认为无导入，Rust 却给出了哈希"));
            }
        } else if got_dll.as_deref() != Some(want_dll.as_str()) {
            mismatches.push(format!(
                "{key} dll-only 不符\n  期望 {want_dll}\n  实得 {:?}",
                got_dll
            ));
        }
        if !want_full.is_empty() && got_full.as_deref() != Some(want_full.as_str()) {
            mismatches.push(format!(
                "{key} dll\\func 不符\n  期望 {want_full}\n  实得 {:?}",
                got_full
            ));
        }
        checked += 1;
    }
    println!("impash 对账：{checked} 个真实二进制（其中无导入 {empty_cases} 个）");
    assert!(checked >= 6, "覆盖太少（{checked}）");
    assert!(
        mismatches.is_empty(),
        "impash 两侧不一致：\n{mismatches:#?}"
    );
}
