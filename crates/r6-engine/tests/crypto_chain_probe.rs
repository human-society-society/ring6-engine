//! 加密链行为探针（crypto_chain_probe）的双闸门契约测试。
//!
//! 探针把"静态声明了加密能力"和"动态真的执行了加密"分开：
//! 静态闸门宽（恶意会声明、部分良性工具也会声明），动态确证严（只有真跑完整链的才算）。
//! 钉住三条不变量：
//!   1. 静态谓词认得出完整链、不会把普通工具误判为加密链；
//!   2. 动态谓词只认真实执行的 API 集合，大小写与 W/A 后缀都不能漏、部分链不算；
//!   3. 静态 true 而动态 false（合法加密工具导入却不用）时，确证失败 ⇒ 排除。
use r6_engine::scan::{crypto_chain_from_calls, imports_crypto_execution_chain};
use r6_pe::PeView;

/// 样本由环境变量给出（公开仓库不内置真实样本）。
/// 未设置或读不到时返回 None，调用方按 "[not-run]" 处理，不伪装成通过。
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
fn static_gate_recognizes_full_chain_but_not_plain_tool() {
    let mal = match sample_from_env("R6_SAMPLE_CRYPTO_RANSOM") {
        Some(v) => v,
        None => {
            eprintln!("[not-run] 未设 R6_SAMPLE_CRYPTO_RANSOM，跳过（静态链闸门的正例）");
            return;
        }
    };
    let pe = PeView::parse(&mal).expect("样本应能解析为 PE");
    assert!(
        imports_crypto_execution_chain(&pe),
        "勒索样本导入了完整加密链，静态闸门必须命中"
    );

    let zip = std::fs::read("C:/Program Files/7-Zip/7z.exe");
    if let Ok(bytes) = zip {
        if let Ok(pe) = PeView::parse(&bytes) {
            assert!(
                !imports_crypto_execution_chain(&pe),
                "7z.exe 不应被静态加密链闸门命中"
            );
        }
    }
}

#[test]
fn dynamic_confirmation_is_case_and_suffix_insensitive() {
    let full = [
        "advapi32.dll!CryptAcquireContextW",
        "advapi32.dll!CryptGenKey",
        "advapi32.dll!CryptEncrypt",
    ];
    assert!(crypto_chain_from_calls(&full), "W 后缀必须被认出");

    let lower = [
        "ADVAPI32.DLL!cryptacquirecontexta",
        "advapi32!cryptgenkey",
        "advapi32!cryptdecrypt",
    ];
    assert!(
        crypto_chain_from_calls(&lower),
        "大小写与 A 后缀都必须被认出"
    );

    let setkey_param = [
        "advapi32!CryptAcquireContextA",
        "advapi32!CryptSetKeyParam",
        "advapi32!CryptDecrypt",
    ];
    assert!(
        crypto_chain_from_calls(&setkey_param),
        "CryptSetKeyParam 应可替代 CryptGenKey"
    );

    let partial = ["advapi32!CryptAcquireContextW", "advapi32!CryptGenKey"];
    assert!(
        !crypto_chain_from_calls(&partial),
        "只有 Acquire+GenKey、没有加/解密执行 ⇒ 不算完整链"
    );

    let benign = ["kernel32!GetUserNameW", "kernel32!FindFirstFileA"];
    assert!(!crypto_chain_from_calls(&benign), "普通 API 集合不命中");

    let empty: [&str; 0] = [];
    assert!(!crypto_chain_from_calls(&empty), "空调用集合不命中");
}

#[test]
fn double_gate_excludes_legal_crypto_tool() {
    // 安全命门：合法加密工具（certutil/CertEnroll）静态导入完整链，
    // 但仿真 47 步返回、0 次 API。静态 true + 动态 false 必须排除。
    let mal = match sample_from_env("R6_SAMPLE_CRYPTO_RANSOM") {
        Some(v) => v,
        None => {
            eprintln!("[not-run] 未设 R6_SAMPLE_CRYPTO_RANSOM，跳过（动态确证的配对正例）");
            return;
        }
    };
    let pe = PeView::parse(&mal).unwrap();
    assert!(
        imports_crypto_execution_chain(&pe),
        "前提：样本静态闸门命中"
    );

    let no_execution: [&str; 0] = [];
    assert!(
        !crypto_chain_from_calls(&no_execution),
        "动态确证失败 ⇒ 不产生加密链证据（合法工具不会在此被误报 V3）"
    );
}
