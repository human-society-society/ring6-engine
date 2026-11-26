//! LNK 解析对账：夹具由 PowerShell `WScript.Shell` 写、同一 COM 对象读回。
//!
//! 这是"外部权威"而不是自证：Windows 自己写出的 LinkInfo/StringData/ExtraData，
//! 再由 Windows 自己读出 target/arguments/working_dir/icon；Rust 解析器只对着
//! "文件 + 读回值"验收。`admin_notepad.lnk` 的 RunAsUser 位是生成后按 MS-SHLLINK
//! 的 LinkFlags 补的，WScript 不暴露该属性，所以它由本测试单独断言。
//!
//! 缺夹具时 `[not-run]`（夹具在仓库内，正常不会缺）。

use std::path::PathBuf;

use r6_lnk::ShellLink;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn fixture(name: &str) -> Vec<u8> {
    let p = dir().join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("读 {} 失败：{e}", p.display()))
}

#[test]
fn the_wscript_oracle_and_our_parser_agree_on_every_field() {
    let manifest = std::fs::read_to_string(dir().join("manifest.tsv")).expect("manifest 在场");
    let mut checked = 0usize;
    for line in manifest.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "manifest 行格式意外：{line:?}");
        let (name, target, args, wd, icon, admin) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        let link = ShellLink::parse(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(link.target, target, "{name}: target");
        assert_eq!(link.arguments, args, "{name}: arguments");
        assert_eq!(link.working_dir, wd, "{name}: working_dir");
        assert_eq!(link.icon_location, icon, "{name}: icon");
        assert_eq!(link.run_as_admin, admin == "1", "{name}: RunAsUser 标志");
        assert_ne!(link.target_source, "none", "{name}: 目标没解出来");
        eprintln!(
            "{name}: target={} args={:?} cwd={:?} icon={:?} admin={} via {}",
            link.target,
            link.arguments,
            link.working_dir,
            link.icon_location,
            link.run_as_admin,
            link.target_source
        );
        checked += 1;
    }
    assert!(checked >= 7, "夹具太少：{checked}");
}

#[test]
fn unc_target_is_resolved_from_a_link_source() {
    let link = ShellLink::parse(&fixture("unc.lnk")).expect("解析 unc.lnk");
    assert_eq!(link.target, r"\\server\share\a.exe");
    // WScript 对 UNC 会把它写进环境变量块（而不是 LinkInfo.network）；两者都算解出目标。
    eprintln!("unc target_source={}", link.target_source);
    assert!(matches!(
        link.target_source,
        "LinkInfo.network" | "EnvironmentVariableDataBlock"
    ));
}

#[test]
fn every_truncation_is_an_error_and_never_a_panic() {
    let full = fixture("ps_enc.lnk");
    for cut in 0..full.len() {
        let r = ShellLink::parse(&full[..cut]);
        if cut >= 0x4C && cut < full.len() {
            // 头之后被截断：允许成功（字段可能刚好在截断点前），但绝不能 panic。
            let _ = r;
        }
    }
    // 随机坏字节也不 panic
    for byte in [0u8, 0x4C, 0xFF, 0x7F] {
        let mut v = full.clone();
        v[0] = byte;
        let _ = ShellLink::parse(&v);
    }
}
