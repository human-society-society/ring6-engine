//! L3 特征向量的外部对账：同一个整数必须由**另一个实现**独立算出来。
//!
//! 为什么这一层必须有这条门：模型判决的输入是这些数字，而数字算错的失效方式是
//! "分数照样出、而且看起来很合理"。特征表一旦发布就是契约（模型按名字引用它），
//! 一个静默漂移的特征会拖走整个模型的分布，而线上表现只是"检出率低了"——
//! 那会被归因成"这批样本没见过"，永远不会归因到"我某个特征算错了"。
//!
//! 对账范围只含**文件事实**。两项不在这里：
//! - `overlay_permille`：边界规则（证书目录不算 overlay、尾部 16 字节余量）是 r6-pe 单方定的；
//! - `packer_name_hint`：词表是启发层自己的约定。
//!
//! 拿它们跟自己对账等于自证，所以宁可不声称。
//!
//! **`rich_header_present` 以前也在排除名单里，这是错的**（M3-2）：Rich 头是 Microsoft
//! 链接器写进文件里的格式事实，不是我们的约定。它被排除的这段时间里，Rust 侧那个特征
//! 恰好因为对应信号从不发射而恒为 0 —— 没进对账的特征就是这样静默坏掉的。现在它参与对账。
//!
//! 跑法：`cargo test -p r6-ml --test features_oracle -- --nocapture`（需要 Python，可用 `R6_PYTHON` 指定）

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use r6_ml::{extract, FEATURES};
use r6_pe::PeView;

/// 与 oracle 的 `features()` 里排除的两项保持一致。
/// 排除名单每少一项，跨实现核对就多盖住一个可能静默坏掉的特征 —— 加回来要有理由。
const NOT_CROSS_CHECKED: &[&str] = &["overlay_permille", "packer_name_hint"];

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

fn corpus() -> Vec<PathBuf> {
    let root = system_root();
    let mut out: Vec<PathBuf> = Vec::new();
    for rel in [
        "System32/kernel32.dll",
        "System32/ntdll.dll",
        "System32/user32.dll",
        "System32/msvcrt.dll",
        "System32/notepad.exe",
        "System32/svchost.exe",
        "System32/win32u.dll",
        "System32/ime/zh_cn/msctfui.dll",
        "System32/drivers/tcpip.sys",
        "System32/drivers/ndis.sys",
        "SysWOW64/kernel32.dll",
        "SysWOW64/user32.dll",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            out.push(p);
        }
    }
    // 再加一批目录里的散件，覆盖纯资源 DLL、驱动、.NET 等不同形态
    for dir in ["System32"] {
        let d = root.join(dir);
        if let Ok(rd) = std::fs::read_dir(&d) {
            let mut names: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            names.sort();
            for p in names.into_iter().step_by(260).take(30) {
                if p.is_file()
                    && matches!(
                        p.extension().and_then(|x| x.to_str()),
                        Some("dll") | Some("exe")
                    )
                {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn parse_line(line: &str) -> Option<(String, BTreeMap<String, i64>)> {
    let mut cols = line.split('\t');
    let path = cols.next()?.to_string();
    let mut f = BTreeMap::new();
    for c in cols {
        let (k, v) = c.split_once('=')?;
        f.insert(k.to_string(), v.parse().ok()?);
    }
    Some((path, f))
}

#[test]
fn feature_vector_matches_the_independent_python_implementation() {
    let mut files = corpus();
    // 已授权语料（仓库外）也进来：二值特征在"人人都是 1"的良性侧上两侧一致，证明力很弱 ——
    // 只有在**取值真的会变**的那一侧一致，才说明两侧算的是同一个东西。
    let mdir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join(".corpus").join("mb").join("samples"))
        .expect("workspace 根");
    let mut mal = 0usize;
    if let Ok(rd) = std::fs::read_dir(&mdir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                files.push(p);
                mal += 1;
            }
        }
    }
    if files.len() < 12 {
        panic!("真实样本不足（{}），这条门不接受静默跳过", files.len());
    }
    let tool = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("tools").join("pe_oracle.py"))
        .expect("workspace 根");
    assert!(tool.is_file(), "找不到 oracle 脚本 {}", tool.display());
    let py = std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into());
    let out = Command::new(&py)
        .arg(tool)
        .arg("--features")
        .args(files.iter())
        .output()
        .unwrap_or_else(|e| panic!("无法启动 {py}：{e}"));
    assert!(
        out.status.success(),
        "oracle 运行失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut want: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (path, f) = parse_line(line).unwrap_or_else(|| panic!("oracle 输出格式意外：{line:?}"));
        want.insert(path, f);
    }

    let mut checked = 0usize;
    let mut diffs: Vec<String> = Vec::new();
    for path in &files {
        let key = path.to_string_lossy().into_owned();
        let Some(w) = want.get(&key) else { continue };
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        let v = extract(&pe, &bytes);
        checked += 1;
        for f in FEATURES {
            if NOT_CROSS_CHECKED.contains(&f.name) {
                continue;
            }
            let Some(got) = v.get(f.name) else {
                diffs.push(format!("{key}: Rust 侧没有特征 {}", f.name));
                continue;
            };
            match w.get(f.name) {
                Some(exp) => {
                    if *exp != got as i64 {
                        diffs.push(format!(
                            "{key} 特征 {} 不符：python={exp} rust={got}",
                            f.name
                        ));
                    }
                }
                None => diffs.push(format!("{key}: oracle 没给出 {}", f.name)),
            }
        }
    }
    println!(
        "特征对账：{checked} 个真实镜像 × {} 项（其中已授权恶意样本 {mal} 件）",
        FEATURES.len() - NOT_CROSS_CHECKED.len()
    );
    // 二值特征的"两侧一致"在常量输入上几乎不构成证明：全都算出 1 也会一致。
    // 所以这里另外检查取值确实**两种都出现过**，并把分布打出来。
    for name in ["rich_header_present", "pdb_path_present"] {
        if r6_ml::index_of(name).is_none() {
            panic!("{name} 不在特征表里");
        }
        let mut zeros = 0usize;
        let mut ones = 0usize;
        for path in &files {
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            let Ok(pe) = PeView::parse(&bytes) else {
                continue;
            };
            match extract(&pe, &bytes).get(name) {
                Some(0) => zeros += 1,
                Some(_) => ones += 1,
                None => panic!("Rust 侧没给出 {name}"),
            }
        }
        println!("  {name}: 0 出现 {zeros} 次，非 0 出现 {ones} 次");
        if mal > 0 {
            assert!(
                zeros > 0 && ones > 0,
                "{name} 在两侧语料上取值恒定（0:{zeros} 非0:{ones}），一致性没有证明力"
            );
        }
    }
    assert!(checked >= 12, "覆盖太少（{checked}）");
    // 排除项必须仍然存在于契约里，否则"排除"会变成"特征表偷偷少了一项"
    for name in NOT_CROSS_CHECKED {
        assert!(
            r6_ml::index_of(name).is_some(),
            "{name} 应该仍在特征表里，只是不参与对账"
        );
    }
    assert!(diffs.is_empty(), "特征两侧不一致：\n{}", diffs.join("\n"));
}
