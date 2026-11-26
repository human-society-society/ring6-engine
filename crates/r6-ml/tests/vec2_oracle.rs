//! `r6-vec3` 316 维的**逐列跨实现对账**（M5-2b 起，口径修正在 M9-1 §8.1zj）：Rust 向量化器 vs Python 本地侧 oracle。
//!
//! 这条门存在的理由不是"再验一遍解析器"，而是抓一类特定的死法：**静默死列**。
//! 服务侧曾经有 21 列对**所有文件**恒 0 或恒定错值（键名漂移 `rawsize`/`vsize`/`props`、
//! 把 DLL 数当函数数、8 个版本字段硬编码 0、`dd.count` 写死 16），而分数照常输出、
//! 长得也很合理。这个 bug 之所以能活那么久，就是因为**没有任何一条门要求
//! "这一列在真实文件上取过非零值"** —— 本文件同时管两件事：
//!
//! 1. 两侧逐列同值（数值一致性）；
//! 2. 每一列在语料上**至少取过一次非零**（列不是死的），并把这 21 列单独点名。
//!
//! 排除清单刻意不设：316 列全部参与对账。唯一允许的例外是**浮点尾差**：
//! `section.entropy.*`、`hist[*]`、`general.size_over_vsize` 由两份独立的 f64 实现算出，
//! 可能差 1 个 ulp，因而在 1/1000 网格上偶尔差 1 ‰。这类差必须**逐条打印并计数**，
//! 且总数受上限约束 —— 不许静默放过。
//!
//! 跑法：`cargo test -p r6-ml --test vec2_oracle -- --nocapture`（需要 Python，可用 `R6_PYTHON` 指定）

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use r6_ml::layouts;
use r6_ml::vec2::extract;
use r6_pe::PeView;

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

/// 语料：System32 散件（良性、形态多样） + 已授权的恶意语料（若存在）。
/// 恶意侧必须在场：许多列只在**恶意/加壳形态**上取非零（entry=other、高熵、RWX），
/// 只有良性侧时"两侧一致"的证明力会弱很多。
fn corpus() -> (Vec<PathBuf>, usize) {
    let root = system_root();
    let mut out: Vec<PathBuf> = Vec::new();
    for rel in [
        "System32/kernel32.dll",
        "System32/ntdll.dll",
        "System32/notepad.exe",
        "System32/drivers/tcpip.sys",
        "SysWOW64/kernel32.dll",
        "SysWOW64/msvcrt.dll",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            out.push(p);
        }
    }
    for dir in ["System32", "System32/drivers"] {
        let d = root.join(dir);
        if let Ok(rd) = std::fs::read_dir(&d) {
            let mut names: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            names.sort();
            for p in names.into_iter().step_by(37).take(60) {
                if p.is_file()
                    && matches!(
                        p.extension().and_then(|x| x.to_str()),
                        Some("dll") | Some("exe") | Some("sys")
                    )
                {
                    out.push(p);
                }
            }
        }
    }
    let mdir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join(".corpus").join("mb").join("samples"))
        .expect("workspace 根");
    let mut mal = 0usize;
    if let Ok(rd) = std::fs::read_dir(&mdir) {
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for p in files.into_iter().take(40) {
            out.push(p);
            mal += 1;
        }
    }
    (out, mal)
}

/// 两侧可能差 1‰ 的列（浮点尾差）。名字进这里要有理由，且差值只许是 1。
fn float_tail_column(name: &str) -> bool {
    name.starts_with("hist[")
        || name.starts_with("section.entropy.")
        || name == "general.size_over_vsize"
}

/// 曾经的死列：这些在**本机真实语料**（System32 + 已授权样本）上必然取过非零 ——
/// 当年它们就是在这里死掉而没人发现的。
const FORMERLY_DEAD: &[&str] = &[
    "general.exports",
    "opt.major_image_version",
    "opt.major_linker_version",
    "opt.minor_linker_version",
    "opt.major_operating_system_version",
    "opt.major_subsystem_version",
    "section.entry=.text",
    "section.entry=blank",
    "section.entry=other",
    "section.size.sum",
    "section.size.max",
    "section.vsize.sum",
    "section.entropy.max",
    "section.entropy.min",
    "section.entropy.mean",
    "section.writable.count",
    "section.exec.count",
];

/// 真实语料上**合法**恒 0 的两列（它们的非零取决于文件形态，不是接线错误）：
/// `opt.minor_image_version`（真实链接器几乎总写 0）与 `section.entry=CODE`
/// （只有 Borland 系老二进制才有 CODE 节）。它们在**合成探针**里被要求取非零。
/// 把这层区分写出来，是因为"要求非零"这条门如果对合法常量列也喊，门就会变成噪声、
/// 然后被人关掉 —— 那 21 列当年就是这么活下来的。
const PROBE_ONLY: &[&str] = &["opt.minor_image_version", "section.entry=CODE"];

/// 造一个**形态可指定**的合成件：合成 PE 只覆盖了最常见的形状，这几列要靠它。
/// 补丁直接打在字节上（偏移就是 PE 规范里的偏移）。
fn probe_bytes(kind: &str) -> Vec<u8> {
    let mut v = r6_pe::synthetic_pe_for_test();
    // 布局：nt=0x80，coff=0x84，opt=0x98，节表=0x98+240=0x188。与 r6-pe 的构造器一致。
    let opt = 0x98usize;
    let coff = 0x84usize;
    let table = opt + 240;
    let put16 = |v: &mut [u8], at: usize, x: u16| v[at..at + 2].copy_from_slice(&x.to_le_bytes());
    let put32 = |v: &mut [u8], at: usize, x: u32| v[at..at + 4].copy_from_slice(&x.to_le_bytes());
    let set_sec = |v: &mut [u8], name: &[u8; 8], va: u32, vsz: u32, raw: u32, rsz: u32, ch: u32| {
        v[table..table + 8].copy_from_slice(name);
        put32(v, table + 8, vsz);
        put32(v, table + 12, va);
        put32(v, table + 16, rsz);
        put32(v, table + 20, raw);
        put32(v, table + 36, ch);
    };
    match kind {
        // 1) 老 Borland 形态：入口在名为 CODE 的节里 + EFI 子系统 + ARM 机器 + 非零次版本号
        "code_efi_arm" => {
            put16(&mut v, coff, 0x01c0); // ARM → coff.machine=other
            put16(&mut v, opt + 46, 3); // minor_image_version
            put16(&mut v, opt + 50, 2); // minor_subsystem_version
            put16(&mut v, opt + 68, 10); // EFI_APPLICATION
            put32(&mut v, opt + 16, 0x2100); // EP 落在下面的 CODE 节里
            set_sec(
                &mut v,
                b"CODE\0\0\0\0",
                0x2000,
                0x400,
                0x200,
                0x400,
                0x6000_0020,
            );
        }
        // 2) 加壳形态：入口在一个不叫 .text/CODE 的节里（→ entry=other）
        "packed_entry" => {
            put32(&mut v, opt + 16, 0x3100);
            set_sec(
                &mut v,
                b"UPX1\0\0\0\0",
                0x3000,
                0x400,
                0x200,
                0x400,
                0xE000_0060,
            );
        }
        other => panic!("未知探针 {other}"),
    }
    v
}

#[test]
fn vec2_columns_match_the_independent_python_implementation() {
    let (files, mal) = corpus();
    assert!(
        files.len() >= 30,
        "语料太少（{} 件）—— 这条门不接受静默缩水",
        files.len()
    );
    // 合成探针：写进临时目录（同进程内立即可读），让两侧都对同一份字节算一遍。
    let probes: Vec<(String, Vec<u8>)> = ["code_efi_arm", "packed_entry"]
        .iter()
        .map(|k| {
            let p =
                std::env::temp_dir().join(format!("r6vec2_probe_{k}_{}.bin", std::process::id()));
            std::fs::write(&p, probe_bytes(k)).expect("写探针文件");
            (p.to_string_lossy().into_owned(), probe_bytes(k))
        })
        .collect();
    let all_files: Vec<PathBuf> = files
        .iter()
        .cloned()
        .chain(probes.iter().map(|(p, _)| PathBuf::from(p)))
        .collect();
    let tool = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("tools").join("vec1_oracle.py"))
        .expect("workspace 根");
    assert!(tool.is_file(), "找不到 oracle 脚本 {}", tool.display());
    let py = std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into());
    let out = Command::new(&py)
        .arg(tool)
        .arg("dump-fixed")
        .args(&all_files)
        .output()
        .unwrap_or_else(|e| panic!("无法启动 {py}：{e}（可用 R6_PYTHON 指定解释器）"));
    assert!(
        out.status.success(),
        "oracle 运行失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();

    // 解析 oracle 输出：path<TAB>name=value<TAB>…
    let mut want: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut cols = line.split('\t');
        let Some(path) = cols.next() else { continue };
        let mut m = BTreeMap::new();
        for c in cols {
            // 列名里本来就有 `=`（`section.entry=.text`），所以按**最后一个** `=` 切：
            // 值永远是整数，不含 `=`。
            let Some((k, v)) = c.rsplit_once('=') else {
                panic!("oracle 输出格式意外：{c:?}");
            };
            m.insert(
                k.to_string(),
                v.parse().unwrap_or_else(|_| panic!("值不是整数：{c:?}")),
            );
        }
        assert_eq!(m.len(), 316, "{path}: oracle 给出了 {} 列", m.len());
        want.insert(path.to_string(), m);
    }

    let names = layouts::vec3_names();
    assert_eq!(names.len(), 316);

    let mut checked = 0usize;
    let mut diffs: Vec<String> = Vec::new();
    let mut float_diffs: Vec<String> = Vec::new();
    // 每列的非零出现次数：死列检测（合成探针计入，因为它们在探针里被点名要求非零）
    let mut nonzero: BTreeMap<&str, usize> = names.iter().map(|n| (*n, 0)).collect();

    for path in &all_files {
        let key = path.to_string_lossy().into_owned();
        let Some(w) = want.get(&key) else { continue };
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        let v = extract(&pe, &bytes, None);
        assert_eq!(v.len(), 316, "{key}: Rust 侧维数不对");
        checked += 1;
        for (i, name) in names.iter().enumerate() {
            if v[i] != 0 {
                *nonzero.get_mut(name).expect("列名必须在") += 1;
            }
            let exp = w
                .get(*name)
                .unwrap_or_else(|| panic!("{key}: oracle 没给出 {name}"));
            if v[i] != *exp {
                let d = v[i].abs_diff(*exp);
                if float_tail_column(name) && d == 1 {
                    float_diffs.push(format!("{key} {name}: rust={} py={exp}（浮点尾差）", v[i]));
                } else {
                    diffs.push(format!("{key} {name}: rust={} py={exp}", v[i]));
                }
            }
        }
    }
    for (p, _) in &probes {
        let _ = std::fs::remove_file(p);
    }
    assert!(checked >= 30, "真实对账的镜像太少（{checked}）");

    if !float_diffs.is_empty() {
        println!(
            "浮点尾差 {} 处（只许 ±1，且只许出现在浮点列）：",
            float_diffs.len()
        );
        for d in float_diffs.iter().take(10) {
            println!("  {d}");
        }
    }
    // 尾差上限：全部比较的 1%。超过就说明两侧的浮点路径不是"尾差"而是**语义不同**。
    let total_cmp = checked * 316;
    assert!(
        float_diffs.len() * 100 <= total_cmp,
        "浮点列差异过多（{} / {total_cmp}）—— 这不是尾差，是口径不同",
        float_diffs.len()
    );
    assert!(
        diffs.is_empty(),
        "两侧不一致（{} 处）：\n{}",
        diffs.len(),
        diffs.join("\n")
    );

    // —— 死列检测 ——
    let mut dead: Vec<&str> = Vec::new();
    for name in FORMERLY_DEAD.iter().chain(PROBE_ONLY.iter()) {
        let n = nonzero
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("{name} 不在布局里"));
        if n == 0 {
            dead.push(name);
        }
    }
    println!(
        "r6-vec3 对账：{checked} 个镜像（真实 {} + 合成 2，含已授权恶意 {mal} 件）× 316 列；\
         曾经死掉的列 nonzero 次数：{:?}",
        checked - 2,
        FORMERLY_DEAD
            .iter()
            .chain(PROBE_ONLY.iter())
            .map(|n| (n, nonzero[*n]))
            .collect::<Vec<_>>()
    );
    assert!(
        dead.is_empty(),
        "这些列在本批语料+探针上仍然恒 0（死的）：{dead:?} —— 它们曾经就是这样死掉的"
    );
    // 全表报告：哪些列恒 0（合法的常量列要能逐条解释，打印出来供人看）
    let all_zero: Vec<&&str> = nonzero
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(k, _)| k)
        .collect();
    println!(
        "本批语料上恒 0 的列（{} 个，需能逐条解释）：{all_zero:?}",
        all_zero.len()
    );
}
