//! 与独立 Python oracle 的逐字段对账。
//!
//! oracle 是 `tools/pe_oracle.py`：不用 pefile、不复用本项目任何代码的独立实现。
//! 两边同时犯同一个错的概率，远低于"我用我自己的测试验我自己的实现"。
//! 本文件同时以 `#[path]` 编入库测试二进制（本机策略会拦截新建的集成测试产物）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use r6_pe::PeView;

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

const SAMPLES: &[&str] = &[
    "System32/kernel32.dll",
    "System32/user32.dll",
    "System32/ntdll.dll",
    "System32/gdi32.dll",
    "System32/gdi32full.dll",
    "System32/wintypes.dll",
    "System32/msimg32.dll",
    "System32/dwrite.dll",
    "System32/win32u.dll",
    "System32/drivers/afd.sys",
    "System32/drivers/clfapi.dll",
    "System32/drivers/ksecdd.sys",
    "System32/drivers/ndis.sys",
    "SysWOW64/kernel32.dll",
];

#[test]
fn cross_validates_against_independent_python_oracle() {
    let root = system_root();
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .expect("workspace 根");
    let oracle = workspace.join("tools").join("pe_oracle.py");
    assert!(oracle.is_file(), "找不到 {}", oracle.display());

    let files: Vec<PathBuf> = SAMPLES
        .iter()
        .map(|p| root.join(p))
        .filter(|p| p.is_file())
        .collect();
    assert!(
        files.len() >= 8,
        "可交叉验证的真实样本不足：{}",
        files.len()
    );

    let py = std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into());
    let mut cmd = Command::new(&py);
    cmd.arg(&oracle).arg("--kv");
    for f in &files {
        cmd.arg(f);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("无法运行 oracle（{py}）：{e}；设 R6_PYTHON 指向可用解释器"));
    assert!(
        out.status.success(),
        "oracle 非 0 退出：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();

    // 解析 PATH=... / k=v / END= 的扁平块
    let mut blocks: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut path: Option<String> = None;
    let mut kv: HashMap<String, String> = HashMap::new();
    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix("PATH=") {
            path = Some(p.to_string());
            kv = HashMap::new();
        } else if line == "END=" {
            if let Some(p) = path.take() {
                blocks.push((p, std::mem::take(&mut kv)));
            }
        } else if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    assert_eq!(blocks.len(), files.len(), "oracle 块数与样本数不符");

    let mut diffs: Vec<String> = Vec::new();
    let mut compared = 0usize;
    for (path_str, kv) in &blocks {
        let p = Path::new(path_str);
        let Ok(bytes) = std::fs::read(p) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        compared += 1;
        let label = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_str.clone());
        let i = &pe.info;

        let mut cmp = |field: String, mine: String| {
            if let Some(t) = kv.get(&field) {
                if *t != mine {
                    diffs.push(format!("{label}: {field} 我={mine} oracle={t}"));
                }
            } else if !field.starts_with("sec[")
                && !field.starts_with("dir[")
                && !field.starts_with("imp[")
            {
                diffs.push(format!("{label}: oracle 缺少字段 {field}"));
            }
        };

        cmp("machine".into(), i.machine.to_string());
        cmp(
            "pe32plus".into(),
            (if i.pe32plus { 1 } else { 0 }).to_string(),
        );
        cmp("image_base".into(), i.image_base.to_string());
        cmp(
            "entry_point_rva".into(),
            i.address_of_entry_point.to_string(),
        );
        cmp("size_of_image".into(), i.size_of_image.to_string());
        cmp("size_of_headers".into(), i.size_of_headers.to_string());
        cmp("section_alignment".into(), i.section_alignment.to_string());
        cmp("file_alignment".into(), i.file_alignment.to_string());
        cmp("checksum_declared".into(), i.checksum.to_string());
        cmp("subsystem".into(), i.subsystem.to_string());
        cmp("timestamp".into(), i.timestamp.to_string());
        cmp("characteristics".into(), i.characteristics.to_string());
        cmp(
            "dll_characteristics".into(),
            i.dll_characteristics.to_string(),
        );
        // 我的校验和实现也必须与 oracle 一致（两侧独立算出同一值才算数）
        cmp(
            "checksum_computed".into(),
            r6_pe::analyze::checksum(&bytes)
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );

        cmp("sec_count".into(), pe.sections.len().to_string());
        for (idx, s) in pe.sections.iter().enumerate() {
            cmp(format!("sec.{idx}.name"), s.name_str());
            cmp(format!("sec.{idx}.va"), s.virtual_address.to_string());
            cmp(format!("sec.{idx}.vsz"), s.virtual_size.to_string());
            cmp(format!("sec.{idx}.raw"), s.raw_pointer.to_string());
            cmp(format!("sec.{idx}.rsz"), s.raw_size.to_string());
            cmp(format!("sec.{idx}.chars"), s.characteristics.to_string());
        }

        for idx in 0..16 {
            let d = pe.dir(idx);
            cmp(format!("dir.{idx}.rva"), d.rva.to_string());
            cmp(format!("dir.{idx}.size"), d.size.to_string());
        }

        cmp("imp_count".into(), pe.tables.imports.len().to_string());
        for (idx, im) in pe.tables.imports.iter().enumerate() {
            cmp(format!("imp.{idx}.dll"), im.dll_str());
            cmp(format!("imp.{idx}.nfuncs"), im.functions.len().to_string());
            cmp(
                format!("imp.{idx}.funcs"),
                im.functions
                    .iter()
                    .map(|f| f.display())
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }

        // oracle 在有导出表时输出 exports.name/... 而无 exports= 键；无导出表时输出 exports=none
        if let Some(e) = pe.tables.exports.as_ref() {
            cmp(
                "exports.name".into(),
                e.name
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_default(),
            );
            cmp("exports.base".into(), e.ordinal_base.to_string());
            cmp(
                "exports.num_functions".into(),
                e.number_of_functions.to_string(),
            );
            cmp("exports.num_names".into(), e.number_of_names.to_string());
            cmp("exports.forwarded".into(), e.forwarded.to_string());
        } else {
            cmp("exports".into(), "none".to_string());
        }

        cmp("pdb".into(), pe.tables.first_pdb_path().unwrap_or_default());
        cmp(
            "tls_callbacks".into(),
            pe.tables
                .tls
                .map(|t| t.callback_count.to_string())
                .unwrap_or_else(|| "0".into()),
        );
        cmp(
            "guard_flags".into(),
            pe.tables
                .load_config
                .map(|l| l.guard_flags.to_string())
                .unwrap_or_else(|| "0".into()),
        );
        cmp(
            "loadcfg_size".into(),
            pe.tables
                .load_config
                .map(|l| l.size.to_string())
                .unwrap_or_else(|| "0".into()),
        );
        cmp(
            "cert_signed".into(),
            (if pe.tables.has_signer() { 1 } else { 0 }).to_string(),
        );
        cmp(
            "clr".into(),
            match pe.tables.dotnet {
                None => "0".to_string(),
                Some(d) if d.metadata_signature_ok => "1".to_string(),
                Some(_) => "2".to_string(),
            }
            .to_string(),
        );
    }
    assert!(compared >= 8, "实际对账的样本太少：{compared}");
    if !diffs.is_empty() {
        let head = diffs
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ");
        panic!("与独立 oracle 有 {} 处不一致：\n  {}", diffs.len(), head);
    }
}
