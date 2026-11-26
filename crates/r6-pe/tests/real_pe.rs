//! 真实 PE 对账测试：解析本机 Windows 自带的镜像，并与结构事实做一致性断言。
//!
//! 为什么必须有这一层：单元测试里用的是我自己造的合成镜像，它只能证明"代码符合我对 PE 的理解"，
//! 证明不了"我对 PE 的理解符合现实"。真二进制会暴露校验和算法、节对齐、目录索引这类抄错就错的地方。
//!
//! 跑法：`cargo test -p r6-pe --test real_pe`
//! 详细输出：`cargo test -p r6-pe --test real_pe -- --nocapture`

use std::path::{Path, PathBuf};

use r6_pe::{dir, PeView, SignalCode};

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

/// 收集待检样本：固定的几个已知文件 + 若干目录里的前 N 个 PE。
fn corpus() -> Vec<PathBuf> {
    let root = system_root();
    let mut files: Vec<PathBuf> = [
        "System32/kernel32.dll",
        "System32/notepad.exe",
        "System32/user32.dll",
        "System32/drivers/tcpip.sys",
        "System32/drivers/dxgkrnl.sys",
        "System32/win32u.dll",
        "System32/svchost.exe",
        "SysWOW64/kernel32.dll",
    ]
    .iter()
    .map(|p| root.join(p))
    .filter(|p| p.is_file())
    .collect();

    for sub in ["System32", "System32/drivers"] {
        let dir = root.join(sub);
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut picked = 0usize;
            for entry in rd.flatten() {
                if picked >= 40 {
                    break;
                }
                let path = entry.path();
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !matches!(ext.as_str(), "dll" | "exe" | "sys" | "ocx" | "cpl") {
                    continue;
                }
                if path
                    .metadata()
                    .map(|m| m.len() > 40 * 1024 * 1024)
                    .unwrap_or(true)
                {
                    continue;
                }
                files.push(path);
                picked += 1;
            }
        }
    }
    files
}

fn is_pe_on_disk(path: &Path) -> bool {
    matches!(std::fs::read(path), Ok(b) if b.len() >= 2 && b[0] == b'M' && b[1] == b'Z')
}

#[test]
fn real_windows_binaries_parse_and_agree_with_structure() {
    let files = corpus();
    assert!(
        files.len() >= 8,
        "本机系统文件太少，无法做真实对账：{}",
        files.len()
    );

    let mut checked = 0usize;
    let mut max_score = 0u16;
    let mut worst = String::new();
    let mut max_worst_signals: Vec<String> = Vec::new();
    let mut details = String::new();
    for path in &files {
        if !is_pe_on_disk(path) {
            continue; // 非 PE（部分系统文件是 MUI/资源格式），交回 L0 定类型
        }
        let bytes = std::fs::read(path).expect("可读");
        let pe = PeView::parse(&bytes)
            .unwrap_or_else(|e| panic!("真实系统镜像解析失败 {}：{e}", path.display()));
        checked += 1;

        // —— 与"必须是真 PE"这一事实对应的断言 ——
        assert!(!pe.sections.is_empty(), "{} 解析不出任何节", path.display());
        assert!(
            pe.info.characteristics & r6_pe::characteristics::EXECUTABLE_IMAGE != 0,
            "{} 缺 EXECUTABLE_IMAGE 属性",
            path.display()
        );
        assert!(pe.info.machine != 0, "{} machine 为 0", path.display());
        assert!(
            pe.entry_point_offset().is_some(),
            "{} 入口点 RVA {:#x} 无法映射，说明 RVA 映射或节表有错",
            path.display(),
            pe.info.address_of_entry_point
        );
        assert!(
            pe.info.file_alignment.is_power_of_two() && pe.info.file_alignment >= 0x100,
            "{} 文件对齐 {:#x} 非法",
            path.display(),
            pe.info.file_alignment
        );
        assert!(
            pe.info.section_alignment.is_power_of_two(),
            "{} 节对齐 {:#x} 非法",
            path.display(),
            pe.info.section_alignment
        );
        // SizeOfImage 必须至少覆盖最后一个节的末尾（按节对齐向上取整）
        if let Some(last) = pe
            .sections
            .iter()
            .filter(|s| s.virtual_size > 0)
            .max_by_key(|s| s.virtual_address)
        {
            let need = last.virtual_address as usize + last.virtual_size as usize;
            assert!(
                pe.info.size_of_image as usize + (pe.info.section_alignment as usize) >= need,
                "{} SizeOfImage {:#x} 小于末节范围 {need:#x}",
                path.display(),
                pe.info.size_of_image
            );
        }
        // 目录索引不得越界，且 import/resource/reloc 至少要有一个可解析地址
        for idx in 0..dir::CERTIFICATE {
            let d = pe.dir(idx);
            if d.rva != 0 {
                assert!(
                    d.rva < pe.info.size_of_image || pe.rva_to_offset(d.rva).is_some(),
                    "{} 目录 {idx} 的 RVA {:#x} 既不在镜像内也无法映射",
                    path.display(),
                    d.rva
                );
            }
        }
        // 致命结构信号绝不应出现在微软自家二进制上
        for code in [
            SignalCode::PeSignatureBad,
            SignalCode::OptionalMagicUnknown,
            SignalCode::SectionTableBeyondEof,
            SignalCode::TooManySections,
            SignalCode::FileAlignmentInvalid,
            SignalCode::SectionAlignmentInvalid,
            SignalCode::SizeOfImageAbsurd,
            SignalCode::EntryPointOutsideSections,
            SignalCode::SectionRawBeyondEof,
            SignalCode::SectionRawOverlap,
        ] {
            assert!(
                !pe.contains_signal(code),
                "{} 出现不该有的致命信号 {}",
                path.display(),
                code.as_str()
            );
        }

        // 校验和：微软自家二进制一定带合法校验和 —— 这是对 checksum() 实现最强的外部检验
        if pe.info.checksum != 0 {
            if let Some(actual) = r6_pe::analyze::checksum(&bytes) {
                assert_eq!(
                    actual,
                    pe.info.checksum,
                    "{} 校验和算错：我们 {actual:#010x}，镜像里 {:#010x}",
                    path.display(),
                    pe.info.checksum
                );
            }
        }
        details.push_str(&format!(
            "  {:<28} {} secs={:<3} entry={:#08x} imgsize={:#08x} score={}/1000 signals={}\n",
            path.file_name().unwrap_or_default().to_string_lossy(),
            if pe.info.pe32plus { "PE32+" } else { "PE32 " },
            pe.sections.len(),
            pe.info.address_of_entry_point,
            pe.info.size_of_image,
            pe.heuristic_score().value(),
            pe.signals
                .iter()
                .map(|s| s.code.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
        let sc = pe.heuristic_score().value();
        if sc > max_score {
            max_score = sc;
            max_worst_signals = pe
                .signals
                .iter()
                .map(|s| s.code.as_str().to_string())
                .collect();
            worst = format!(
                "{} → {}/1000 [{}]",
                path.file_name().unwrap_or_default().to_string_lossy(),
                sc,
                pe.signals
                    .iter()
                    .map(|s| s.code.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }
    assert!(checked >= 8, "实际解析的真实镜像太少：{checked}");
    // —— 误报门禁（2026-11-15 按非线性尺度重述）——
    // 打分从"线性加权和"换成"对数几率 + sigmoid"后，绝对分值不再与旧表可比：
    // 一个真实的高熵节现在就能拿 ~576（旧线性表只有 75）。所以这条门禁断言的不再是
    // "分数必须 <100"，而是它的真实意图：**高分只能由真实事实造成，不得由解析错判造成**。
    //   · 允许：高熵节 / RWX 节 / 缺缓解 / 无重定位 —— 真实存在的形态，微软驱动也会有
    //     （ClipSp.sys 的双高熵节是事实，产品层由"签名可信"降为 V2，不是靠解析器装作看不见）；
    //   · 禁止：结构性错判（节重叠、入口在节外、节表越界…）在真实系统镜像上出现高分。
    // 这条门禁的价值仍被验证过一次：节尺寸规则初版在几乎每个驱动上误报，最高冲到 720，
    // 那种高分含有结构性错判，下面这条会抓住它。
    const ALLOWED_HIGH_SIGNALS: &[&str] = &[
        "pe.section_high_entropy",
        "pe.section_rwx",
        "pe.missing_dynamic_base",
        "pe.missing_nx_compat",
        "pe.missing_guard_cf",
        "pe.no_relocs_for_dll",
        "pe.no_isolation",
        "pe.overlay_present",
        "pe.tls_callbacks_present",
        "pe.timestamp_zero",
        "pe.section_name_invalid_chars",
        "pe.checksum_mismatch",
    ];
    assert!(
        max_score <= 100 || max_worst_signals.iter().all(|s| ALLOWED_HIGH_SIGNALS.contains(&s.as_str())),
        "真实系统镜像上出现了由结构错判造成的高分（误报信号）：最高 {worst}"
    );
    if std::env::var("R6_VERBOSE").is_ok() {
        print!("真实 PE 对账（{checked} 个）:\n{details}");
    }
}

#[test]
#[ignore = "诊断用：打印 rsz 与 roundup(vsz) 的差值分布，用于校准节尺寸规则"]
fn dump_raw_size_rule_evidence() {
    let root = system_root();
    let mut rows = 0usize;
    for sub in ["System32/drivers", "System32"] {
        let Ok(rd) = std::fs::read_dir(root.join(sub)) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries.into_iter().take(600) {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "sys" | "dll" | "exe") {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if bytes.len() > 30 * 1024 * 1024 {
                continue;
            }
            let Ok(pe) = PeView::parse(&bytes) else {
                continue;
            };
            let align = pe.info.file_alignment.max(1) as usize;
            for s in &pe.sections {
                if s.virtual_size == 0 || s.raw_size == 0 {
                    continue;
                }
                let (vsz, rsz) = (s.virtual_size as usize, s.raw_size as usize);
                if vsz < rsz / 2 {
                    let rounded = vsz.div_ceil(align) * align;
                    rows += 1;
                    println!(
                        "{:<24} {:<8} vsz={:#08x} rsz={:#08x} align={:#x} roundup(vsz)={:#08x} 差={:#08x} chars={:#010x}",
                        path.file_name().unwrap_or_default().to_string_lossy(),
                        s.name_str(),
                        vsz,
                        rsz,
                        align,
                        rounded,
                        rsz.saturating_sub(rounded),
                        s.characteristics
                    );
                }
            }
            if rows > 60 {
                return;
            }
        }
    }
}

#[test]
fn real_binaries_tables_agree_with_reality() {
    let files = corpus();
    let (mut with_imports, mut with_signer, mut with_pdb, mut with_tls, mut with_lc) =
        (0, 0, 0, 0, 0);
    let mut checked = 0usize;

    for path in &files {
        if !is_pe_on_disk(path) {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        checked += 1;
        let t = &pe.tables;

        // 真实微软镜像的表解析必须干净：任何"截断/失配"都说明我的解析器有错，
        // 而不是镜像有问题（Windows 加载器要求这些结构正确）。
        assert!(
            !t.imports_truncated,
            "{} 导入表解析被截断（解析器缺陷）：{} 个 DLL 已解析",
            path.display(),
            t.imports.len()
        );
        assert!(
            !t.cert_dir_mismatch,
            "{} 证书目录长度与实际记录不符（解析器缺陷）",
            path.display()
        );
        if let Some(tls) = t.tls {
            assert!(
                !tls.callbacks_unmapped,
                "{} TLS 回调数组无法映射（解析器缺陷）",
                path.display()
            );
            with_tls += 1;
        }
        if let Some(lc) = t.load_config {
            assert!(
                !lc.partial,
                "{} 加载配置声明 {} 字节却读不全（解析器缺陷）",
                path.display(),
                lc.size
            );
            with_lc += 1;
        }
        if let Some(dn) = t.dotnet {
            assert!(
                dn.metadata_signature_ok,
                "{} 声称是 .NET 却没有 BSJB（解析器缺陷）",
                path.display()
            );
        }
        for d in &t.debug {
            if let Some(pdb) = d.pdb_path {
                let s = String::from_utf8_lossy(pdb);
                assert!(
                    s.to_ascii_lowercase().ends_with(".pdb") || s.contains('\\') || s.contains('/'),
                    "{} 解析出的 PDB 路径不合理：{s:?}",
                    path.display()
                );
            }
        }

        if !t.imports.is_empty() {
            with_imports += 1;
        }
        if t.has_signer() {
            with_signer += 1;
        }
        if t.first_pdb_path().is_some() {
            with_pdb += 1;
        }
    }
    assert!(checked >= 50, "真实语料太少：{checked}");
    // 这些比例是对"解析器在真实世界是否工作"的直接度量
    assert!(
        with_imports as f64 / checked as f64 > 0.5,
        "只有 {with_imports}/{checked} 个真实镜像解析出了导入表"
    );
    assert!(with_pdb > 5, "几乎没解析出 PDB 路径：{with_pdb}");
    assert!(with_lc > 5, "几乎没解析出加载配置：{with_lc}");
    println!(
        "真实语料表解析统计：共 {checked}，有导入 {with_imports}，有签名 {with_signer}，\
         有 PDB {with_pdb}，有 TLS {with_tls}，有加载配置 {with_lc}"
    );
}

#[test]
fn known_system_dlls_expose_expected_symbols() {
    let root = system_root();
    let probe = |rel: &str| -> Option<PeView<'static>> {
        // 把字节 leak 成 'static 以便跨断言持有：仅测试用，代价是一次进程级泄漏
        let bytes = std::fs::read(root.join(rel)).ok()?;
        let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        PeView::parse(leaked).ok()
    };

    if let Some(pe) = probe("System32\\kernel32.dll") {
        assert!(pe.tables.dll_count() >= 1, "kernel32 至少要有一个导入来源");
        assert!(
            pe.tables.api_count() > 100,
            "kernel32 解析出的 API 太少：{}",
            pe.tables.api_count()
        );
        for api in [
            "VirtualAlloc",
            "CreateFileW",
            "GetProcAddress",
            "LoadLibraryExW",
        ] {
            assert!(pe.tables.has_api(api), "kernel32 应有 {api}");
        }
        assert!(
            pe.tables.has_dll("ntdll.dll")
                || pe.tables.has_dll("api-ms-win-core-rtlsupport-l1-1-0.dll"),
            "kernel32 导入来源里没有预期依赖：{:?}",
            pe.tables
                .imports
                .iter()
                .map(|i| i.dll_str())
                .take(8)
                .collect::<Vec<_>>()
        );
    }
    if let Some(pe) = probe("System32\\ntdll.dll") {
        let e = pe.tables.exports.as_ref().expect("ntdll 必有导出表");
        assert!(
            e.number_of_functions > 1000,
            "ntdll 导出数异常：{}",
            e.number_of_functions
        );
        // ntdll 是 native，不应被认成 .NET
        assert!(pe.tables.dotnet.is_none());
    }
    if let Some(pe) = probe("System32\\user32.dll") {
        let e = pe.tables.exports.as_ref().expect("user32 必有导出表");
        assert!(
            e.number_of_names > 400,
            "user32 按名导出太少：{}",
            e.number_of_names
        );
        assert!(
            pe.tables.has_export("MessageBoxW"),
            "user32 应导出 MessageBoxW"
        );
    }
    if let Some(pe) = probe("System32\\notepad.exe") {
        assert!(pe.is_exe() && !pe.is_dll());
        assert!(pe.tables.dotnet.is_none(), "notepad 不是托管程序");
        assert!(pe.tables.api_count() > 50);
    }
}

#[test]
fn truncated_real_binaries_never_panic() {
    // 把真镜像逐段截断 + 翻位：这是 fuzz 的最小可行版本，守住"零 panic"这条线
    let root = system_root();
    let path = root.join("System32\\kernel32.dll");
    let Ok(full) = std::fs::read(&path) else {
        return;
    };
    for n in (0..full.len()).step_by(4099) {
        let _ = PeView::parse(&full[..n]);
    }
    let mut state = 0xdead_beefu32;
    for i in 0..3000 {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let mut v = full.clone();
        for _ in 0..(1 + i % 6) {
            let p = (state.rotate_left(i as u32 % 32) as usize) % v.len();
            v[p] = v[p].wrapping_add(i as u8);
        }
        let _ = PeView::parse(&v);
    }
}

/// 节属性必须落在**项内偏移 36**。这一度被读成 24（那是 PointerToRelocations，恒 0），
/// 于是 `is_executable / is_writable / is_rwx` 对所有真实镜像返回 false，
/// RWX 与"可执行节"相关启发全链路静默失效 —— 而两侧的独立实现犯的是同一个错，
/// 因为那是同一个心智模型（"名字、地址、大小、数据、属性"按顺序排）。
/// 这条断言就是为了让"整个语料的节属性都是 0"这种事再也过不去。
#[test]
fn section_characteristics_are_read_from_the_right_offset() {
    let root = system_root();
    let mut checked = 0usize;
    for rel in [
        r"System32\kernel32.dll",
        r"System32\ntdll.dll",
        r"System32\user32.dll",
        r"System32\drivers\tcpip.sys",
    ] {
        let Ok(bytes) = std::fs::read(root.join(rel)) else {
            continue;
        };
        let pe = PeView::parse(&bytes).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(
            !pe.sections.is_empty(),
            "{rel}: 真实镜像解析不出节，偏移又错了"
        );
        let any_flags = pe.sections.iter().any(|s| s.characteristics != 0);
        assert!(
            any_flags,
            "{rel}: 所有节的 characteristics 都是 0 —— 这是读到 PointerToRelocations 了"
        );
        // .text 必然可执行且不可写；.data 必然可写且不可执行（Windows 自身镜像的既有事实）
        let text = pe.sections.iter().find(|s| s.name_str() == ".text");
        if let Some(t) = text {
            assert!(t.is_executable(), "{rel}: .text 不可执行");
            assert!(!t.is_writable(), "{rel}: .text 可写（W^X 不成立）");
        }
        if let Some(d) = pe.sections.iter().find(|s| s.name_str() == ".data") {
            assert!(d.is_writable(), "{rel}: .data 不可写");
            assert!(!d.is_executable(), "{rel}: .data 可执行");
        }
        checked += 1;
    }
    assert!(checked >= 3, "真实样本不足：{checked}");
}

/// 异常目录在真实镜像上必须"干净"：条目数与非零的异常计数都是要记账的事实。
/// 这条与 `pdata_oracle`（dumpbin 认定）互补 —— oracle 管"算得对"，这条管"别误报"。
#[test]
fn real_binaries_have_clean_exception_directories() {
    let mut checked = 0usize;
    let mut with_v2 = 0usize;
    for p in corpus().into_iter().take(160) {
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        if pe.info.machine != r6_pe::machine::AMD64 {
            continue;
        }
        let Some(x) = &pe.tables.exceptions else {
            continue;
        };
        checked += 1;
        if x.entries == 0 {
            // 允许：纯资源/无代码镜像（真实语料里确有此形态）
            assert!(
                x.code_bytes < 4096,
                "{}: 有 {:x} 字节可执行代码却没有函数表",
                p.display(),
                x.code_bytes
            );
            continue;
        }
        assert_eq!(
            x.unmappable,
            0,
            "{}: 真实镜像的 unwind 不可映射",
            p.display()
        );
        assert_eq!(x.unsorted, 0, "{}: 真实镜像的函数表非升序", p.display());
        assert_eq!(
            x.bad_version,
            0,
            "{}: 出现 1/2 之外的 unwind 版本",
            p.display()
        );
        // 覆盖率只记事实不判决（合法下界实测 385/1000），这里连阈值都不设，
        // 但"算出 0"必须是错：有表又有代码的镜像不可能一条都不覆盖。
        assert!(
            x.covered_bytes > 0,
            "{}: entries={} 却零覆盖，并集算法有问题",
            p.display(),
            x.entries
        );
        if x.version2 > 0 {
            with_v2 += 1;
        }
        for code in [
            SignalCode::ExceptionUnsorted,
            SignalCode::ExceptionUnmappable,
            SignalCode::ExceptionBadVersion,
            SignalCode::ExceptionAbsentOnX64,
        ] {
            assert!(
                !pe.signals.iter().any(|s| s.code == code),
                "{}: 真实系统镜像出了异常信号 {}",
                p.display(),
                code.as_str()
            );
        }
    }
    println!("异常目录体检：{checked} 个 x64 真实镜像，其中 {with_v2} 个用 unwind version 2");
    assert!(checked >= 40, "覆盖太少（{checked}）");
}

/// 诊断用：把 x64 真实语料的"函数表覆盖率"分布打出来，用于校准低覆盖阈值。
#[test]
#[ignore = "诊断用：打印覆盖率分布，用于决定是否给覆盖率设判据"]
fn dump_exception_coverage_distribution() {
    let mut vals: Vec<(u16, usize, u64, String)> = Vec::new();
    for p in corpus() {
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let Ok(pe) = PeView::parse(&bytes) else {
            continue;
        };
        if pe.info.machine != r6_pe::machine::AMD64 {
            continue;
        }
        let Some(x) = &pe.tables.exceptions else {
            continue;
        };
        if x.entries == 0 {
            continue;
        }
        vals.push((
            x.coverage_permille(),
            x.entries,
            x.code_bytes,
            p.display().to_string(),
        ));
    }
    vals.sort();
    println!("x64 且带函数表的样本：{}", vals.len());
    let mut hist = [0usize; 11];
    for (c, _, _, _) in vals.iter() {
        hist[((*c as usize) / 100).min(10)] += 1;
    }
    for (i, n) in hist.iter().enumerate() {
        println!("  {:>3}–{:>3}%  {}", i * 10, i * 10 + 10, n);
    }
    println!("  最低 8 个：");
    for (c, e, cb, name) in vals.iter().take(8) {
        println!("    {c}/1000 entries={e} code={cb:#x} {name}");
    }
}

/// 诊断用：量两个"调试信息 / 链接器痕迹"特征在**良性侧与已授权恶意侧各自的流行度**，
/// 用来回答"它们配不配拿启发分数"。
///
/// 存在的理由：`RichHeaderPresent` 声明了好几个里程碑却从不发射，ML 的 `rich_header_present`
/// 因此对任何输入恒为 0；而把它接上之前必须先量，不能凭"Rich 头常被壳抹掉"这种印象写权重。
/// 合理性判据也全部来自实测（见函数内注释），不是来自我对 Rich 头字段的想象。
#[test]
#[ignore = "诊断用：打印两侧流行度，用于决定这两个特征要不要承担启发分数"]
fn dump_pdb_rich_prevalence() {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Side {
        total: usize,
        pdb: usize,
        rich: usize,
        /// (id, ver) → 出现次数。跨文件重复出现是"key 取对了"的主要证据：
        /// key 每个文件都不一样（链接期随机化），错取 key 会把每个文件解成互不相同的垃圾值。
        ids: BTreeMap<(u16, u16), usize>,
        huge_count: usize,
    }

    fn measure(paths: Vec<std::path::PathBuf>) -> Side {
        let mut s = Side::default();
        for p in paths {
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let Ok(v) = r6_pe::PeView::parse(&bytes) else {
                continue;
            };
            s.total += 1;
            // 两个都按**解析器事实**量，不按信号：它们不是启发判据（见 signal.rs 的注释），
            // 而"事实流行度"才是决定它们该不该进分数表的依据。
            s.pdb += (v.tables.first_pdb_path().is_some()) as usize;
            let Some(r) = r6_pe::analyze::rich(&bytes, v.nt_off) else {
                continue;
            };
            s.rich += 1;
            for i in 0..r.entries {
                let Some((id, ver, count)) = r6_pe::analyze::rich_entry(&bytes, &r, i) else {
                    continue;
                };
                *s.ids.entry((id, ver)).or_insert(0) += 1;
                // 唯一一条硬合理性判据：条目计数不可能上千万。
                // （原先我按"id <= 400"判"不合理"，那是凭印象写的 —— 实测真实值是
                // 0x8179 / 0x7809 / 0x0000 这一族，那条判据会把好文件全打成垃圾。）
                if count > 1_000_000 {
                    s.huge_count += 1;
                }
            }
        }
        s
    }

    // 良性侧：本机系统二进制
    let benign = measure(corpus());
    // 恶意侧：已授权的带标注语料（仓库外，可能不存在 —— 不存在就如实记账，不假装量过）
    let mdir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.corpus/mb/samples");
    let mut mal_files: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&mdir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                mal_files.push(p);
            }
        }
    }
    let malicious = measure(mal_files.clone());

    let pct = |n: usize, t: usize| {
        if t == 0 {
            0.0
        } else {
            100.0 * n as f64 / t as f64
        }
    };
    println!("── 良性侧（本机系统二进制）：{} 件", benign.total);
    println!(
        "  CodeView PDB 路径：{}（{:.1}%）",
        benign.pdb,
        pct(benign.pdb, benign.total)
    );
    println!(
        "  Rich 头：          {}（{:.1}%）",
        benign.rich,
        pct(benign.rich, benign.total)
    );
    println!(
        "  观测到的 (id,ver) 组合数：{}，条目计数超千万者：{}",
        benign.ids.len(),
        benign.huge_count
    );
    let mut top: Vec<_> = benign.ids.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1));
    for ((id, ver), n) in top.iter().take(8) {
        println!("    id={id:#06x} ver={ver:#06x} 出现 {n} 次");
    }
    println!("── 恶意侧（已授权语料）：{} 件", malicious.total);
    if malicious.total == 0 {
        println!(
            "  语料缺席（{} 下没有文件）—— 这一侧【没量到】，不等于【两侧一样】",
            mdir.display()
        );
    } else {
        println!(
            "  CodeView PDB 路径：{}（{:.1}%）",
            malicious.pdb,
            pct(malicious.pdb, malicious.total)
        );
        println!(
            "  Rich 头：          {}（{:.1}%）",
            malicious.rich,
            pct(malicious.rich, malicious.total)
        );
        println!(
            "  观测到的 (id,ver) 组合数：{}，条目计数超千万者：{}",
            malicious.ids.len(),
            malicious.huge_count
        );
    }

    assert!(benign.total > 50, "良性语料太小，本次测量结论不可用");
    assert!(
        benign.rich > 0,
        "真实系统二进制里一个 Rich 头都没找到，检测实现错了"
    );
    assert_eq!(
        benign.huge_count, 0,
        "解出的条目计数出现天文数字，key 取错了"
    );
    // 跨文件一致性：组合数必须远小于条目总数，否则说明每个文件解出的都是各自的垃圾
    let entries: usize = benign.ids.values().sum();
    assert!(
        benign.ids.len() * 4 < entries,
        "(id,ver) 组合太分散（{} 种 / {entries} 条），key 恢复很可能是错的",
        benign.ids.len()
    );
    if malicious.total > 0 {
        assert_eq!(malicious.huge_count, 0, "恶意侧解出不合理条目计数");
    }
}
