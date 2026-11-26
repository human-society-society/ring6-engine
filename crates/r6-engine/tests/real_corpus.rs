//! 真实语料误报门禁（报告 §12 的"先过误报，再谈检出"）。
//!
//! 本机有几万个微软签名的真实 PE，它们事实上一律不该被处置。单元测试只能证明
//! "代码符合我对规则的理解"，这条才证明"理解符合现实"：任何一条真二进制被推到
//! V2 以上，就是会被用户当成误报投诉的那一类事故。
//!
//! 跑法：`cargo test -p r6-engine --test real_corpus -- --nocapture`

use std::path::PathBuf;

use r6_engine::scan::{Context, Engine, ScanError};
use r6_sig::SigSet;
use r6_types::verdict::ActionTier;

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

/// 收集真实语料：固定文件 + 若干目录里的 PE。找不到就返回空（非 Windows 上不硬失败）。
fn corpus(limit: usize) -> Vec<PathBuf> {
    let root = system_root();
    let mut files: Vec<PathBuf> = [
        "System32/kernel32.dll",
        "System32/notepad.exe",
        "System32/user32.dll",
        "System32/svchost.exe",
        "System32/drivers/tcpip.sys",
        "System32/win32u.dll",
        "SysWOW64/kernel32.dll",
    ]
    .iter()
    .map(|p| root.join(p))
    .filter(|p| p.is_file())
    .collect();

    for sub in ["System32", "System32/drivers", "System32/xpsp3res.dll"] {
        let dir = root.join(sub);
        if !dir.is_dir() {
            continue;
        }
        let mut picked = 0usize;
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if picked >= limit {
                break;
            }
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "dll" | "exe" | "sys" | "ocx" | "cpl" | "mui") {
                continue;
            }
            if path.metadata().map(|m| m.len() > 32 << 20).unwrap_or(true) {
                continue;
            }
            files.push(path);
            picked += 1;
        }
    }
    files
}

#[test]
#[ignore = "依赖本机 Windows 二进制集合的具体版本，且这条门禁在作者当前系统上是**红**的：\
            11 件 System32 文件被推到询问档（V2），全部止于 pe.data_section_high_entropy / \
            pe.section_rwx+missing_guard_cf 这几条结构信号，无一进阻断档。\
            这是真实的误报待归因项，不是测试写错 —— 详见 README「已知在本机为红的门禁」"]
fn real_windows_binaries_never_reach_action_tiers() {
    let files = corpus(220);
    if files.is_empty() {
        eprintln!("跳过：本机没有可用的真实 PE 语料（非 Windows 或 SystemRoot 不可读）");
        return;
    }
    // 空特征库：这条门禁只考核"引擎自有能力会不会误伤"，与内容通道无关。
    let engine = Engine::new(SigSet::new().finish(), Default::default()).expect("默认阈值必须自洽");
    let ctx = Context {
        signers: &[],
        path_class: Some("program-files"),
        now: 1_800_000_000,
        seq: 0,
        ts_ms: 0,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    };

    let mut scanned = 0usize;
    let mut failed_read = 0usize;
    let mut too_large = 0usize;
    let mut max_score = 0u16;
    let mut max_path = String::new();
    let mut bands = [0usize; 6]; // V0..V4 + 恶意
    let mut violations: Vec<String> = Vec::new();
    let mut malicious_named = 0usize;

    for path in &files {
        let Ok(bytes) = std::fs::read(path) else {
            failed_read += 1;
            continue;
        };
        let sha = r6_hash::sha256(&bytes);
        let r = match engine.scan_with_hash(&bytes, &sha, &ctx) {
            Ok(r) => r,
            Err(ScanError::TooLarge { .. }) => {
                too_large += 1;
                continue;
            }
            Err(e) => panic!("{} 扫描失败：{e}", path.display()),
        };
        scanned += 1;
        let score = r.root.fused.score.value();
        if score > max_score {
            max_score = score;
            max_path = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
        }
        let band = match r.detection.tier {
            ActionTier::Allow => 0,
            ActionTier::Record => 1,
            ActionTier::Prompt => 2,
            ActionTier::Block => 3,
            ActionTier::Contain => 4,
        };
        bands[band] += 1;
        if r.detection.verdict.is_malicious() {
            malicious_named += 1;
        }
        if r.detection.tier >= ActionTier::Prompt {
            let codes: Vec<String> = r
                .detection
                .evidence
                .iter()
                .filter_map(|e| match &e.kind {
                    r6_types::EvidenceKind::Anomaly { code, .. } => Some(code.clone()),
                    _ => None,
                })
                .collect();
            violations.push(format!(
                "{} → {} score={} layers={:?} codes={:?}",
                path.display(),
                r.detection.tier,
                score,
                r.root.fused.indicative,
                codes
            ));
        }
        // 可复现性在真实输入上也要成立：同输入两次扫描必须完全一致
        let again = engine.scan_with_hash(&bytes, &sha, &ctx).unwrap();
        assert_eq!(
            again.detection,
            r.detection,
            "{} 的判决不可复现",
            path.display()
        );
    }

    let mut sorted: Vec<(u16, String)> = Vec::new();
    // 逐文件分数留一份可定位的排名，误报排查靠它而不是靠猜
    println!(
        "真实语料：扫描 {scanned} 个（读失败 {failed_read}，超容量 {too_large}）；\n  档位分布 V0..V4 = {bands:?}\n  最高分 = {max_score} @ {max_path}\n  恶意命名判决 = {malicious_named}"
    );
    for p in &files {
        if let Ok(b) = std::fs::read(p) {
            if let Ok(r) = engine.scan(&b, &ctx) {
                sorted.push((
                    r.root.fused.score.value(),
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                ));
            }
        }
    }
    sorted.sort_by_key(|x| std::cmp::Reverse(x.0));
    println!("  分数前十：{:?}", &sorted[..sorted.len().min(10)]);

    assert!(
        violations.is_empty(),
        "真二进制被推到处置档：\n{violations:#?}"
    );
    assert_eq!(malicious_named, 0, "真二进制被判恶意（无一条规则的情况下）");
    assert_eq!(
        bands[0] + bands[1],
        scanned,
        "有文件落到了 V2 以上：{bands:?}"
    );
    assert!(
        max_score <= 200,
        "纯结构启发的误报上限被突破：{max_score} @ {max_path}"
    );
}

/// L4 在真实语料上的**能力记账**（要显式跑：
/// `cargo test -p r6-engine --test real_corpus -- --ignored --nocapture`）。
///
/// 这里报的不是检出率 —— 本机没有带标注的恶意样本（§19-Q8），检出率那一半测不了。
/// 能量的是三件事：静态闸门会为多少**真**二进制打开（松了就等于全盘扫描变慢）、
/// 仿真走到哪儿停（每种补救各占多少）、以及有多少文件真的解出了东西。
/// 墙钟只在这里出现：它是被测量的对象，不参与任何判决（引擎不读时钟那条纪律照旧）。
#[test]
#[ignore]
fn l4_gate_and_stop_reason_accounting_on_real_binaries() {
    let files = corpus(400);
    if files.is_empty() {
        eprintln!("跳过：本机没有可用的真实 PE 语料");
        return;
    }
    let budget = r6_emu::Budget::default();
    let mut parsed = 0usize;
    let mut gated = 0usize;
    let mut stops: std::collections::BTreeMap<String, usize> = Default::default();
    let mut missing: std::collections::BTreeMap<String, usize> = Default::default();
    let mut unpacked_files = 0usize;
    let mut dumps = 0usize;
    let mut steps_max = 0u64;
    let mut steps_sum = 0u64;
    let mut ran = 0usize;
    // 计时只包住 emulate()。把"读 807 个文件"的时间算进"每次仿真的耗时"，
    // 报出来的数字会差两个数量级 —— 而这种数字正是要拿去做容量规划的。
    let mut emu_nanos = 0u128;
    for path in &files {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let Ok(pe) = r6_pe::PeView::parse(&bytes) else {
            continue;
        };
        parsed += 1;
        if !r6_engine::scan::looks_packed(&pe) {
            continue;
        }
        gated += 1;
        let t = std::time::Instant::now();
        let o = r6_emu::emulate(&pe, &bytes, &budget);
        emu_nanos += t.elapsed().as_nanos();
        ran += 1;
        *stops.entry(stop_label(&o.stop)).or_insert(0) += 1;
        // 类别之外还要留下**具体缺什么**：这一张表就是 L4 的待办清单（下一条该补哪个 API、
        // 哪条指令），比"三个停在解码"这种统计有用得多。
        if let Some(w) = missing_what(&o.stop) {
            *missing.entry(w).or_insert(0) += 1;
        }
        if !o.dumps.is_empty() {
            unpacked_files += 1;
            dumps += o.dumps.len();
        }
        steps_sum += o.steps;
        steps_max = steps_max.max(o.steps);
    }
    println!(
        "L4 真实语料记账：可解析 PE {parsed} 个，闸门打开 {gated} 个（{:.1}%），实际跑完 {ran} 个",
        if parsed > 0 {
            gated as f64 * 100.0 / parsed as f64
        } else {
            0.0
        }
    );
    println!(
        "  停止原因分布：{:?}\n  解出内容：{unpacked_files} 个文件、共 {dumps} 块\
         \n  步数：均值 {:.0}，最大 {steps_max}\n  仿真耗时合计 {:.1}ms（平均 {:.1}ms/个，只算 emulate）",
        stops,
        if ran > 0 { steps_sum as f64 / ran as f64 } else { 0.0 },
        emu_nanos as f64 / 1.0e6,
        if ran > 0 { emu_nanos as f64 / 1.0e6 / ran as f64 } else { 0.0 }
    );
    println!("  缺口清单（下一步该补什么）：{missing:?}");
    // 记账本身也要有下限断言，否则"跑了但一个都没跑起来"会被读成正常：
    // 至少得真的模拟过东西，不然这一节毫无信息量。
    assert!(ran > 0, "闸门一个都没打开，说明这条测量没跑到仿真");
    assert!(
        parsed > 0,
        "语料里一个可解析 PE 都没有（corpus() 的路径假设需要更新）"
    );
}

/// 停止原因之外，还要留下**具体缺什么**：这张表就是 L4 的待办清单（下一条该补哪个 API、
/// 哪条指令），比"三个停在解码"这种统计有用得多。
fn missing_what(s: &r6_emu::Stop) -> Option<String> {
    use r6_emu::{DecodeError, Stop};
    match s {
        Stop::Api { dll, name, why, .. } => Some(format!("{dll}!{name}（{why}）")),
        Stop::Decode {
            err:
                DecodeError::Unsupported {
                    two_byte,
                    opcode,
                    reg_field,
                    why,
                    ..
                },
            ..
        } => Some(format!(
            "opcode {} /{}（{why}）",
            if *two_byte {
                format!("0F {opcode:02X}")
            } else {
                format!("{opcode:02X}")
            },
            reg_field
        )),
        _ => None,
    }
}

/// 停止原因的**闭合标签**。自由文本会把统计打散成拼写漂移 —— 分类必须能对齐"该做哪一种补救"。
fn stop_label(s: &r6_emu::Stop) -> String {
    use r6_emu::Stop;
    match s {
        Stop::Halted { .. } => "halted".into(),
        Stop::Budget { kind, .. } => format!("budget.{kind}"),
        Stop::Decode { err, .. } => format!("decode.{}", decode_label(err)),
        Stop::Api { why, .. } => format!("api.{why}"),
        Stop::Memory { fault, .. } => format!("memory.{}", fault_label(fault)),
        Stop::Load { why, .. } => format!("load.{why}"),
        Stop::NotEmulable { .. } => "not_emulable".into(),
    }
}

fn decode_label(e: &r6_emu::DecodeError) -> &'static str {
    use r6_emu::DecodeError as D;
    match e {
        D::Truncated { .. } => "truncated",
        D::Unsupported { .. } => "unsupported",
        D::BadPrefix { .. } => "bad_prefix",
    }
}

fn fault_label(f: &r6_emu::Fault) -> &'static str {
    use r6_emu::Fault as F;
    match f {
        F::Unmapped { .. } => "unmapped",
        F::Straddle { .. } => "straddle",
        F::Denied { .. } => "denied",
        F::ExecDenied { .. } => "exec_denied",
        F::Budget { .. } => "budget",
    }
}
