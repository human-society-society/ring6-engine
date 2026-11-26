//! 签名主体解析的外部 oracle 对账：Windows 自己怎么说，我的 ASN.1 解析就得怎么说。
//!
//! `tools/signer_oracle.ps1` 用 `Get-AuthenticodeSignature`（走 WinVerifyTrust 与 .NET 的
//! X.500 名字渲染）把真实系统二进制的主体/签发者写进 fixture。这些串正是运维会抄进
//! S7 白名单规则的东西 —— 差一个 `S=`/`ST=`、差一个顺序，规则就静默失效，比崩更难查。
//!
//! **这条对账第一次跑就撞出一个比解析本身更重要的事实**：184 个"Windows 说已签名"的系统文件里，
//! 134 个镜像内根本没有证书目录 —— 它们的签名身份活在 `.cat` 目录文件里，由 WinVerifyTrust
//! 走目录查找得出。所以：
//! - 本层"解不出名字"**不等于**"文件未签名"；
//! - 任何按 `signer_prefix` 写的 S7 规则，对目录签名的文件一律不匹配。若指望它给系统组件放行，
//!   结果是 73% 的组件走不到这条豁免 —— 这是大面积误拦的配方，不是解析 bug。
//!
//! 因此这里只对账"镜像内确有 PKCS#7"的那部分，并把没有内嵌结构的比例如实打印出来当监控项。
//!
//! 跑法：`cargo test -p r6-pe --test signer_oracle -- --nocapture`

use std::path::PathBuf;

use r6_pe::PeView;

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("signers.tsv")
}

/// Windows 会用交叉路径构建后的"有效签名者"来显示，那个名字可能**不是文件里的任何一张证书**。
/// 这类差异不是解析错误，而是"我不重做 WinVerifyTrust 的路径判定"这条设计边界的直接后果。
/// 例外表点名维护：清单外出现任何不一致都算失败；清单本身变了也必须由人来看过。
const CHAIN_DERIVED_EXCEPTIONS: &[&str] = &["System32\\drivers\\amdwps.sys"];

#[test]
fn parsed_signer_names_match_what_windows_reports() {
    let path = fixture();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        eprintln!(
            "跳过：缺 {}（先跑 tools/signer_oracle.ps1）",
            path.display()
        );
        return;
    };
    let mut checked = 0usize;
    let mut skipped_missing = 0usize;
    let mut no_embedded = 0usize;
    let mut outer_hits = 0usize;
    let mut nested_hits = 0usize;
    let mut issuer_loose = 0usize;
    let mut mismatches: Vec<String> = Vec::new();
    let mut chain_derived: Vec<String> = Vec::new();

    for line in raw.lines().map(|l| l.trim_start_matches('\u{feff}')) {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let (rel, signed, want_subject, want_issuer) = (cols[0], cols[1], cols[2], cols[3]);
        let file = system_root().join(rel);
        let Ok(bytes) = std::fs::read(&file) else {
            skipped_missing += 1;
            continue;
        };
        let pe = match PeView::parse(&bytes) {
            Ok(p) => p,
            Err(e) => {
                mismatches.push(format!("{} 解析失败：{e}", rel));
                continue;
            }
        };
        // 镜像里没有证书目录 → 签名身份只可能来自 .cat，本层无从解析，不算不一致
        if pe.tables.certs.is_empty() {
            if signed == "1" {
                no_embedded += 1;
            }
            continue;
        }
        let got = pe.tables.all_signer_names(&bytes);
        if signed != "1" {
            // Windows 说没证书，我这边就必须认不出名字（认出东西来是更危险的那种错）
            if !got.is_empty() {
                mismatches.push(format!("{}：Windows 报未签名，我却解出了名字", rel));
            }
            continue;
        }
        if got.is_empty() {
            mismatches.push(format!(
                "{}：镜像内确有 PKCS#7，Windows 报已签名（{}），我却解不出主体",
                rel, want_subject
            ));
            checked += 1;
            continue;
        }
        // 断言的是"**能不能从文件里恢复出 Windows 报的那个身份**"，而不是"第几个位置"：
        // 交叉签名的驱动上，Windows 显示的是 msCounterSign 嵌套层里的证书，外层是 OEM。
        // 位置对齐没有意义，可恢复才有意义 —— S7 就是靠这一组名字做前缀比对的。
        let hit = got.iter().position(|n| n.subject == want_subject);
        match hit {
            None => {
                let msg = format!(
                    "{} 主体在解出的身份集合里没有\n    期望: {}\n    实得: {:?}",
                    rel,
                    want_subject,
                    got.iter().map(|n| n.subject.clone()).collect::<Vec<_>>()
                );
                // 路径构建导致的有效签名者差异：点名接受，其余一律算失败
                if CHAIN_DERIVED_EXCEPTIONS.contains(&rel) {
                    chain_derived.push(msg);
                } else {
                    mismatches.push(msg);
                }
            }
            Some(0) => outer_hits += 1,
            Some(_) => nested_hits += 1,
        }
        if !want_issuer.is_empty() && !got.iter().any(|n| n.issuer == want_issuer) {
            // 签发者只在外层可比：嵌套层的 issuer 与外层的显示串不同，不作为硬条件
            issuer_loose += 1;
        }
        checked += 1;
    }
    println!(
        "签名主体对账：内嵌 PKCS#7 且可比对 {checked} 个（外层命中 {outer_hits}，嵌套层命中 {nested_hits}，\
         签发者串仅外层可比 {issuer_loose}）；无内嵌证书目录但 Windows 报已签名 {no_embedded} 个\
         （目录签名，本层不适用）；文件缺失/不可读 {skipped_missing} 个；不一致 {} 处",
        mismatches.len()
    );
    for m in mismatches.iter().take(8) {
        println!("  {m}");
    }
    // 例外表本身也是断言的一部分：它变大或变小都必须被人看见
    println!("  点名例外（路径构建导致）：{chain_derived:#?}");
    assert_eq!(
        chain_derived.len(),
        CHAIN_DERIVED_EXCEPTIONS.len(),
        "点名例外数量与实际不符：例外表 {}/实际 {}，行为变了就得重看这块",
        CHAIN_DERIVED_EXCEPTIONS.len(),
        chain_derived.len()
    );
    assert!(
        checked >= 20,
        "内嵌签名可比对的样本太少（{checked}），这条测试没起作用"
    );
    assert!(
        mismatches.is_empty(),
        "与 Windows 的签名主体不一致：{mismatches:#?}"
    );
}

/// 敌意变体：拿真实 PKCS#7 逐字节截断/翻位喂进去，只要求"不 panic、不越界、解不出就 None"。
/// 证书目录里的字节完全由文件作者控制，这条路径每天都在读恶意输入。
#[test]
fn hostile_pkcs7_variants_never_panic() {
    let files = fixture();
    let dir = files.parent().unwrap().to_path_buf();
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    // 从真实系统二进制里取一份真签名结构当种子
    let raw = std::fs::read_to_string(&files).unwrap_or_default();
    let mut rows: Vec<&str> = raw.lines().collect();
    rows.truncate(6);
    for rel in rows.iter().filter_map(|l| l.split('\t').next()) {
        let Ok(bytes) = std::fs::read(system_root().join(rel)) else {
            continue;
        };
        if let Ok(pe) = PeView::parse(&bytes) {
            for rec in pe.tables.certs.iter().filter(|c| c.is_pkcs_signed_data()) {
                let start = rec.offset + 8;
                let end = start + (rec.length as usize).saturating_sub(8);
                if let Some(blob) = bytes.get(start..end) {
                    let mut v = Vec::with_capacity(blob.len());
                    // PKCS#7 在内存里不可直接切片借用，拷一份做变体测试
                    v.extend_from_slice(blob);
                    seeds.push(v);
                }
            }
        }
    }
    let mut variants = 0usize;
    for seed in &seeds {
        for cut in (0..seed.len()).step_by(64) {
            r6_pe::asn1::signer_from_pkcs7(&seed[..cut]);
            variants += 1;
        }
        for i in (0..seed.len()).step_by(97) {
            let mut m = seed.clone();
            m[i] = m[i].wrapping_add(0x55);
            r6_pe::asn1::signer_from_pkcs7(&m);
            variants += 1;
        }
    }
    println!(
        "敌意变体：{} 个种子 × 共 {variants} 次解码，全部无 panic",
        seeds.len()
    );
    let _ = dir;
}
