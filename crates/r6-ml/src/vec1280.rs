//! `r6-vec1280`：`r6-vec1220` 的 1220 列 + 60 列**导入意图能力**特征。
//!
//! 为什么扩这 60 列：原 1220 维里 `api.*` 只有 10 个孤立 API 布尔（844..854），
//! 而 `r6-pe::import_intent` 已实现、且规则层已用 LLR 验证过的 9 个**能力家族**
//! （进程注入/凭据窃取/下载C2/动态执行/持久化/反分析/加密影响/发现枚举/间谍采集）
//! 从未进过模型。家族是"能力组合"，比单 API 布尔抗绕过得多：
//! 攻击者可以换一个 API 完成同样的事，但换成另一个家族的成本高得多。
//!
//! **前 1220 列与 `r6-vec1220` 逐位相同**（同一 `extract_at` 产出，不重算、不复制实现），
//! 这保证「换布局」这件事只改变尾部 60 列，不会顺手污染已对账过的 1220 列。
//!
//! 60 列的构成（顺序见 `layouts/r6-vec1280.names.txt`）：
//! - 9 家族 × 5 = 45：distinct/8、scoring/8、capped、combo、score/ceiling
//! - istruct 9：导入结构事实（DLL/API/序号/延迟/绑定/截断/API Set 契约/占比）
//! - icov 4：覆盖度（动态解析隐藏/导入截断/无导入/有代码节）——**「看不见」必须可表达**
//! - isum 2：致命组合数、分诊优先级

use r6_pe::import_intent::{self, Family, IntentReport};
use r6_pe::PeView;
use crate::trees::FIXED_SCALE;

pub const LAYOUT: &str = "r6-vec1280";
pub const N_DIMS: usize = 1280;
/// 前 1220 列来自 `r6-vec1220`；尾部 60 列是本布局新增。
pub const BASE_DIMS: usize = 1220;
pub const EXTRACTOR_ID: &str = "seven@1+intent@1";

/// 继承 `r6-vec1220` 的全部可变列，并追加 60 列。
///
/// 追加列为什么也算可变：它们全部由**导入表**派生（DLL 名/API 名/延迟标志），
/// 而导入表是攻击者可以单方重写的东西（加 junk import、换等价 API、改延迟标志），
/// 不需要改一个字节的代码。判据层因此不许它们单独顶到 V3。
pub const MUTABLE_COLUMNS: &[&str] = &[
    // ── 前 1220 列沿用 r6-vec1220 的**语义**（可变列集合相同）─────────────
    // 注意：这里写的是**名字表里的真实列名**，不是 `glob[2]` 那种下标写法。
    // r6-vec1220::MUTABLE_COLUMNS 用的下标写法在名字表里匹配不到任何一列
    // （`is_mutable` 逐字符串比较），是既有缺陷；本布局不复制该缺陷。
    "glob.tstamp_mod1e6", "glob.optsize_div480", "glob.sizeheaders_div64K",
    "glob.checksum_divU32MAX", "glob.overlay_ratio", "glob.ep_in_section",
    "glob_ext.suspicious_tstamp",
    "sec_char.exec[0]", "sec_char.exec[1]", "sec_char.exec[2]", "sec_char.exec[3]",
    "sec_char.exec[4]", "sec_char.exec[5]", "sec_char.exec[6]", "sec_char.exec[7]",
    "sec_char.exec[8]", "sec_char.exec[9]", "sec_char.exec[10]", "sec_char.exec[11]",
    "sec_char.exec[12]", "sec_char.exec[13]", "sec_char.exec[14]", "sec_char.exec[15]",
    "sec_char.wx_frac", "sec_char.any_wx", "sec_char.ep_wx", "sec_char.code_frac",
    "sec_char.bss_frac", "sec_char.uncommon_name_frac", "sec_char.any_packer_name",
    "sec_char.vsize_overflow_frac",
    "lde.linker_major_div20", "lde.linker_minor_div20", "lde.ep_in_text",
    "imp.whitelist_hit_ratio", "imp.func_count_20_2000", "imp.api_ms_win_ratio",
    "imp.dll_count_2_40",
    "tsc.year_1998_2028", "tsc.modern_signed_ts", "stc.filealign_ok",
    "sig.has_cert_blob", "sig.num_blobs_div8", "sig.cert_count_div16",
    "sig.signer_count_div8", "sig.ms_ts_flag", "sig.sha256", "sig.sha1", "sig.ecdsa",
    "sig.selfsigned_div4", "sig.vendor_present", "sig.vendor_hits_div4",
    "sig.chain_links_div8", "sig.all_certs_currently_valid", "sig.any_expired",
    "sig.nb_year_ge2015", "sig.validity_span_div3650", "sig.subj_cn_entropy_div8",
    "sig.serial_len_div16", "sig.ms_ts_flag_dup", "sig.rfc3161", "sig.has_subj_cn",
    "sig.has_issuer_cn", "sig.cert_total_div64K", "sig.walk_and_parse_ok",
    // ── 尾部 60 列：全部由导入表派生 ⇒ 全部可变 ──────────────────────────
    "intent.proc_inject.distinct", "intent.proc_inject.scoring",
    "intent.proc_inject.capped", "intent.proc_inject.combo", "intent.proc_inject.score",
    "intent.credential_access.distinct", "intent.credential_access.scoring",
    "intent.credential_access.capped", "intent.credential_access.combo",
    "intent.credential_access.score",
    "intent.download_c2.distinct", "intent.download_c2.scoring",
    "intent.download_c2.capped", "intent.download_c2.combo", "intent.download_c2.score",
    "intent.dynamic_exec.distinct", "intent.dynamic_exec.scoring",
    "intent.dynamic_exec.capped", "intent.dynamic_exec.combo", "intent.dynamic_exec.score",
    "intent.persistence.distinct", "intent.persistence.scoring",
    "intent.persistence.capped", "intent.persistence.combo", "intent.persistence.score",
    "intent.anti_analysis.distinct", "intent.anti_analysis.scoring",
    "intent.anti_analysis.capped", "intent.anti_analysis.combo", "intent.anti_analysis.score",
    "intent.crypto_impact.distinct", "intent.crypto_impact.scoring",
    "intent.crypto_impact.capped", "intent.crypto_impact.combo", "intent.crypto_impact.score",
    "intent.discovery_enum.distinct", "intent.discovery_enum.scoring",
    "intent.discovery_enum.capped", "intent.discovery_enum.combo", "intent.discovery_enum.score",
    "intent.spying_capture.distinct", "intent.spying_capture.scoring",
    "intent.spying_capture.capped", "intent.spying_capture.combo", "intent.spying_capture.score",
    "istruct.dll_count", "istruct.api_count", "istruct.ordinal_count",
    "istruct.delay_dll_count", "istruct.delay_func_count", "istruct.bound_count",
    "istruct.truncated_count", "istruct.api_set_contract_count", "istruct.api_set_ratio",
    "icov.resolution_hidden", "icov.imports_truncated", "icov.import_absent",
    "icov.has_code_section",
    "isum.lethal_pairs", "isum.triage_prior",
];

/// 9 个计分家族，顺序**必须**与 `Family` 枚举一致（名字表按这个顺序生成）。
const FAMILIES: [Family; 9] = [
    Family::ProcInject,
    Family::CredentialAccess,
    Family::DownloadC2,
    Family::DynamicExec,
    Family::Persistence,
    Family::AntiAnalysis,
    Family::CryptoImpact,
    Family::DiscoveryEnum,
    Family::SpyingCapture,
];

fn fixed(x: f64) -> i64 {
    if !x.is_finite() { return 0; }
    let v = f64::from(x as f32) * FIXED_SCALE as f64;
    if v <= 0.0 { 0 } else { (v + 0.5).floor() as i64 }
}

/// 抽取。前 1220 列**直接复用** `vec1220::extract_at`（不重算、不复制），
/// 只在尾部追加 60 列 —— 这样「已对账过的 1220 列」不会因为扩维而漂。
pub fn extract_at(pe: &PeView<'_>, data: &[u8], now: Option<i64>) -> Vec<i64> {
    let mut v = crate::vec1220::extract_at(pe, data, now);
    debug_assert_eq!(v.len(), BASE_DIMS);

    let has_code = pe.sections.iter().any(|s| s.is_executable());
    let r: IntentReport = import_intent::analyze(&pe.tables, has_code);

    // ── 9 家族 × 5 ──────────────────────────────────────────────────────
    for (i, fam) in FAMILIES.iter().enumerate() {
        let hit = r.families.iter().find(|h| h.family == *fam);
        let base = BASE_DIMS + i * 5;
        if let Some(h) = hit {
            v.push(fixed(f64::from(h.distinct_rules) / 8.0));
            v.push(fixed(f64::from(h.scoring_rules) / 8.0));
            v.push(if h.capped { 1 } else { 0 });
            v.push(if h.combo { 1 } else { 0 });
            // 家族得分 = min(distinct × weight, ceiling)，再按 ceiling 归一。
            let ceiling = u16::from(fam.ceiling()).max(1);
            let raw = u16::from(h.distinct_rules) * u16::from(fam.weight());
            let score = raw.min(u16::from(fam.ceiling()));
            v.push(fixed(f64::from(score) / f64::from(ceiling)));
        } else {
            for _ in 0..5 { v.push(0); }
        }
        debug_assert_eq!(v.len(), base + 5);
    }

    // ── istruct 9 ───────────────────────────────────────────────────────
    let s = &r.structure;
    let denom_api = 512.0f64;
    v.push(fixed(s.dll_count.min(64) as f64 / 64.0));
    v.push(fixed(s.api_count.min(8192) as f64 / denom_api));
    v.push(fixed(s.ordinal_count.min(1024) as f64 / 64.0));
    v.push(fixed(s.delay_dll_count.min(64) as f64 / 16.0));
    v.push(fixed(s.delay_func_count.min(4096) as f64 / 256.0));
    v.push(fixed(s.bound_count.min(64) as f64 / 16.0));
    v.push(fixed(s.truncated_count.min(64) as f64 / 16.0));
    v.push(fixed(s.api_set_contract_count.min(256) as f64 / 64.0));
    v.push(fixed(f64::from(s.api_set_ratio_permille) / 1000.0));

    // ── icov 4：覆盖度事实（"看不见"必须可表达）────────────────────────
    v.push(if r.coverage.resolution_hidden { 1 } else { 0 });
    v.push(if r.coverage.imports_truncated { 1 } else { 0 });
    v.push(if r.coverage.import_absent { 1 } else { 0 });
    v.push(if has_code { 1 } else { 0 });

    // ── isum 2 ──────────────────────────────────────────────────────────
    v.push(fixed(r.lethal_pairs.len().min(16) as f64 / 4.0));
    v.push(fixed(f64::from(r.triage_prior.min(100)) / 100.0));

    debug_assert_eq!(v.len(), N_DIMS, "r6-vec1280 必须正好 1280 列");
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dims_and_prefix_identical_to_vec1220() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).expect("合成 PE 必须可解析");
        let a = extract_at(&pe, &bytes, None);
        let b = crate::vec1220::extract_at(&pe, &bytes, None);
        assert_eq!(a.len(), 1280);
        assert_eq!(&a[..1220], &b[..], "前 1220 列必须与 r6-vec1220 逐位相同");
        assert_eq!(a, extract_at(&pe, &bytes, None), "同一输入两次抽取必须逐位相同");
        assert!(a.iter().all(|&x| x >= 0), "定点值不得为负");
    }

    #[test]
    fn malformed_never_panics() {
        let synth = r6_pe::synthetic_pe_for_test();
        let view = PeView::parse(&synth).unwrap();
        for raw in [vec![], b"MZ".to_vec(), vec![0u8; 64]] {
            assert_eq!(extract_at(&view, &raw, None).len(), 1280);
        }
    }

    #[test]
    fn names_match_mutable_columns() {
        let names = crate::layouts::names_for_layout(LAYOUT).expect("必须已注册");
        assert_eq!(names.len(), N_DIMS);
        for m in MUTABLE_COLUMNS {
            assert!(names.contains(m), "可变列 {m} 不在名字表里");
        }
        // names.txt 与 tsv 必须逐行同源（布局是"哪一维是什么"的唯一真源）
        let from_tsv = crate::layouts::vec1280().features;
        assert_eq!(from_tsv, names);
    }
}
