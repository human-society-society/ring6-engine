//! 外部行为证据账本（2026-11-17 新方向，技术文档 v1.1 附录 V1.2）。
//!
//! # 引擎只认证据，不认生产者（I14 沙箱外置）
//!
//! 沙箱 / ETW / minifilter 是引擎**之外**的系统。本模块不执行它们、不读进程，
//! 只接收它们已经产出、并由编排层装载进来的行为事实。引擎保持纯静态、确定性。
//!
//! # 为什么在 fuse 之前注入（而不是外部二次融合）
//!
//! 早期设计试过"引擎出判决 → 编排层拿 Detection 反推 contributions → 二次 fuse"。
//! 那条路是错的：`Detection` 只暴露最终 score/verdict/evidence，**拿不回原始
//! contributions**（结构启发/规则/模型各自的分数已融合掉）。反推出来的 base 是假的，
//! 会让二次融合偏离引擎本来的判决。
//!
//! 正确做法：在 `scan_object` 里、`fuse(&raw, ...)` 之前，按当前文件 sha256 查账本，
//! 把外部行为证据转成 `Layer::Behavior` 贡献**追加进 raw**，然后 fuse 一次算完。
//! 这样所有原始 contributions 都保真，且"沙箱在引擎外"的边界不变。
//!
//! # 三条纪律
//!
//! 1. **sha256 绑定**：证据按内容哈希索引，对不上就是没有；绝不按文件名猜。
//! 2. **fail-closed**：未知行为码/越界置信度在装载层拒收（见 r6-cli 适配层）。
//! 3. **无证据即退化**：账本为空时，扫描输出与注入前逐字节一致（有测试钉住）。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::fuse::{Contribution, Strength};
use r6_types::verdict::{Layer, Score};
use r6_types::{Evidence, EvidenceKind};

/// schema 版本（装载层按它拒绝旧证据）。
pub const EXTEVID_SCHEMA: &str = "r6-external-behavior/1";

/// 闭合行为码集合：未知码一律拒收，不能靠拼名字蒙混。
pub const KNOWN_CODES: &[&str] = &[
    "behavior.crypto_chain_executed",
    "behavior.process_inject",
    "behavior.persistence_write",
    "behavior.download_execute",
    "behavior.evasion_probe",
];

/// 一条外部行为证据（不含动作，只陈述观察到的事实）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorEvidence {
    pub sha256: String,
    pub code: String,
    pub confidence_permille: u16,
    pub note: String,
}

impl BehaviorEvidence {
    /// 校验一条证据；引擎侧再核一次（不信任装载层），fail-closed。
    pub fn validate(&self) -> Result<(), String> {
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("sha256 不是 64 位 hex".into());
        }
        if !KNOWN_CODES.contains(&self.code.as_str()) {
            return Err(format!("未知行为码 {}", self.code));
        }
        if self.confidence_permille > 1000 {
            return Err("置信度超过 1000".into());
        }
        Ok(())
    }
}

/// 按 sha256 索引的证据账本。共享所有权（Engine clone 时共用一份）。
#[derive(Debug, Default, Clone)]
pub struct BehaviorLedger {
    by_sha: BTreeMap<String, Vec<BehaviorEvidence>>,
    /// 装载层拒收过的条数，带进判决报告让"看不见"不假装"没有"。
    pub rejected: usize,
}

impl BehaviorLedger {
    /// 从已解析好的证据列表构造；无效条目在这里再挡一次并计数。
    pub fn from_evidences(evs: Vec<BehaviorEvidence>) -> Self {
        let mut me = Self::default();
        for e in evs {
            if let Err(_) = e.validate() {
                me.rejected += 1;
                continue;
            }
            me.by_sha
                .entry(e.sha256.to_ascii_lowercase())
                .or_default()
                .push(e);
        }
        me
    }

    pub fn is_empty(&self) -> bool {
        self.by_sha.is_empty()
    }

    pub fn has(&self, sha256_hex: &str) -> bool {
        self.by_sha.contains_key(&sha256_hex.to_ascii_lowercase())
    }

    /// 把这个 sha 的证据转成 Behavior 层贡献，追加到 `out`。
    ///
    /// 同一行为码多次只取最高置信度（同层取最大，与 fuse 口径一致，防刷分）。
    /// `record_only = false`：外部证据是引擎外真实发生的动作，不是观察期提示。
    pub fn append_contributions(&self, sha256_hex: &str, out: &mut Vec<Contribution>) {
        let Some(evs) = self.by_sha.get(&sha256_hex.to_ascii_lowercase()) else {
            return;
        };
        let mut best: BTreeMap<&str, (u16, &str)> = BTreeMap::new();
        for e in evs {
            let slot = best.entry(e.code.as_str()).or_insert((0, ""));
            if e.confidence_permille > slot.0 {
                *slot = (e.confidence_permille, e.note.as_str());
            }
        }
        for (code, (conf, note)) in best {
            out.push(Contribution::new(
                Layer::Behavior,
                Strength::Indicative,
                Score::from_permille(conf),
                None,
                vec![Evidence::new(EvidenceKind::Anomaly {
                    code: code.to_string(),
                    mutable: false,
                })
                .with_note(format!(
                    "外部行为证据（{EXTEVID_SCHEMA}）：{code} {conf}‰；{note}"
                ))],
            ));
        }
    }

    pub fn observed_codes(&self) -> BTreeSet<String> {
        self.by_sha
            .values()
            .flatten()
            .map(|e| e.code.clone())
            .collect()
    }
}

/// Engine 内部持有的可选账本（None = 没有外部证据，退化为纯本地轨）。
pub type SharedBehaviorLedger = Arc<BehaviorLedger>;

#[cfg(test)]
mod tests {
    use super::*;
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn ev(code: &str, conf: u16) -> BehaviorEvidence {
        BehaviorEvidence {
            sha256: SHA.into(),
            code: code.into(),
            confidence_permille: conf,
            note: "sandbox#1".into(),
        }
    }

    #[test]
    fn validate_rejects_garbage() {
        assert!(ev("behavior.evasion_probe", 500).validate().is_ok());
        assert!(ev("behavior.not_a_real_code", 500).validate().is_err());
        assert!(ev("behavior.evasion_probe", 1001).validate().is_err());
        let mut bad = ev("behavior.evasion_probe", 500);
        bad.sha256 = "short".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn from_evidences_counts_rejections() {
        let l = BehaviorLedger::from_evidences(vec![
            ev("behavior.evasion_probe", 500),
            ev("behavior.nope", 500),
        ]);
        assert_eq!(l.rejected, 1);
        assert!(l.has(SHA));
    }

    #[test]
    fn sha_binding_and_dedup() {
        let l = BehaviorLedger::from_evidences(vec![
            ev("behavior.evasion_probe", 500),
            ev("behavior.evasion_probe", 700),
            ev("behavior.process_inject", 400),
        ]);
        let mut out = Vec::new();
        l.append_contributions(SHA, &mut out);
        assert_eq!(out.len(), 2, "同码取最大后剩2条");
        assert!(out.iter().all(|c| c.layer == Layer::Behavior));
        let mut out2 = Vec::new();
        l.append_contributions(&"b".repeat(64), &mut out2);
        assert!(out2.is_empty(), "sha不匹配不许拿证据");
    }

    #[test]
    fn empty_ledger_is_noop() {
        let l = BehaviorLedger::default();
        let mut out = vec![Contribution::new(
            Layer::Signature,
            Strength::Indicative,
            Score::from_permille(100),
            None,
            vec![],
        )];
        let before = out.len();
        l.append_contributions(SHA, &mut out);
        assert_eq!(out.len(), before, "空账本对输出零影响");
    }
}
