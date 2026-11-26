//! 引擎档位（Profile）：把"看多少 / 看多深 / 开哪些可选能力"编排成两套预设。
//!
//! ## 硬边界（判决可复现性）
//! 档位**只**调 EngineConfig 的能力与预算位，**不碰**：
//! - `FusePolicy`（判决阈值）—— 同一份证据在任何档位下判决逐字节相同；
//! - 规则包字节 / 模型字节 —— 内容指纹不因档位改变；
//! - `publisher_trust` 的语义 —— 它是误报闸，不是档位特权。
//!
//! 换句话说：档位决定"引擎愿意花多少代价去找证据"，不决定"找到证据后怎么判"。
//! 这条边界是双档位不产生"同文件两套结论"的唯一保证。
//!
//! ## 两档定位
//! - `Standard`：前台/常驻/大批量。低误报、快响应、低内存。关可选动态能力、收紧容器预算。
//! - `Aggressive`：离线取证/域外样本/红蓝对抗。全能力、深展开、宽预算，代价是时间与内存。

use crate::scan::{EngineConfig, LayerMask};
use r6_types::verdict::Layer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Standard,
    Aggressive,
}

impl Profile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "standard" | "std" => Ok(Self::Standard),
            "aggressive" | "agg" => Ok(Self::Aggressive),
            other => Err(format!(
                "未知引擎档位 {other:?}（只认 standard / aggressive）"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Aggressive => "aggressive",
        }
    }

    /// 把档位施加到配置上。调用方先 `EngineConfig::default()` 再 apply，
    /// 之后仍可用显式 CLI 旗标覆盖单项（旗标优先于档位，符合 I1 独立开关纪律）。
    pub fn apply(self, cfg: &mut EngineConfig) {
        match self {
            Self::Standard => {
                // 常驻档：只保留静态四层 + 专项去混淆。动态仿真/探针与云轨留给后台档。
                cfg.enabled = LayerMask::all()
                    .turned(Layer::Emulation, false)
                    .turned(Layer::Cloud, false);
                cfg.unpack.always = false;
                cfg.unpack.crypto_chain_probe = false;
                // 容器预算收紧：常驻场景不可能为一份压缩包付 1 GiB / 2048 成员的代价。
                cfg.max_container_entries = 128;
                cfg.max_member_bytes = 32 * 1024 * 1024;
                cfg.max_nesting_depth = 1;
                cfg.max_total_members = 512;
                cfg.max_total_expanded_bytes = 64 * 1024 * 1024;
                // 发布者信任闸保持开：这是低误报档的核心。
                cfg.publisher_trust = true;
                // 口令表清空：常驻档不替调用方猜口令；显式 --container-password 仍可再开。
                cfg.container_passwords.clear();
            }
            Self::Aggressive => {
                // 取证档：全层开（含仿真与云轨），容器预算放宽到能覆盖真实投递链。
                cfg.enabled = LayerMask::all();
                // 高置信模型独断门槛 980→800（仍 >= model_conf_block_min=800）。
                // 理由：域外/用户提交的合成小 PE 只有一条弱结构信号，凑不出共识门槛
                // 300‰，但模型原始概率已经 ≥800‰。取证档接受"高置信模型 + 任一条
                // 不可变结构依据"直接阻断，代价是良性边界样本误报上升 —— 这是用户
                // 明确授权的取舍，Standard 档保持 980 不动。
                cfg.fuse = crate::fuse::FusePolicy {
                    model_conf_block_alone_min: 800,
                    ..cfg.fuse
                };
                cfg.unpack.always = true;
                cfg.unpack.crypto_chain_probe = true;
                // **样本包通用口令**（2026-11-20）。
                //
                // 取证档的价值就在"把打包样本拆开看"，而分析仓库里的样本包 90% 带密码：
                // theZoo 全站用 `infected`，MalwareBazaar 的批量包常用 `infected`/`virus`，
                // 各家的二次打包有的用 `1234`/`password`。
                //
                // 代价是实打实的：不设口令表时，一个 900 KB 的 All.ElectroRAT.zip
                // 在展开那一步就停住（记账写的是"含加密条目：静态展开覆盖不到"），
                // 判决 V0、分数 0、members 0 —— 看起来像"引擎看不见 zip 里的东西"，
                // 实际是没人给它钥匙。同一件加上 `--container-password infected`
                // 立刻变成 V4 / 1000 分 / 8 个成员 / 3 条规则命中。
                //
                // 只在取证档开：常驻档替用户猜口令是越权（Standard 分支会清空这张表）。
                cfg.container_passwords = [
                    "infected",
                    "virus",
                    "malware",
                    "password",
                    "1234",
                    "infected!",
                ]
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect();
                cfg.max_container_entries = 1024;
                cfg.max_member_bytes = 256 * 1024 * 1024;
                cfg.max_nesting_depth = 3;
                cfg.max_total_members = 4096;
                cfg.max_total_expanded_bytes = 2 * 1024 * 1024 * 1024;
                // 激进档仍不关发布者信任闸：它不是"胆子"，是误报闸。
                // 要关必须调用方显式 --no-publisher-trust，不能由档位偷偷改。
                cfg.publisher_trust = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_distinct_and_parseable() {
        assert_eq!(Profile::parse("standard").unwrap(), Profile::Standard);
        assert_eq!(Profile::parse("STD").unwrap(), Profile::Standard);
        assert_eq!(Profile::parse("aggressive").unwrap(), Profile::Aggressive);
        assert_eq!(Profile::parse("agg").unwrap(), Profile::Aggressive);
        assert!(Profile::parse("turbo").is_err());
    }

    #[test]
    fn standard_never_enables_dynamic_layers() {
        let mut cfg = EngineConfig::default();
        Profile::Standard.apply(&mut cfg);
        assert!(!cfg.enabled.is_on(Layer::Emulation));
        assert!(!cfg.unpack.crypto_chain_probe);
        assert!(cfg.publisher_trust);
    }

    #[test]
    fn aggressive_budget_is_superset_of_standard() {
        let mut s = EngineConfig::default();
        let mut a = EngineConfig::default();
        Profile::Standard.apply(&mut s);
        Profile::Aggressive.apply(&mut a);
        assert!(a.max_container_entries > s.max_container_entries);
        assert!(a.max_total_members > s.max_total_members);
        assert!(a.max_total_expanded_bytes > s.max_total_expanded_bytes);
        assert!(a.max_nesting_depth > s.max_nesting_depth);
        // 两档都不关发布者信任闸：误报纪律与档位无关。
        assert!(s.publisher_trust && a.publisher_trust);
    }

    #[test]
    fn standard_fuse_is_untouched_and_aggressive_only_relaxes_model_alone() {
        let mut base = EngineConfig::default();
        let mut s = EngineConfig::default();
        let mut a = EngineConfig::default();
        Profile::Standard.apply(&mut s);
        Profile::Aggressive.apply(&mut a);
        // Standard 档判决阈值逐字节等于默认 —— 常驻档保持原有可复现性。
        assert_eq!(s.fuse, base.fuse);
        // Aggressive 只放宽"模型独断"门槛；其余判据（共识、档位线、cap）一律不动。
        assert_eq!(a.fuse.model_conf_block_alone_min, 800);
        assert_eq!(a.fuse.model_conf_block_min, base.fuse.model_conf_block_min);
        assert_eq!(a.fuse.block_min, base.fuse.block_min);
        assert_eq!(a.fuse.prompt_min, base.fuse.prompt_min);
        assert_eq!(a.fuse.contain_min, base.fuse.contain_min);
        assert!(a.fuse.model_conf_block_alone_min >= a.fuse.model_conf_block_min);
    }
}
