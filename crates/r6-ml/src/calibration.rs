//! 模型分 → 引擎贡献的**校准表**（§5.2 B1 的落点，也是 §8.1f 那条接口的 Rust 侧）。
//!
//! 为什么不是"给模型一个权重"：实测过。模型分是**概率**、静态分是**启发式累积**，
//! 两者量纲不同；线性加权下"模型有没有用"会退化成"权重开到多大"这种没有意义的问题 ——
//! 要跨过询问门槛，权重得开到数千。换成"按本机良性分布的分位分段映射"之后，
//! 同一批数据上阻断档的召回从个位数提升到过半，假阳率仍在千分之一量级。
//!
//! 三条设计约束（都不许绕）：
//! 1. **表是参数，不是代码**：锚点随模型版本下发、可单独回滚（§5.2 B1 的边界之内）；
//! 2. **`cap` 必须小于阻断门槛**：模型单独永远不能把内容推到阻断档 —— 这条在**装载期**强制，
//!    不是写在文档里的承诺（§4.6："任何模型都不得单独把内容推到 V4"，本条把它扩到 V3 的分数面）；
//! 3. **分段必须单调不减**：分数更高的样本拿到的贡献不许更低。表是**人手或离线拟合**产出的，
//!    写错了不会报错、只会让分数高的反而更不被当回事 —— 所以装载期就要拒掉。
//!
//! 格式（TAB 分隔，与 S1/S2/S4/S7 同一套纪律：可单条 kill switch、可回滚）：
//!
//! ```text
//! calibration    ember-gbdt-v1-cal    1    r6-vec3
//! anchor    86    100
//! anchor    205    400
//! cap    400
//! ```
//! （上表 TAB 在这里显示为空格；真实的表文件里是 TAB —— 见模型包同目录的 `.cal`。）
//! `anchor` 的第一列是**模型概率的千分制下界**（`86` = 0.086），第二列是给引擎的贡献（千分制）。

use crate::MlError;

/// 阻断门槛（`r6-engine` 的 `block_min`）。`cap` 必须严格小于它 —— 见模块头第 2 条约束。
pub const BLOCK_MIN: u16 = 500;
/// 单个贡献的上限（千分制），防止表里写出一个"一个模型顶穿一切"的值。
pub const MAX_CONTRIB: u16 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationTable {
    pub name: String,
    pub version: u32,
    /// 该表属于哪个特征布局（与 `TreeEnsemble::layout` 比对，不符拒载）。
    pub layout: String,
    /// `(模型概率千分制下界, 贡献)`，按第一列严格递增。
    anchors: Vec<(u16, u16)>,
    /// 表的贡献上限。装载期强制 `< BLOCK_MIN`。
    cap: u16,
}

impl CalibrationTable {
    /// 从紧凑文本装载。**任何不自洽都整体拒绝**（与 `Model::parse_compact` 同规矩）：
    /// 锚点乱序/重复、cap 越界、cap 小于某个锚点的贡献 —— 这些都让"分数更高的样本拿到更低的分"，
    /// 而降级成一个"看起来能跑"的表，是这类参数最容易出的错。
    pub fn parse_compact(text: &str) -> Result<Self, MlError> {
        let mut name: Option<String> = None;
        let mut version = 0u32;
        let mut layout: Option<String> = None;
        let mut anchors: Vec<(u16, u16)> = Vec::new();
        let mut cap: Option<u16> = None;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let c: Vec<&str> = line.split('\t').collect();
            let bad = |why: &str| MlError::BadLine {
                line: n + 1,
                why: why.to_string(),
            };
            match c[0] {
                "calibration" => {
                    if c.len() != 4 {
                        return Err(bad("calibration 需要 4 个 TAB 分隔字段"));
                    }
                    if name.is_some() {
                        return Err(MlError::DuplicateHeader);
                    }
                    name = Some(c[1].to_string());
                    version = c[2].parse().map_err(|_| bad("版本不是数字"))?;
                    layout = Some(c[3].to_string());
                }
                "anchor" => {
                    if c.len() != 3 {
                        return Err(bad("anchor 需要 3 个字段"));
                    }
                    let lo: u16 = c[1].parse().map_err(|_| bad("锚点下界不是千分制整数"))?;
                    let contrib: u16 = c[2].parse().map_err(|_| bad("贡献不是千分制整数"))?;
                    if lo > 1000 {
                        return Err(bad("锚点下界超过 1000（概率千分制最多到 1000）"));
                    }
                    if contrib > MAX_CONTRIB {
                        return Err(bad("贡献超过 1000"));
                    }
                    if let Some((prev, prev_c)) = anchors.last() {
                        if lo <= *prev {
                            return Err(bad("锚点必须严格递增（乱序或重复会让分高的拿低贡献）"));
                        }
                        if contrib < *prev_c {
                            return Err(bad("锚点贡献必须单调不减（同上）"));
                        }
                    }
                    anchors.push((lo, contrib));
                }
                "cap" => {
                    if c.len() != 2 {
                        return Err(bad("cap 需要 2 个字段"));
                    }
                    cap = Some(c[1].parse().map_err(|_| bad("cap 不是整数"))?);
                }
                other => return Err(bad(&format!("不认识的记录类型 {other:?}"))),
            }
        }
        let name = name.ok_or(MlError::DuplicateHeader)?;
        let layout = layout.ok_or(MlError::DuplicateHeader)?;
        let cap = cap.ok_or(MlError::BadLine {
            line: 1,
            why: "缺 cap —— 没有上限的表无法在装载期强制「模型不得单独到阻断档」".into(),
        })?;
        if anchors.is_empty() {
            return Err(MlError::BadLine {
                line: 1,
                why: "一个锚点都没有的表等于没有模型".into(),
            });
        }
        if cap > MAX_CONTRIB || cap < anchors.last().map(|a| a.1).unwrap_or(0) {
            return Err(MlError::BadLine {
                line: 1,
                why: format!("cap({cap}) 与锚点贡献不一致"),
            });
        }
        if cap >= BLOCK_MIN {
            return Err(MlError::BadLine {
                line: 1,
                why: format!(
                    "cap({cap}) 必须小于阻断门槛({BLOCK_MIN})：模型单独不得把内容推到阻断档（§4.6）"
                ),
            });
        }
        Ok(CalibrationTable {
            name,
            version,
            layout,
            anchors,
            cap,
        })
    }

    pub fn cap(&self) -> u16 {
        self.cap
    }

    pub fn anchors(&self) -> &[(u16, u16)] {
        &self.anchors
    }

    /// 把模型概率（千分制）换算成引擎贡献（千分制）：取**不超过**该分的最大锚点。
    /// 低于最小锚点 → 0（模型"什么都不说"时不许贡献分数）。
    pub fn contribution(&self, model_permille: u16) -> u16 {
        let mut out = 0u16;
        for (lo, contrib) in &self.anchors {
            if model_permille >= *lo {
                out = *contrib;
            } else {
                break;
            }
        }
        out.min(self.cap)
    }

    /// 与模型配对使用前的检查：布局必须一致。不一致就拒 —— 布局漂移是最安静的失效
    /// （分数照样出来，只是全错），所以这里**报错而不是警告**。
    pub fn matches_layout(&self, layout: &str) -> Result<(), MlError> {
        if self.layout == layout {
            Ok(())
        } else {
            Err(MlError::BadLine {
                line: 0,
                why: format!(
                    "校准表属于布局 {}，模型是 {} —— 拒载（布局漂移只会让分数偏低，不会报错）",
                    self.layout, layout
                ),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "calibration\tember-gbdt-v1-cal\t1\tr6-vec3\n\
anchor\t86\t100\n\
anchor\t205\t400\n\
cap\t400\n";

    #[test]
    fn steps_are_looked_up_by_the_largest_anchor_not_exceeded() {
        let t = CalibrationTable::parse_compact(GOOD).unwrap();
        assert_eq!(t.contribution(0), 0);
        assert_eq!(t.contribution(85), 0);
        assert_eq!(t.contribution(86), 100);
        assert_eq!(t.contribution(204), 100);
        assert_eq!(t.contribution(205), 400);
        assert_eq!(t.contribution(1000), 400);
    }

    #[test]
    fn contribution_is_monotone_over_the_whole_input_range() {
        let t = CalibrationTable::parse_compact(GOOD).unwrap();
        let mut prev = 0;
        for p in 0..=1000u16 {
            let c = t.contribution(p);
            assert!(c >= prev, "在 {p}‰ 处贡献掉下去了：{c} < {prev}");
            prev = c;
        }
    }

    #[test]
    fn a_cap_at_or_above_the_block_gate_is_rejected() {
        // 这条是 §4.6 的机器化:模型单独不得把内容推到阻断档
        let bad = GOOD.replace("cap\t400", "cap\t500");
        let e = CalibrationTable::parse_compact(&bad).unwrap_err();
        assert!(format!("{e}").contains("阻断门槛"), "{e}");
    }

    #[test]
    fn non_monotone_anchors_are_rejected() {
        let bad = "calibration\tt\t1\tr6-vec3\nanchor\t86\t400\nanchor\t205\t100\ncap\t400\n";
        let e = CalibrationTable::parse_compact(bad).unwrap_err();
        assert!(format!("{e}").contains("单调"), "{e}");
        let dup = "calibration\tt\t1\tr6-vec3\nanchor\t86\t100\nanchor\t86\t200\ncap\t400\n";
        assert!(CalibrationTable::parse_compact(dup).is_err());
    }

    #[test]
    fn a_missing_cap_or_anchors_is_rejected() {
        assert!(
            CalibrationTable::parse_compact("calibration\tt\t1\tr6-vec3\nanchor\t86\t100\n")
                .is_err()
        );
        assert!(CalibrationTable::parse_compact("calibration\tt\t1\tr6-vec3\ncap\t400\n").is_err());
    }

    #[test]
    fn layout_must_match_the_model() {
        let t = CalibrationTable::parse_compact(GOOD).unwrap();
        assert!(t.matches_layout("r6-vec3").is_ok());
        let e = t.matches_layout("r6-vec1").unwrap_err();
        assert!(format!("{e}").contains("布局"), "{e}");
    }

    #[test]
    fn the_three_tier_table_used_in_the_report_round_trips() {
        // 报告 §8.1f 用的就是这张表：p99=0.0869 → 100、p99.9=0.2051 → 400，cap 400
        let t = CalibrationTable::parse_compact(GOOD).unwrap();
        assert_eq!(
            (t.name.as_str(), t.version, t.layout.as_str()),
            ("ember-gbdt-v1-cal", 1, "r6-vec3")
        );
        assert_eq!(t.anchors(), &[(86, 100), (205, 400)]);
        assert_eq!(t.cap(), 400);
    }
}
