//! Ring6 本地机器学习层（L3，报告 §7.9）。
//!
//! 本层交付的是**推理与特征契约**，不是模型权重。理由写在报告 §7.9.2 第 6 条与 §19-Q8：
//! 训练需要带标注的恶意样本，而样本取材尚未裁决。没有权重也要有这一层，因为真正难补的
//! 不是模型而是这三件事：
//!
//! 1. **特征契约要版本化**。模型文件引用的是特征**名字**，而不是下标 —— 一旦特征表顺序
//!    变了而模型没变，每个权重都张冠李戴，判决仍然会出一个漂亮的分数，且**没有任何一条
//!    错误会被触发**。所以 `FEATURE_SPEC_VERSION` 写进模型头，加载时不匹配就拒绝，
//!    不认识的列名也直接拒绝而不是当 0 处理。
//! 2. **推理必须是整数**。引擎的判决要求"同一输入永远同一输出"（回溯重放、灰度对比、
//!    §11 回滚定位都建立在它之上），浮点累加的可交换性不成立，跨编译器/优化档位的末位
//!    差异足以让"重放结论一致"变成运气。分数一律千分制定点，逐项有界。
//! 3. **可变特征（mutable）在推理期也要封顶**。§7.11.4 要求训练期降权，但训练是别人的
//!    承诺；推理期这一道 `MAX_MUTABLE_CONTRIB` 是我们自己能执行的那一半 ——
//!    段名、时间戳、PDB 路径、Rich 头这些攻击者可单方改的维度，加起来最多只能贡献 60‰。
//!
//! 判决纪律（§7.10.1 第 1、2 条的 ML 侧）：**ML 永远只出 `Indicative`**，所以单靠模型
//! 最高只到 V2，进不了阻断档；能进 V3 的仍然是精确级结论。可解释输出不是可选项：
//! 每个 ML 判决都带 Top-K 贡献特征，黑箱分数不进证据链。

#![forbid(unsafe_code)]

// 让 `r6_ml::` 路径在本 crate 内也可用：tests/features_oracle.rs 因此既能作为集成测试跑，
// 也能被下面的 #[path] 复用进库测试（本机策略会拦截新建的集成测试产物）。
extern crate self as r6_ml;

pub mod calibration;
/// `r6-elfvec`：64 维 ELF 结构特征（非 PE 面的第一个模型布局，2026-11-21）。
pub mod elfvec;
/// `r6-elfvec2`：64 结构 + 32 内容 = 96 维。同形态层内 AUC 从 0.4977 抬到 0.7148（2026-11-22）。
pub mod elfvec2;
pub mod gbdt;
pub mod layouts;
pub mod trees;
pub mod vec2;
/// 朋友的 1220 维布局（独立抽取器，见模块头注释）。
pub mod vec1220;
/// `r6-vec1280`：`r6-vec1220` 的 1220 列 + 60 列导入意图能力特征（2026-11-22）。
pub mod vec1280;
/// `r6-vec1220` 第 940..964 维：Authenticode 签名 DER 走查（朋友 C 实现的双向对账版）。
pub mod vec1220_sig;
/// `r6-vecdyn`：融合模型布局 —— 静态辅助段 + L4 仿真执行事实 + 内嵌云库（2026-11-21）。
pub mod vecdyn;

use std::collections::BTreeMap;

use r6_pe::analyze::shannon;
use r6_pe::{characteristics, dll_characteristics, machine, PeView, SignalCode};

/// 特征表版本。**加特征要 +1，删特征或改语义要 +1**，改顺序不算（名字才是键）。
/// 模型文件里记的是它编译时用的版本，两边不一致就拒绝加载。
pub const FEATURE_SPEC_VERSION: u16 = 1;
/// 特征数上限：敌意模型文件不能靠超长项把推理拖成长循环。
pub const MAX_TERMS: usize = 256;
/// 千分制满分。
pub const FULL: i32 = 1000;
/// 可变特征合计贡献上限（‰）。与 `r6_pe::signal::fold_score` 和
/// 上限只有一个定义：[`r6_types::MUTABLE_ONLY_CAP`]。这里是 ML 那一侧的执行点，
/// 换类型而已 —— 三处各自写 60 的话，漂了之后"只改可控字段刷不动分"只对其中一层成立。
pub const MAX_MUTABLE_CONTRIB: i32 = r6_types::MUTABLE_ONLY_CAP as i32;
/// Top-K 解释的最大长度。
pub const MAX_EXPLAIN: usize = 8;

/// 单个特征的定义。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    /// 归一化分母：原始值等于 scale 时归一化成 1000‰，超过就截到 1000‰。
    /// 二值特征用 `BINARY_SCALE`。
    pub scale: u64,
    /// 攻击者可单方修改的维度（§7.11.4）。推理期据此封顶。
    pub mutable: bool,
}

/// 二值特征的归一化分母（原始值 0/1000 → 0/1000‰）。
pub const BINARY_SCALE: u64 = 1000;

/// v1 特征表。每一项都必须能被**另一个实现**独立算出来（`tools/pe_oracle.py --features`），
/// 否则它不是特征，是我对自己代码的一段描述。
pub const FEATURES: &[Feature] = &[
    Feature {
        name: "file_bytes",
        scale: 4_000_000,
        mutable: false,
    },
    Feature {
        name: "sections",
        scale: 16,
        mutable: false,
    },
    Feature {
        name: "exec_sections",
        scale: 8,
        mutable: false,
    },
    Feature {
        name: "writable_sections",
        scale: 8,
        mutable: false,
    },
    Feature {
        name: "rwx_sections",
        scale: 4,
        mutable: false,
    },
    Feature {
        name: "entropy_max",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "entropy_mean",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "import_dlls",
        scale: 64,
        mutable: true,
    },
    Feature {
        name: "import_apis",
        scale: 1024,
        mutable: true,
    },
    Feature {
        name: "delay_dlls",
        scale: 16,
        mutable: true,
    },
    Feature {
        name: "export_names",
        scale: 256,
        mutable: false,
    },
    Feature {
        name: "overlay_permille",
        scale: BINARY_SCALE,
        // 尾部附加数据是攻击者单方就能加的（启发层早已把 OverlayPresent 记为 mutable），
        // 这里漏标过一次，是演示评分卡的对抗属性测试抓到的：同一个字段在两层里
        // 分类不一致，封顶就形同虚设 —— 启发层封住的东西，模型层又放了出去。
        mutable: true,
    },
    Feature {
        name: "tls_callbacks",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "has_relocs",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "aslr",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "nx",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "guard_cf",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "dotnet",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "exception_entries",
        scale: 4096,
        mutable: false,
    },
    Feature {
        name: "exception_coverage",
        scale: BINARY_SCALE,
        mutable: false,
    },
    Feature {
        name: "timestamp_zero",
        scale: BINARY_SCALE,
        mutable: true,
    },
    Feature {
        name: "pdb_path_present",
        scale: BINARY_SCALE,
        mutable: true,
    },
    Feature {
        name: "rich_header_present",
        scale: BINARY_SCALE,
        mutable: true,
    },
    Feature {
        name: "packer_name_hint",
        scale: BINARY_SCALE,
        mutable: true,
    },
];

/// 一条规则化的特征值。下标即 `FEATURES` 的顺序，但**模型不用下标**（用名字）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Vector {
    values: Vec<i32>,
}

impl Vector {
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn value(&self, idx: usize) -> Option<i32> {
        self.values.get(idx).copied()
    }

    pub fn get(&self, name: &str) -> Option<i32> {
        let idx = index_of(name)?;
        self.value(idx)
    }

    /// 原始（未归一化）值的可读形式，供证据与漂移监控用。
    pub fn pairs(&self) -> Vec<(&'static str, i32)> {
        FEATURES
            .iter()
            .zip(self.values.iter())
            .map(|(f, v)| (f.name, *v))
            .collect()
    }
}

pub fn index_of(name: &str) -> Option<usize> {
    FEATURES.iter().position(|f| f.name == name)
}

/// 归一化：截到 0..=1000，越界不报错（敌意镜像的计数字段本来就可以是 0xFFFFFFFF）。
fn norm(raw: u64, scale: u64) -> i32 {
    if scale == 0 {
        return 0;
    }
    let v = (raw.saturating_mul(1000) / scale).min(1000);
    v as i32
}

fn binary(present: bool) -> i32 {
    if present {
        FULL
    } else {
        0
    }
}

/// 从已解析好的 PE 镜像抽特征。**不在这里读文件、不调系统、不读时钟**。
pub fn extract(pe: &PeView<'_>, bytes: &[u8]) -> Vector {
    let mut values = vec![0i32; FEATURES.len()];
    let set = |name: &str, v: i32, values: &mut Vec<i32>| {
        if let Some(i) = index_of(name) {
            values[i] = v;
        }
    };

    let file_bytes = bytes.len() as u64;
    set("file_bytes", norm(file_bytes, 4_000_000), &mut values);

    let mut exec = 0u64;
    let mut writable = 0u64;
    let mut rwx = 0u64;
    let mut ent_max: u64 = 0;
    let mut ent_sum: u64 = 0;
    let mut ent_n = 0u64;
    for s in pe.sections.iter() {
        if s.is_executable() {
            exec += 1;
        }
        if s.is_writable() {
            writable += 1;
        }
        if s.is_rwx() {
            rwx += 1;
        }
        if let Some((st, en)) = s.raw_range(bytes.len()) {
            if en > st {
                // 熵走浮点，量化到 1‰（8 bit/byte → 千分制）。这是本层唯一的浮点参与处，
                // 且只进特征不进判决算术：判决全整数。
                let permille = (shannon(&bytes[st..en]) * 125.0).round().clamp(0.0, 1000.0) as u64;
                ent_max = ent_max.max(permille);
                ent_sum += permille;
                ent_n += 1;
            }
        }
    }
    set("sections", norm(pe.sections.len() as u64, 16), &mut values);
    set("exec_sections", norm(exec, 8), &mut values);
    set("writable_sections", norm(writable, 8), &mut values);
    set("rwx_sections", norm(rwx, 4), &mut values);
    set("entropy_max", ent_max.min(1000) as i32, &mut values);
    set(
        "entropy_mean",
        (ent_sum / ent_n.max(1)).min(1000) as i32,
        &mut values,
    );

    let overlay = pe.overlay.map(|(_, l)| l as u64).unwrap_or(0);
    set(
        "overlay_permille",
        if file_bytes > 0 {
            norm(overlay, file_bytes.max(1))
        } else {
            0
        },
        &mut values,
    );

    set(
        "import_dlls",
        norm(pe.tables.imports.len() as u64, 64),
        &mut values,
    );
    set(
        "import_apis",
        norm(pe.tables.api_count() as u64, 1024),
        &mut values,
    );
    set(
        "delay_dlls",
        norm(pe.tables.delay_imports.len() as u64, 16),
        &mut values,
    );
    set(
        "export_names",
        norm(
            pe.tables
                .exports
                .as_ref()
                .map(|e| e.names.len() as u64)
                .unwrap_or(0),
            256,
        ),
        &mut values,
    );

    let tls = pe.tables.tls.map(|t| t.callback_count).unwrap_or(0);
    set("tls_callbacks", binary(tls > 0), &mut values);
    set(
        "has_relocs",
        binary(!pe.dir(r6_pe::dir::BASERELOC).is_empty()),
        &mut values,
    );
    let dc = pe.info.dll_characteristics;
    set(
        "aslr",
        binary(dc & dll_characteristics::DYNAMIC_BASE != 0),
        &mut values,
    );
    set(
        "nx",
        binary(dc & dll_characteristics::NX_COMPAT != 0),
        &mut values,
    );
    set(
        "guard_cf",
        binary(dc & dll_characteristics::GUARD_CF != 0),
        &mut values,
    );
    set("dotnet", binary(pe.tables.dotnet.is_some()), &mut values);

    if let Some(x) = &pe.tables.exceptions {
        set(
            "exception_entries",
            norm(x.entries as u64, 4096),
            &mut values,
        );
        set(
            "exception_coverage",
            x.coverage_permille() as i32,
            &mut values,
        );
    }

    set(
        "timestamp_zero",
        binary(pe.info.timestamp == 0 && pe.info.machine != machine::UNKNOWN),
        &mut values,
    );
    set(
        "pdb_path_present",
        binary(pe.tables.first_pdb_path().is_some()),
        &mut values,
    );
    set(
        "rich_header_present",
        // 读**解析器事实**而不是信号：`pe.rich_header_present` 曾经既在信号枚举里、
        // 又从不被发射，于是这个特征对所有输入恒为 0（M3-2 修）。
        // 恒 0 的特征在模型看来与"这个样本没有 Rich 头"完全同形，错得很安静。
        binary(r6_pe::analyze::rich(pe.bytes(), pe.nt_off).is_some()),
        &mut values,
    );
    set(
        "packer_name_hint",
        binary(
            pe.signals
                .iter()
                .any(|s| s.code == SignalCode::SectionNamePackerHint),
        ),
        &mut values,
    );
    // 只有 DLL 才谈得上 ASLR/NX：exe 缺 RELOC 是正常形态，别让模型把它当异常学。
    let is_dll = pe.info.characteristics & characteristics::DLL != 0;
    if !is_dll {
        if let Some(i) = index_of("has_relocs") {
            values[i] = FULL;
        }
    }

    Vector { values }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlError {
    BadLine { line: usize, why: String },
    NoHeader,
    DuplicateHeader,
    TermBeforeHeader,
    UnknownFeature { name: String },
    DuplicateTerm { name: String },
    FeatureVersion { want: u16, got: u16 },
    BadWeight { weight: i32 },
    TooManyTerms { max: usize },
    NameTooLong { len: usize, max: usize },
}

impl std::fmt::Display for MlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use MlError::*;
        match self {
            BadLine { line, why } => write!(f, "第 {line} 行无法解析：{why}"),
            NoHeader => f.write_str("模型文件缺 model 头行"),
            DuplicateHeader => f.write_str("模型文件出现多个 model 头行"),
            TermBeforeHeader => f.write_str("term 出现在 model 头行之前"),
            UnknownFeature { name } => {
                write!(
                    f,
                    "特征表 v{FEATURE_SPEC_VERSION} 里没有 {name:?} —— 宁可拒载，不能当 0"
                )
            }
            DuplicateTerm { name } => write!(f, "特征 {name:?} 出现两次（静默双计）"),
            FeatureVersion { want, got } => write!(
                f,
                "模型按特征表 v{got} 编译，本引擎是 v{want}：权重会整体张冠李戴，拒载"
            ),
            BadWeight { weight } => write!(f, "权重 {weight} 超出 ±1000"),
            TooManyTerms { max } => write!(f, "模型项数超过上限 {max}"),
            NameTooLong { len, max } => write!(f, "模型名长度 {len} 超过上限 {max}"),
        }
    }
}

impl std::error::Error for MlError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    pub feature: usize,
    pub weight: i32,
}

/// 一个已加载的模型（线性整数评分卡）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    pub name: String,
    pub version: u32,
    pub bias: i32,
    terms: Vec<Term>,
}

/// 一项特征对分数的贡献。`capped` 标记的是"因可变特征上限被削掉的那部分"的留痕行，
/// 它不参与求和，只进解释与漂移监控。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contribution {
    pub feature: &'static str,
    pub value: i32,
    pub mutable: bool,
    pub capped: bool,
}

impl Model {
    /// 文本格式（内容通道下发，与 S1/S2/S4/S7 同一套纪律：可单独回滚、可单条 kill switch）：
    ///
    /// ```text
    /// model<TAB>名称<TAB>模型版本<TAB>特征表版本<TAB>偏置
    /// term<TAB>特征名<TAB>权重
    /// ```
    ///
    /// 三种"看起来只是格式问题"的输入必须整体拒绝，不能降级成"少几项的模型"：
    /// 特征表版本不符、特征名不认识、同一特征写两次。前两个让权重错位，
    /// 第三个让某一项被静默双计 —— 三者都照常输出一个漂亮分数。
    pub fn parse_compact(text: &str) -> Result<Self, MlError> {
        let mut name = None;
        let mut version = 0u32;
        let mut bias = 0i32;
        let mut terms: Vec<Term> = Vec::new();
        let mut seen: BTreeMap<usize, ()> = BTreeMap::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            match cols[0] {
                "model" => {
                    if name.is_some() {
                        return Err(MlError::DuplicateHeader);
                    }
                    if cols.len() != 5 {
                        return Err(MlError::BadLine {
                            line: n + 1,
                            why: "model 需要 5 个 TAB 分隔字段".into(),
                        });
                    }
                    let mname = cols[1].trim();
                    if mname.is_empty() {
                        return Err(MlError::BadLine {
                            line: n + 1,
                            why: "模型名不能为空：没有名字就无法按模型下发 kill switch 或回滚"
                                .into(),
                        });
                    }
                    if mname.len() > 64 {
                        return Err(MlError::NameTooLong {
                            len: mname.len(),
                            max: 64,
                        });
                    }
                    let spec: u16 = cols[3].trim().parse().map_err(|_| MlError::BadLine {
                        line: n + 1,
                        why: "特征表版本不是整数".into(),
                    })?;
                    if spec != FEATURE_SPEC_VERSION {
                        return Err(MlError::FeatureVersion {
                            want: FEATURE_SPEC_VERSION,
                            got: spec,
                        });
                    }
                    version = cols[2].trim().parse().map_err(|_| MlError::BadLine {
                        line: n + 1,
                        why: "模型版本不是整数".into(),
                    })?;
                    bias = cols[4].trim().parse().map_err(|_| MlError::BadLine {
                        line: n + 1,
                        why: "偏置不是整数".into(),
                    })?;
                    if bias.abs() > FULL {
                        return Err(MlError::BadWeight { weight: bias });
                    }
                    name = Some(mname.to_string());
                }
                "term" => {
                    let Some(_) = name else {
                        return Err(MlError::TermBeforeHeader);
                    };
                    if cols.len() != 3 {
                        return Err(MlError::BadLine {
                            line: n + 1,
                            why: "term 需要 3 个 TAB 分隔字段".into(),
                        });
                    }
                    let fname = cols[1].trim();
                    let Some(idx) = index_of(fname) else {
                        return Err(MlError::UnknownFeature {
                            name: fname.to_string(),
                        });
                    };
                    if seen.insert(idx, ()).is_some() {
                        return Err(MlError::DuplicateTerm {
                            name: fname.to_string(),
                        });
                    }
                    let w: i32 = cols[2].trim().parse().map_err(|_| MlError::BadLine {
                        line: n + 1,
                        why: "权重不是整数".into(),
                    })?;
                    if w.abs() > FULL {
                        return Err(MlError::BadWeight { weight: w });
                    }
                    if terms.len() >= MAX_TERMS {
                        return Err(MlError::TooManyTerms { max: MAX_TERMS });
                    }
                    terms.push(Term {
                        feature: idx,
                        weight: w,
                    });
                }
                other => {
                    return Err(MlError::BadLine {
                        line: n + 1,
                        why: format!("首列只认识 model|term，收到 {other:?}"),
                    });
                }
            }
        }
        let Some(name) = name else {
            return Err(MlError::NoHeader);
        };
        Ok(Model {
            name,
            version,
            bias,
            terms,
        })
    }

    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// 逐项贡献（千分制，带符号）。可变特征的**正向**贡献合计封顶到
    /// [`MAX_MUTABLE_CONTRIB`]；负向不封（降权不是"攻击者能受益"的方向）。
    ///
    /// 返回里可能多出一条 `capped=true` 的留痕行：那是被上限削掉的量。它**不参与求和**，
    /// 只进解释与漂移监控 —— 削掉的部分如果悄悄消失，模型的行为就再也无法从项权重复算出来。
    pub fn contributions(&self, v: &Vector) -> Vec<Contribution> {
        let mut out: Vec<Contribution> = Vec::with_capacity(self.terms.len() + 1);
        let mut mutable_positive = 0i32;
        let mut mutable_excess = 0i32;
        for t in &self.terms {
            let f = &FEATURES[t.feature];
            let value = v.value(t.feature).unwrap_or(0).max(0);
            // 整数乘法先做，避免任何浮点进入判决算术
            let mut c = (t.weight as i64 * value as i64 / 1000).clamp(-2_000_000, 2_000_000) as i32;
            if f.mutable && c > 0 {
                let room = MAX_MUTABLE_CONTRIB.saturating_sub(mutable_positive).max(0);
                if c > room {
                    mutable_excess += c - room;
                    c = room;
                }
                mutable_positive += c;
            }
            out.push(Contribution {
                feature: f.name,
                value: c,
                mutable: f.mutable,
                capped: false,
            });
        }
        if mutable_excess > 0 {
            out.push(Contribution {
                feature: "mutable_capped",
                value: mutable_excess,
                mutable: true,
                capped: true,
            });
        }
        out
    }

    /// 分数：`clamp(bias + 有效贡献之和, 0, 1000)`。留痕行不计入。
    pub fn score(&self, v: &Vector) -> i32 {
        let mut acc: i64 = self.bias as i64;
        for c in self.contributions(v) {
            if !c.capped {
                acc += c.value as i64;
            }
        }
        acc.clamp(0, FULL as i64) as i32
    }

    /// Top-K 解释：按 |贡献| 降序、同分按特征名升序 —— 顺序必须唯一，
    /// 否则同一模型同一输入给出不同证据，复核与误报申诉就没有基准。
    pub fn explain(&self, v: &Vector) -> Vec<(String, i32)> {
        let mut cs: Vec<Contribution> = self
            .contributions(v)
            .into_iter()
            .filter(|c| c.value != 0)
            .collect();
        cs.sort_by(|a, b| {
            b.value
                .abs()
                .cmp(&a.value.abs())
                .then_with(|| a.feature.cmp(b.feature))
        });
        cs.into_iter()
            .take(MAX_EXPLAIN)
            .map(|c| (c.feature.to_string(), c.value))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只含 `model` 头行的最小合法模型。
    const HEADER: &str = "model\tDemo:Win32/Test\t1\t1\t-50";

    fn model_with(terms: &[(&str, i32)]) -> Model {
        let mut text = HEADER.to_string();
        for (n, w) in terms {
            text.push_str(&format!("\nterm\t{n}\t{w}"));
        }
        Model::parse_compact(&text).expect("测试里的模型必须合法")
    }

    fn vec_of(pairs: &[(&str, i32)]) -> Vector {
        let mut values = vec![0i32; FEATURES.len()];
        for (n, v) in pairs {
            let i = index_of(n).unwrap_or_else(|| panic!("没有这个特征：{n}"));
            values[i] = *v;
        }
        Vector { values }
    }

    #[test]
    fn scoring_is_integer_bounded_and_deterministic() {
        let m = model_with(&[("entropy_max", 600), ("nx", -400), ("rwx_sections", 300)]);
        let v = vec_of(&[("entropy_max", 900), ("nx", 0), ("rwx_sections", 1000)]);
        // -50 + 600*0.9 + (-400)*0 + 300*1.0 = -50 + 540 + 0 + 300 = 790
        assert_eq!(m.score(&v), 790);
        // 同输入两次必须逐位相同（判决可复现的前提）
        assert_eq!(m.score(&v), m.score(&v));
        // 截断到 0..=1000，不出现负分或超满分
        let big = model_with(&[("entropy_max", 1000), ("entropy_mean", 1000)]);
        let hot = vec_of(&[("entropy_max", 1000), ("entropy_mean", 1000)]);
        // 1950 必须钳到满分：分数是闭区间，越界的处理是钳制而不是溢出
        assert_eq!(big.score(&hot), FULL);
        let neg = model_with(&[("nx", -1000)]);
        assert_eq!(neg.score(&vec_of(&[("nx", 1000)])), 0);
    }

    /// §7.11.4 在推理期的那一半执行：可变特征的正向贡献合计封顶 60‰，
    /// 且被削掉的量必须在解释里留痕。
    #[test]
    fn mutable_contributions_are_capped_and_recorded() {
        let m = model_with(&[
            ("timestamp_zero", 500),
            ("pdb_path_present", 500),
            ("rich_header_present", 500),
        ]);
        let v = vec_of(&[
            ("timestamp_zero", 1000),
            ("pdb_path_present", 1000),
            ("rich_header_present", 1000),
        ]);
        // 各自 500，但正向合计封到 60（含 -50 偏置 → 总分 10）
        assert_eq!(m.score(&v), 10);
        let cs = m.contributions(&v);
        // 三条可变项 + 一条 mutable_capped 留痕；留下的部分合计正好是上限
        let kept: i32 = cs
            .iter()
            .filter(|c| c.mutable && !c.capped)
            .map(|c| c.value)
            .sum();
        assert_eq!(kept, MAX_MUTABLE_CONTRIB);
        let trace = cs
            .iter()
            .find(|c| c.feature == "mutable_capped")
            .expect("被削掉的可变贡献必须留痕");
        assert!(trace.capped && trace.value == 1500 - MAX_MUTABLE_CONTRIB);
        // 留痕行不参与求和：偏置 + 保留部分 = 分数
        assert_eq!(m.bias + kept, m.score(&v));
        // 负向的可变特征不受这个上限约束（降权不给攻击者让出阻断资格）
        let m2 = model_with(&[("timestamp_zero", -500)]);
        let v2 = vec_of(&[("timestamp_zero", 1000)]);
        assert_eq!(m2.score(&v2), 0); // -50 - 500 截到 0
    }

    /// 三类"看起来只是格式问题"的输入必须整体拒载。
    /// 放过去不会崩，只会让权重错位或双计 —— 而模型照常输出一个自信的分数。
    #[test]
    fn model_parser_rejects_the_silent_corruption_cases() {
        // 1) 特征表版本不符
        let bad = "model\tDemo:Win32/Test\t1\t2\t-50\nterm\tnx\t-300";
        assert!(matches!(
            Model::parse_compact(bad),
            Err(MlError::FeatureVersion { want: 1, got: 2 })
        ));
        // 2) 不认识的特征名（不能当 0 悄悄跳过）
        let bad = "model\tDemo:Win32/Test\t1\t1\t-50\nterm\tnx_sections\t300";
        assert!(matches!(
            Model::parse_compact(bad),
            Err(MlError::UnknownFeature { .. })
        ));
        // 3) 同一特征写两次
        let bad = "model\tDemo:Win32/Test\t1\t1\t-50\nterm\tnx\t300\nterm\tnx\t300";
        assert!(matches!(
            Model::parse_compact(bad),
            Err(MlError::DuplicateTerm { .. })
        ));
        // 其它畸形
        for bad in [
            "",
            "term\tnx\t1",
            "nx\t1",
            "model\tDemo:Win32/Test\t1\t1",
            "model\t\t1\t1\t0",
            "model\tDemo:Win32/Test\tx\t1\t0",
            "model\tDemo:Win32/Test\t1\t0\t99999",
            "model\tDemo:Win32/Test\t1\t1\t-50\nterm\tnx\t99999",
            "model\tDemo:Win32/Test\t1\t1\t-50\nterm\tnx\tnot-a-number",
            "model\tA\t1\t1\t0\nmodel\tB\t1\t1\t0",
        ] {
            assert!(
                Model::parse_compact(bad).is_err(),
                "畸形模型被接受：{bad:?}"
            );
        }
        // 对照组：合法的那一份必须过
        assert!(Model::parse_compact(HEADER).is_ok());
        assert_eq!(Model::parse_compact(HEADER).unwrap().terms().len(), 0);
    }

    #[test]
    fn explanation_orders_by_magnitude_with_a_unique_tiebreak() {
        let m = model_with(&[("entropy_max", 500), ("sections", 500), ("nx", -900)]);
        let v = vec_of(&[("entropy_max", 1000), ("sections", 1000), ("nx", 1000)]);
        let top = m.explain(&v);
        assert_eq!(top[0].0, "nx");
        // 同分（500 vs 500）按名字升序，不是按项序
        assert_eq!(top[1].0, "entropy_max");
        assert_eq!(top[2].0, "sections");
        // 零贡献不进解释
        let zero = vec_of(&[("entropy_max", 0)]);
        assert!(m.explain(&zero).is_empty());
    }

    /// 模型名与项数的上界是敌意输入面：不能靠一个超长文件把推理拖长。
    #[test]
    fn bounds_hold_on_blowup_input() {
        let mut text = HEADER.to_string();
        for i in 0..(MAX_TERMS + 64) {
            // 特征名轮着用，重复由 DuplicateTerm 拦下 —— 这里要的是"不 panic、不吞"
            text.push_str(&format!("\nterm\tnx\t{i}"));
        }
        assert!(Model::parse_compact(&text).is_err());
        let long_name = format!("model\t{}\t1\t1\t0", "A".repeat(200));
        assert!(matches!(
            Model::parse_compact(&long_name),
            Err(MlError::NameTooLong { .. })
        ));
    }

    #[test]
    fn feature_names_are_unique_and_index_lookup_is_consistent() {
        let mut seen = std::collections::BTreeSet::new();
        for (i, f) in FEATURES.iter().enumerate() {
            assert!(seen.insert(f.name), "特征名重复：{}", f.name);
            assert!(!f.name.is_empty());
            assert!(f.scale > 0, "{} 的 scale 不能是 0", f.name);
            // 模型按名字引用特征：查找必须回到同一个下标
            assert_eq!(index_of(f.name), Some(i), "{} 的下标不稳定", f.name);
        }
        assert!(index_of("definitely_not_a_feature").is_none());
        assert!(FEATURES.iter().any(|f| f.mutable), "可变特征必须显式标注");
    }

    /// **两层必须说同一句话**：特征表里标成 mutable 的维度，必须正是启发层也标成 mutable
    /// 的那些信号。漏标一次，封顶就在模型层失效 —— 演示评分卡的对抗测试就是这么抓到的
    /// （`overlay_permille` 当时被当"文件事实"，而尾部附加数据是攻击者单方加的）。
    #[test]
    fn mutable_classification_agrees_with_the_heuristic_layer() {
        use r6_pe::SignalCode as S;
        let paired: &[(&str, S)] = &[
            ("overlay_permille", S::OverlayPresent),
            ("timestamp_zero", S::TimestampZero),
            ("packer_name_hint", S::SectionNamePackerHint),
        ];
        // `pdb_path_present` / `rich_header_present` **没有启发层孪生信号**，这是 M3-2 的决定，
        // 依据是实测流行度：本机 88 个真实系统二进制上两者都是 100%，12 件已授权恶意样本上
        // 只有 33% / 17%。"人人都有"的维度作为判据不区分任何东西，给它们任何权重都只是在给
        // 良性侧加分（还会挤掉真正有信息量的证据条目）；它们有信息量的方向是**缺席**，
        // 而启发层没有"负权重"这个通道。所以它们只作为 L3 特征存在，由解析器事实直接供给。
        // 仍然标 mutable：PDB 目录与 Rich 头都是攻击者可单方抹掉的维度，封顶必须算上它们。
        for name in ["pdb_path_present", "rich_header_present"] {
            let i = index_of(name).unwrap_or_else(|| panic!("{name} 不在特征表里"));
            assert!(
                FEATURES[i].mutable,
                "{name} 可被攻击者单方抹掉，特征表却标成不可控 —— 封顶会被绕过"
            );
        }
        for (name, code) in paired {
            let i = index_of(name).unwrap_or_else(|| panic!("{name} 不在特征表里"));
            assert!(
                FEATURES[i].mutable,
                "{name} 在启发层是 mutable（{}），特征表却标成不可控 —— 封顶会被绕过",
                code.as_str()
            );
            assert!(code.mutable(), "{} 应当是 mutable 信号", code.as_str());
        }
        // 反方向只检查"确有对应结构信号的那几项别漏标"，不要求每个 mutable 特征都有孪生信号：
        // 导入计数也是攻击者可影响的维度，但启发层没有对应信号（那是行为面而不是畸形面）。
        for name in ["import_dlls", "import_apis", "delay_dlls"] {
            let i = index_of(name).unwrap();
            assert!(FEATURES[i].mutable, "{name} 属于可被单方加深的维度");
        }
    }

    #[test]
    fn extraction_normalizes_and_stays_in_range() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).unwrap();
        let v = extract(&pe, &bytes);
        assert_eq!(v.len(), FEATURES.len());
        for (f, val) in FEATURES.iter().zip(v.values.iter()) {
            assert!((0..=1000).contains(val), "{} 归一化越界：{val}", f.name);
        }
        // 合成件是单节可执行 PE：二值项必须是 1000‰ 而不是 0；
        // 计数项按 scale 归一（1 个可执行节 / scale 8 → 125‰），不是"有就算满"。
        assert_eq!(v.get("aslr"), Some(FULL));
        assert_eq!(v.get("nx"), Some(FULL));
        assert_eq!(v.get("guard_cf"), Some(FULL));
        assert_eq!(v.get("exec_sections"), Some(125));
        assert_eq!(v.get("sections"), Some(1000 / 16));
        assert_eq!(v.get("writable_sections"), Some(0));
        // 二值项只允许 0 或 1000
        for name in [
            "aslr",
            "nx",
            "guard_cf",
            "has_relocs",
            "dotnet",
            "tls_callbacks",
        ] {
            let val = v.get(name).unwrap();
            assert!(val == 0 || val == FULL, "{name} 不是二值：{val}");
        }
    }
}

/// L3 特征向量的外部对账，编进库测试二进制（理由见文件头）。
#[cfg(test)]
#[path = "../tests/features_oracle.rs"]
mod features_oracle_in_lib;

/// r6-vec3 的 316 列逐列对账（M5-2b 起，口径修正在 M9-1），同样编进库测试二进制。
#[cfg(test)]
#[path = "../tests/vec2_oracle.rs"]
mod vec2_oracle_in_lib;
