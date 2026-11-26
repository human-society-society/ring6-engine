//! `r6-vecdyn` 的 Rust 抽取器 —— 融合模型布局：静态辅助段 + L4 仿真执行事实 + 内嵌云库。
//!
//! 口径文档：`docs/动态特征语料-schema与采集标注流程-2026-11-21.md` §3。
//! 布局资产由 `tools/gen_vecdyn_layout.py` 从**单一来源**生成（TSV + names 逐行同源），
//! 本模块的列顺序必须与它一致 —— 测试逐行比对。
//!
//! ## 这个布局为什么与前两个不同
//!
//! - `r6-vec3`（316 维）与 `r6-vec1220`（1220 维）**全是静态特征**。
//!   `grep emu|sandbox|behavior crates/r6-ml/src/` 在加入本模块前零命中。
//! - 本布局的主干是**仿真执行事实**：这份 PE 跑起来会调哪些 API、会碰哪些内存、
//!   有没有取回并执行过代码块。**它与工具链无关** —— 换 gcc/MSVC 编译，
//!   静态指纹全变，而"这段代码调用了哪些 API"不变。
//!   这正是 `docs/判据几何-理论框架-2026-11-20.md` 命题 1 指向的方向：
//!   把决策依据从 K（工具链）挪到 K⊥Y|C 那一侧。
//!
//! ## 输入面必须是纯 Content 面
//!
//! `crates/r6-engine/src/model_gate.rs::InputSurface` 三档：
//! `Metadata`（改它不必改行为 ⇒ 永不给确证）、`Content`（改它就得改内容）、
//! `Behavior`（改它就得改行为）。**只有 `Content` 面的模型能拿确证级**
//! （model_gate 第一关）。
//!
//! - `emu.*` 是**文件字节的确定性函数**（同一份字节永远给同一份仿真结果），
//!   改出不同的 API 调用序列必须改代码逻辑 ⇒ `Content` 面 ✔
//! - 外部沙箱证据（`beh.*`）是真实系统上的观测 ⇒ `Behavior` 面 ✘（**不进本布局**）
//! - 联网实时查第三方 API 是外部信息 ⇒ ✘（**不进本布局**）
//!
//! ## 缺席 ≠ 0
//!
//! "这一件没跑仿真"与"这一件的动态计数是 0"是**两件事**。
//! 前者由 `mask.emu_ran` 表达，后者才是特征值。把缺席当 0 喂进模型 =
//! 让模型把"没观测到"读成"观测到没有" —— 这正是 v7 训练期污染的同一种错误
//! 在动态面上的复刻（schema 铁律 2）。
//!
//! ## 停机归因不是恶意性
//!
//! `emu.stop.*` 描述的是**仿真器自己的处境**（我们解不出来 / 预算用尽），
//! 不是样本在做什么坏事。它作为特征的价值在于**归因**：
//! 区分"我们解不出来"与"样本在做坏事"。
//! 训练时若发现模型靠这 9 列区分良恶 ⇒ **训练集有问题**（两侧仿真能力不对等），
//! 必须记 GAP，不得当成有效特征。

#![forbid(unsafe_code)]

use r6_emu::emu::{AntiKind, Outcome, Trigger};

/// 布局 id。写进模型文件，装载时逐字比对。
pub const LAYOUT: &str = "r6-vecdyn";

/// 工具链中立子集布局 id。列集 = 全量 − 指纹列（见 `layouts/r6-vecdyn.fingerprint.txt`）。
pub const LAYOUT_NT: &str = "r6-vecdyn-nt";

/// 抽取器契约 id。改任何一列的语义都要升这个号 —— 它是「改义不改名」唯一可机器判定的锚点。
pub const EXTRACTOR_ID: &str = "vecdyn@1";

/// 维数契约。权威是 `layouts/r6-vecdyn.tsv`，这里写死一份是为了让「TSV 改了维数」
/// 在 debug 构建里立刻炸，而不是让模型拿到 110/112 维的向量。
pub const N_DIMS: usize = 111;

/// 列名全文（`include_str!` 编译期内置，与 `gen_vecdyn_layout.py` 同源）。
pub const NAMES: &str = include_str!("../layouts/r6-vecdyn.names.txt");

/// 攻击者可单方改写的列。
///
/// **当前为空，且这是有理由的空，不是"忘了填"**：
///
/// 判据是 `crates/r6-ml/src/elfvec.rs` 用的那一条 ——
/// **改写它不需要重写代码，也不会让文件跑不起来**。
/// 按这条判据，本布局的每一列都过不了"可单方改写"这道：
///
/// - `emu.api.*` / `emu.trig.*` / `emu.anti.*` / `emu.dump.*` / `emu.flag.*` / `emu.scale.*`：
///   要改出不同的 API 调用序列、不同的触发器、不同的取回块，
///   必须**改写代码逻辑**（改了就跑出别的行为）⇒ 对抗成本 > 功能损失（P2）⇒ 不可变。
/// - `emu.stop.*`：描述仿真器的处境，不描述样本；同样要改代码才可能改。
/// - `mask.*`：掩码是"有没有观测到"，不是被攻击者单方改写的字段。
///
/// ⚠️ **但这张表要逐列登记，不整段打包**。理由同 `vec1220_sig` 那 24 列：
/// 一张表说"整段不可变"会掩盖其中某几列其实是易变字段。
/// `st.*`（静态辅助段）落地时，它的每一列必须**逐个**出现在这个表里 ——
/// 工具链敏感列（节名/时间戳/Rich header/调试目录）仍然是可变的。
///
/// 另一个后果：全部列不可变 ⇒ 模型的正向依据不落在可控列上 ⇒
/// `rests_only_on_mutable()` 恒为 false ⇒ 模型可以拿确证级。
/// 这与 `model_gate` 第一关（输入面必须是 `Content`）是**两件不同的事**，
/// 前者说"依据不可被廉价改写"，后者说"输入不是元数据面"，两者都要过。
pub const MUTABLE_COLUMNS: &[&str] = &[];

/// 融合抽取器的输入。
///
/// 与前两个布局的差别：它们只要 `(&PeView, &[u8], Option<i64>)`，
/// 而本布局要**动态观测**，装不进那个签名 —— 所以布局注册表加了第三种抽取器形态
/// （`layouts::DynExtractor`）。
pub struct DynInputs<'a> {
    /// L4 仿真结果。`None` = **这一轮没跑仿真**（不是"跑完没发现"）。
    pub emu: Option<&'a Outcome>,
    /// 内嵌云库对**本文件**的事实。`None` = 云库不可得（缺席，由掩码表达）。
    pub cloud: Option<&'a CloudFacts>,
}

/// 内嵌云库对单个文件的事实。
///
/// 只接受**内容派生**的云结论（sha256 / 内容派生的情报）。
/// 联网实时查第三方 API 的结果**不进这里** —— 它不是内容的函数，
/// 会破坏 `InputSurface::Content` 的论证（见模块头）。
#[derive(Debug, Clone, Default)]
pub struct CloudFacts {
    /// 云库判定命中。
    pub hit: bool,
    /// 云库给出的置信度，千分制。
    pub confidence_permille: u16,
}

/// 融合布局永不该走 PE 结构抽取路径。这里给一个**会 panic** 的占位而不是返回空：
/// 返回空向量会被下游当成"这个文件没有特征"——一个**看起来像分数**的返回值，
/// 比 panic 更难发现（分数的意义无人能解释）。
///
/// 真正的路径是 [`extract`]，由布局注册表的 `dyn_extractor` 字段挂上。
pub fn panic_extractor(_pe: &r6_pe::PeView<'_>, _bytes: &[u8], _now: Option<i64>) -> Vec<i64> {
    panic!("r6-vecdyn 是融合布局，必须走 dyn_extractor（仿真执行事实不在 PE 字节里）")
}

/// log2 桶：把任意大的计数压成 0..=9 的有序小整数。
///
/// 口径（schema §3.6，**全局唯一**，所有计数/规模列共用）：
/// `0`=0；`1`=1；`2`=2..3；`3`=4..7；`4`=8..15；`5`=16..31；`6`=32..63；
/// `7`=64..127；`8`=128..255；`9`=256+。**饱和，不溢出。**
///
/// 为什么不直接给原始计数：GBDT 的分裂阈值是学出来的，原始计数的跨度
/// 从 0 到几十万，树要分裂很多层才切得开；桶化后每一档都有样本，分裂点才落在有意义的区间。
#[inline]
pub fn log2_bucket(n: u64) -> i64 {
    match n {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        16..=31 => 5,
        32..=63 => 6,
        64..=127 => 7,
        128..=255 => 8,
        _ => 9,
    }
}

/// 千分制 ÷10 ⇒ 0..100（熵、占比这类 0..1000 的量）。
#[inline]
fn permille_to_hundred(v: u16) -> i64 {
    (v as i64) / 10
}

/// API 名集合的 64 位哈希指示位。
///
/// 口径（schema §3.4）：对 `api_calls` 的**每个键名**算 `sha256(name)`，
/// 取摘要前 8 字节当 u64，**OR 语义**（同一位被多个名字命中仍置 1）——
/// 它表达的是"集合里有没有"，不是"有多少次"。
///
/// 为什么用 hashing trick 而不是固定 API 词表：
/// 词表要语料派生，而语料要等采集器；hashing trick **不需要语料**就能定维度与口径，
/// 可以立刻开工。代价是位冲突（64 位上放几百个名字会有碰撞），
/// 评估要不要换词表等语料到位后再做（schema §3.4）。
fn api_name_bits(name: &str) -> u64 {
    let hex = r6_hash::sha256(name.as_bytes()).hex();
    u64::from_str_radix(&hex[..16], 16).unwrap_or(0)
}

/// 抽取 `r6-vecdyn` 的向量。
///
/// 列序与 `layouts/r6-vecdyn.names.txt` **逐行一致**（由测试守住）。
///
/// `names` 是**目标布局**的列名表：
/// - 传全量表（`r6-vecdyn`）⇒ 返回 111 列；
/// - 传中立子集表（`r6-vecdyn-nt`）⇒ 返回该子集的列，**相对顺序与全量一致**。
///
/// 投影按**名字**做，不是按下标 —— 按下标投影的话，子集表里少一列，
/// 后面所有列会整体错位，而错位的表现是"分数照出、只是全错"。
pub fn extract(inputs: &DynInputs<'_>, names: &[&str]) -> Vec<i64> {
    let full = extract_full(inputs);
    if names.len() == N_DIMS {
        // 全量表：直接返回，省一次投影。
        return full;
    }
    let mut idx = Vec::with_capacity(names.len());
    let full_names = full_names();
    for n in names {
        match full_names.iter().position(|c| c == n) {
            Some(i) => idx.push(i),
            None => {
                // 名字表里有本布局没有的列 —— 这是**布局资产坏了**，
                // 不是"可以忽略的一列"。补 0 会让该维变成"恒 0"，
                // 而恒 0 的维在树模型里等价于噪声列，模型照样能训。
                // 宁可整个拒掉。
                panic!("投影失败：列名 {n:?} 不在 r6-vecdyn 全量列表里（布局资产不一致）");
            }
        }
    }
    idx.into_iter().map(|i| full[i]).collect()
}

/// 全量列名（与 `layouts/r6-vecdyn.names.txt` 同源，由不变量测试比对）。
///
/// 用 `OnceLock` 缓存而不是每次解析：`include_str!` 进来的是字符串字面量，
/// 解析一次即可；`leak()` 会把内存永久泄漏，不该在扫描路径上用。
fn full_names() -> &'static Vec<&'static str> {
    static NAMES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        include_str!("../layouts/r6-vecdyn.names.txt")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|s| s.trim())
            .collect()
    })
}

fn extract_full(inputs: &DynInputs<'_>) -> Vec<i64> {
    let mut v: Vec<i64> = Vec::with_capacity(N_DIMS);

    // ── st.*（静态辅助段）──────────────────────────────────────────────
    // 当前**为空**：静态辅助段必须先剔除工具链敏感列才能定列（schema §3.10）。
    // 空段不留占位列 —— 补列后必须**重新训练模型**（维数变了 ⇒ 下标全变）。

    let o = inputs.emu;

    // ── emu.stop.*（9 列）──────────────────────────────────────────────
    // 描述仿真器的处境；`capability_gap` / `needs_dynamic_review` 是**我方边界**的旗标。
    let (mut not_emulable, mut load, mut decode, mut memory) = (0i64, 0i64, 0i64, 0i64);
    let (mut api_stop, mut budget_stop, mut halted) = (0i64, 0i64, 0i64);
    if let Some(o) = o {
        use r6_emu::emu::Stop::*;
        match &o.stop {
            NotEmulable { .. } => not_emulable = 1,
            Load { .. } => load = 1,
            Decode { .. } => decode = 1,
            Memory { .. } => memory = 1,
            Api { .. } => api_stop = 1,
            Budget { .. } => budget_stop = 1,
            Halted { .. } => halted = 1,
        }
        v.push(not_emulable);
        v.push(load);
        v.push(decode);
        v.push(memory);
        v.push(api_stop);
        v.push(budget_stop);
        v.push(halted);
        v.push(if o.stop.is_capability_gap() { 1 } else { 0 });
        v.push(if o.stop.needs_dynamic_review() { 1 } else { 0 });
    } else {
        // 没跑仿真 ⇒ 这些列**全 0**，且 `mask.emu_ran = 0`（缺席由掩码表达，不是 0 值）。
        v.extend_from_slice(&[0i64; 9]);
    }

    // ── emu.trig.*（11 列，log2 桶）───────────────────────────────────
    let mut trig = [0u64; 11];
    let mut anti = [0u64; 6];
    let mut api_failed_any = 0i64;
    let mut io_refused = 0i64;
    let mut inner_image = 0i64;
    if let Some(o) = o {
        for t in &o.triggers {
            match t {
                Trigger::ControlFlowLeftImage { .. } => trig[0] += 1,
                Trigger::ProtectUpgraded { .. } => trig[1] += 1,
                Trigger::SelfDecodingWrite { .. } => trig[2] += 1,
                Trigger::ApiCall { .. } => trig[3] += 1,
                Trigger::DynamicResolve { .. } => trig[4] += 1,
                Trigger::AntiAnalysis { kind, .. } => {
                    trig[5] += 1;
                    match kind {
                        AntiKind::CpuidVendor => anti[0] += 1,
                        AntiKind::TimingProbe => anti[1] += 1,
                        AntiKind::PebRead => anti[2] += 1,
                        AntiKind::SysInfoApi => anti[3] += 1,
                        AntiKind::DebuggerProbe => anti[4] += 1,
                        AntiKind::GlobalStateProbe => anti[5] += 1,
                    }
                }
                Trigger::DirectSyscall { .. } => trig[6] += 1,
                Trigger::InnerImage { .. } => {
                    trig[7] += 1;
                    inner_image = 1;
                }
                Trigger::IoRefused { .. } => {
                    trig[8] += 1;
                    io_refused = 1;
                }
                Trigger::ApiFailed { .. } => {
                    trig[9] += 1;
                    api_failed_any = 1;
                }
                Trigger::Refused { .. } => trig[10] += 1,
                // 2026-11-23 新增的进程意图事实只供动态分诊旁路，**不进**已锁定的
                // vecdyn 11 列布局；在这里显式丢弃，避免日后有人误加列导致模型错位。
                Trigger::ProcessHandleOpened { .. }
                | Trigger::ProcessNameCandidate { .. }
                | Trigger::ProcessTerminateRequested { .. }
                | Trigger::ProcessIdentityObserved { .. } => {}
            }
        }
    }
    for c in trig.iter() {
        v.push(log2_bucket(*c));
    }

    // ── emu.anti.*（6 列，log2 桶）────────────────────────────────────
    for c in anti.iter() {
        v.push(log2_bucket(*c));
    }

    // ── emu.api.*（66 列）──────────────────────────────────────────────
    let (mut total_calls, mut distinct, mut bits) = (0u64, 0u64, 0u64);
    if let Some(o) = o {
        for (name, n) in &o.api_calls {
            total_calls += *n as u64;
            distinct += 1;
            bits |= api_name_bits(name);
        }
    }
    v.push(log2_bucket(total_calls));
    v.push(log2_bucket(distinct));
    for i in 0..64 {
        v.push(((bits >> i) & 1) as i64);
    }

    // ── emu.dump.*（6 列）──────────────────────────────────────────────
    let (mut dcount, mut ecount, mut tbytes) = (0u64, 0u64, 0u64);
    let (mut max_ent, mut exec_max_ent) = (0u16, 0u16);
    if let Some(o) = o {
        dcount = o.dumps.len() as u64;
        for d in &o.dumps {
            tbytes += d.bytes.len() as u64;
            if d.entropy_permille > max_ent {
                max_ent = d.entropy_permille;
            }
            if d.executed {
                ecount += 1;
                if d.entropy_permille > exec_max_ent {
                    exec_max_ent = d.entropy_permille;
                }
            }
        }
    }
    v.push(log2_bucket(dcount));
    v.push(log2_bucket(ecount));
    v.push(log2_bucket(tbytes));
    v.push(permille_to_hundred(max_ent));
    v.push(permille_to_hundred(exec_max_ent));
    // 占比：执行块数 / 块数。分母为 0 时取 0（并由 `mask.emu_ran` 区分"没跑"）。
    let ratio_permille = if dcount == 0 {
        0
    } else {
        ((ecount as u128 * 1000) / dcount as u128) as u16
    };
    v.push(permille_to_hundred(ratio_permille));

    // ── emu.flag.*（6 列）──────────────────────────────────────────────
    if let Some(o) = o {
        v.push(if o.unpacked() { 1 } else { 0 });
        v.push(if o.direct_syscall() { 1 } else { 0 });
        v.push(if r6_emu::emu::executed_crypto_execution_chain(o) {
            1
        } else {
            0
        });
        v.push(api_failed_any);
        v.push(io_refused);
        v.push(inner_image);
    } else {
        v.extend_from_slice(&[0i64; 6]);
    }

    // ── emu.scale.*（4 列，log2 桶）───────────────────────────────────
    if let Some(o) = o {
        v.push(log2_bucket(o.steps));
        v.push(log2_bucket(o.instructions_decoded));
        v.push(log2_bucket(o.bytes_written));
        v.push(log2_bucket(o.pools as u64));
    } else {
        v.extend_from_slice(&[0i64; 4]);
    }

    // ── mask.*（3 列）─────────────────────────────────────────────────
    // 缺席在这里表达：emu_ran=0 ⇒ "这一轮没跑仿真"，与"跑了但计数是 0"是两件事。
    v.push(if o.is_some() { 1 } else { 0 });
    v.push(if o.map(|o| o.unpacked()).unwrap_or(false) { 1 } else { 0 });
    v.push(if inputs.cloud.is_some() { 1 } else { 0 });

    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trees::FeatureLayout;

    fn layout() -> FeatureLayout {
        FeatureLayout::parse_compact(crate::layouts::VECDYN_TSV).expect("内置的 r6-vecdyn 布局必须能解析")
    }

    #[test]
    fn names_and_tsv_are_line_for_line_the_same() {
        let l = layout();
        let names: Vec<&str> = NAMES.lines().map(str::trim_end).filter(|s| !s.is_empty()).collect();
        assert_eq!(
            names, l.features,
            "names.txt 与 TSV 不是逐行同源 —— 有一列被改过名或改过序"
        );
        assert_eq!(names.len(), N_DIMS, "维数契约与实际列数不符");
    }

    #[test]
    fn extracting_without_emu_yields_all_zero_but_the_mask_says_absent() {
        let v = extract(
            &DynInputs {
                emu: None,
                cloud: None,
            },
            &full_names(),
        );
        assert_eq!(v.len(), N_DIMS);
        // 掩码位：emu 没跑 ⇒ emu_ran=0、emu_unpacked=0、cloud_present=0
        assert_eq!(v[vecdyn_index("mask.emu_ran")], 0);
        assert_eq!(v[vecdyn_index("mask.emu_unpacked")], 0);
        assert_eq!(v[vecdyn_index("mask.cloud_present")], 0);
        // 其余全部 0 —— 但"没跑"这件事只由掩码位表达，不靠列值区分
        for (i, val) in v.iter().enumerate() {
            if i == vecdyn_index("mask.emu_ran") || i == vecdyn_index("mask.emu_unpacked") {
                continue;
            }
            assert_eq!(*val, 0, "缺席时第 {i} 列应为 0");
        }
    }

    #[test]
    fn cloud_presence_is_carried_by_its_own_mask() {
        let v = extract(
            &DynInputs {
                emu: None,
                cloud: Some(&CloudFacts {
                    hit: true,
                    confidence_permille: 900,
                }),
            },
            &full_names(),
        );
        assert_eq!(v[vecdyn_index("mask.cloud_present")], 1);
        assert_eq!(v[vecdyn_index("mask.emu_ran")], 0);
    }

    /// 投影守卫：中立子集布局的每一列，必须等于全量向量里**同名**的那一列。
    ///
    /// 这道测试守住的是"投影按名字做"这个实现选择：
    /// 按下标投影的话，子集表少一列 ⇒ 后面所有列整体错位，
    /// 而错位的表现是**分数照出、只是全错**（没人会去查）。
    #[test]
    fn projection_keeps_columns_aligned_by_name() {
        let full = extract(
            &DynInputs {
                emu: None,
                cloud: Some(&CloudFacts {
                    hit: true,
                    confidence_permille: 900,
                }),
            },
            &full_names(),
        );
        let nt: Vec<&str> = crate::layouts::VECDYN_NT_NAMES
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|s| s.trim())
            .collect();
        let sub = extract(
            &DynInputs {
                emu: None,
                cloud: Some(&CloudFacts {
                    hit: true,
                    confidence_permille: 900,
                }),
            },
            &nt,
        );
        assert_eq!(sub.len(), nt.len());
        for (i, n) in nt.iter().enumerate() {
            let j = full_names().iter().position(|c| c == n).expect("子集列必须在全量表里");
            assert_eq!(sub[i], full[j], "列 {n} 投影错位：子集第 {i} 列 vs 全量第 {j} 列");
        }
    }

    /// 中立子集必须**真的**少了列，而且少掉的正是指纹清单里的那些。
    #[test]
    fn the_neutral_layout_is_the_full_layout_minus_the_fingerprint() {
        let fp: Vec<&str> = crate::layouts::FINGERPRINT_NAMES
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|s| s.trim())
            .collect();
        assert!(!fp.is_empty(), "指纹清单不能为空（空清单会让中立布局等于全量布局）");
        let nt: Vec<&str> = crate::layouts::VECDYN_NT_NAMES
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|s| s.trim())
            .collect();
        assert_eq!(nt.len() + fp.len(), N_DIMS, "中立列 + 指纹列 ≠ 全量列");
        for c in &fp {
            assert!(!nt.contains(c), "指纹列 {c} 不该出现在中立布局里");
        }
    }

    #[test]
    fn log2_bucket_is_saturating_and_ordered() {
        assert_eq!(log2_bucket(0), 0);
        assert_eq!(log2_bucket(1), 1);
        assert_eq!(log2_bucket(2), 2);
        assert_eq!(log2_bucket(3), 2);
        assert_eq!(log2_bucket(4), 3);
        assert_eq!(log2_bucket(7), 3);
        assert_eq!(log2_bucket(8), 4);
        assert_eq!(log2_bucket(255), 8);
        assert_eq!(log2_bucket(256), 9);
        assert_eq!(log2_bucket(u64::MAX), 9, "桶必须饱和，不许溢出");
        // 单调不减
        for i in 1..=64u64 {
            assert!(log2_bucket(i) >= log2_bucket(i - 1));
        }
    }

    #[test]
    fn api_hash_bits_are_stable_and_or_semantics() {
        let a = api_name_bits("kernel32.dll!CreateFileW");
        let b = api_name_bits("kernel32.dll!CreateFileW");
        assert_eq!(a, b, "同一 API 名必须给出同一指示位（否则语料不可复现）");
        let c = api_name_bits("advapi32.dll!CryptEncrypt");
        assert_ne!(a, c, "不同 API 名不应总是同一位（否则整段退化成常数）");
    }

    #[test]
    fn column_index_lookup_is_by_name_not_by_hand_counting() {
        assert_eq!(vecdyn_index("emu.stop.not_emulable"), 0);
        assert_eq!(vecdyn_index("mask.emu_ran"), N_DIMS - 3);
        assert_eq!(vecdyn_index("mask.cloud_present"), N_DIMS - 1);
    }

    /// 按**名字**取下标。故意用名字查表而不是手数下标 ——
    /// 手数下标在中间插列时会静默错位，而名字查表会当场找不到。
    fn vecdyn_index(name: &str) -> usize {
        layout()
            .index_of(name)
            .unwrap_or_else(|| panic!("布局里没有这一列：{name}"))
    }
}
