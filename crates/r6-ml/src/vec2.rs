//! `r6-vec3` 的 Rust 向量化（服务侧的唯一实现，M5-2b 起，口径修正在 M9-1）。
//!
//! 模块名还叫 `vec2` 是历史（它是第二代向量化器），**当前布局 id 只有一个真源：[`LAYOUT`]**；
//! 布局的权威文件是 `crates/r6-ml/layouts/r6-vec3.tsv`（316 列）。本模块按**那个顺序**
//! 产出定点整数（×1000），由 [`crate::layouts::vec3_names`] 的对位测试钉住 —— 顺序错了
//! 不会报错，只会让模型看到一列被换到别处的向量，"分数偏低"且无人追查。
//!
//! 三条口径纪律：
//! 1. **每一列都要与训练侧同名同义**。训练侧读 EMBER 原始特征（`tools/ember_reader.py`），
//!    服务侧从我们自己的解析器算（本模块）。两侧名字相同、语义不同 = 训练/服务偏斜，
//!    而偏斜的表现是分数偏移、不报错。列语义的实测依据都写在注释里（含反例）。
//! 2. **定点在最后一步做**：先按 f64 算出与 Python 侧同一个实数，再 `floor(x·1000+0.5)`
//!    （对非负数与 Rust 的 `round` 等价、与 Python oracle 的写法逐位一致）。
//!    中间过程不引入任何量化，否则两侧比对的是两套舍入。
//! 3. **与 `tools/vec1_oracle.py` 逐列对账**（`tests/vec2_oracle.rs`）：这是唯一能发现
//!    "某列静默恒 0"的门 —— 本模块写出来之前的服务侧实现里，21 列就是这样死掉的
//!    （键名漂移、把 DLL 数当函数数、取整口径不同），而分数照常输出。
//!
//! 定点标度与阈值网格的等价性证明见 `tools/export_lgbm.py` 的注释：阈值取
//! `floor(t·1000)`、输入在 1/1000 网格上时，`x ≤ t` 与 `x_fixed ≤ floor(t·1000)` 等价。

use r6_pe::{analyze::shannon, dir, PeView, Section};

use crate::trees::FIXED_SCALE;

/// 维数契约。权威是 `layouts/r6-vec3.tsv`（316 列），这里写死一份是为了让"TSV 改了维数"
/// 在 debug 构建里立刻炸，而不是让模型拿到 315/317 维的向量（[`crate::trees::TreeEnsemble`]
/// 会拒收，但那要等到推理期）。
pub const N_DIMS: usize = 316;

/// 本模块产出的**布局 id**。它被写进模型文件，装载时逐字比对（[`crate::gbdt`] 的
/// `names_for_layout` 只认这一个）。
///
/// **为什么升号而不是沿用 `r6-vec2`**：列名一个没变，变的是 256 个 `hist[i]` 的**含义**
/// （整文件字节 → 节区原始数据）。沿用旧 id，旧的 `.mod` 会照常装载成功、照常出分，
/// 只是那 400 棵树在按它训练时从没见过的列打分 —— 分数偏移且不报错、没人去查，
/// 正是这个模块头注释里写了三遍的那类失效。升号让旧模型在装载期被**大声拒绝**，
/// "该换模型了"于是是一个必须有人处理的事件，而不是一种静默的质量下降。
pub const LAYOUT: &str = "r6-vec3";

/// **可控列**：攻击者不改载荷行为就能单方改写的维度（§7.11.4 的 ML 侧执行点）。
///
/// 判据与 v1 特征表里那 8 个 `mutable: true` 同源 —— 不是"这个字段在头里"，而是
/// "改它不需要重写代码、也不会让文件跑不起来"：
/// - 时间戳：写什么都行；
/// - 八个版本号字段：加载器基本不看，纯自由位；
/// - 入口所在节的**名字分类**：把 `.text` 改名成 `CODE` 就换了一列，代码一个字节没动；
/// - 导入 DLL/函数**计数**：塞几条永不执行的 junk import 就能推高；
/// - **文件长度派生的两列**（`general.size` / `general.size_over_vsize`）：在末尾追加
///   任意字节就能推高，这是最便宜的一个可变位（也正是 §8.1zj 那次数出的表外两列）。
///
/// 反过来，直方图、熵、节大小、`DllCharacteristics`、签名有无这些都是**内容或密码学事实**：
/// 改它们等于改文件本身。它们不在表里。
/// —— 这句在 2026-10-20 之前是**假话**：那时直方图算在整个文件上，"追加 16 KB"这种
/// 零技巧的动作会推开 256 列里的 256 列（实测平均每对 260.8 列）。现在口径改成
/// **只覆盖节区原始数据**（[`content_ranges`]），那句才第一次成立。**这张表由
/// `ring6-cli surface` 核对**（报告 §8.1zj，门禁 `结构:输入面` 棘轮）：表说不可变而实测会动的列
/// 必须为 0，不再靠人看图。
///
/// 三个数要分清：**实测会动的 5 列**在这里（其中 3 列是本轮新验到的）；
/// **表里声明 17 列**；还差 **12 列声明了而这批编辑碰不到**（8 个版本号、`section.entry=CODE/blank`
/// 与 2 个 imports 计数）—— 它们不是错，只是"这批编辑验不了"，要一类新编辑（改版本号、
/// 塞 junk import）才算验到。**没验到不等于可以删**（判据是"能不能被单方改写"，不是"有没有被抓到动过"）。
///
/// 用途只有一个：归因之后，如果一份模型贡献的**正向部分全部**来自这些列，
/// 那条贡献就标成 `mutable_only`，于是它在融合层被 [`r6_types::MUTABLE_ONLY_CAP`] 压住
/// —— 也就是"V2 以上必须有不可变依据"在 ML 层的写法。**不做逐列封顶**（那会把模型
/// 最有用的那部分也削掉），只在"没有别的依据"时整体降级。
pub const MUTABLE_COLUMNS: &[&str] = &[
    "coff.timestamp",
    "general.size",
    "general.size_over_vsize",
    "opt.major_image_version",
    "opt.minor_image_version",
    "opt.major_linker_version",
    "opt.minor_linker_version",
    "opt.major_operating_system_version",
    "opt.minor_operating_system_version",
    "opt.major_subsystem_version",
    "opt.minor_subsystem_version",
    "section.entry=.text",
    "section.entry=CODE",
    "section.entry=blank",
    "section.entry=other",
    "imports.num_dlls",
    "imports.num_funcs",
];

/// 列名是不是可控列。名字对不上就是**不可控**（保守方向：宁可少标可控，
/// 也不要把内容列标成可控而削掉模型的贡献）—— 但表里的错别字由测试钉住。
pub fn is_mutable(name: &str) -> bool {
    MUTABLE_COLUMNS.contains(&name)
}

/// 定点化：`x → floor(x·1000 + 0.5)`，对负数回退到 `round` 语义。
/// 对非负数这与 `f64::round`（half away from zero）逐位一致，也是 Python oracle 的写法。
fn fixed(x: f64) -> i64 {
    if x.is_nan() {
        return 0;
    }
    let scaled = x * FIXED_SCALE as f64;
    if !scaled.is_finite() {
        return if scaled > 0.0 { i64::MAX } else { i64::MIN };
    }
    scaled.round() as i64
}

/// 316 维定点向量，顺序即 `layouts/r6-vec3.tsv`（布局 id 见 [`LAYOUT`]）。
///
/// 第三个参数是参考时刻 —— **本布局没有依赖时间的列**，所以它被显式忽略。
/// 忽略要写在签名里而不是靠"多传一个参数也没人用"：这样注册表可以把两个布局放进
/// 同一个函数指针类型，而"哪一版真的用时钟"由类型强制表态。
pub fn extract(pe: &PeView<'_>, bytes: &[u8], _now: Option<i64>) -> Vec<i64> {
    let mut v: Vec<i64> = Vec::with_capacity(N_DIMS);

    let file_len = bytes.len();
    let info = &pe.info;

    // —— general（9）——
    v.push(fixed(file_len as f64));
    v.push(fixed(info.size_of_image as f64));
    // "有/没有"三个目录（重定位、资源、TLS）：口径是**目录项的 size 非零**（与 EMBER 的
    // has_relocations / has_resources / has_tls 的近似一致，也是 pe_oracle 服务侧的写法）。
    // 用 `is_empty()`（rva 与 size 任一非零）会在这两个字段不一致的畸形文件上分叉。
    v.push(fixed(u8::from(pe.dir(dir::BASERELOC).size != 0) as f64));
    v.push(fixed(u8::from(pe.dir(dir::RESOURCE).size != 0) as f64));
    // 签名：有**可识别的 PKCS#7 记录**才算 1（与 pe_oracle 的 cert_signed 同口径：
    // 越界/长度不足的记录不算）。LIEF 的 has_signature 只说明有签名结构，不是"签名有效"。
    v.push(fixed(u8::from(pe.tables.has_signer()) as f64));
    let tls_cb = pe.tables.tls.map(|t| t.callback_count).unwrap_or(0);
    v.push(fixed(
        u8::from(pe.dir(dir::TLS).size != 0 || tls_cb > 0) as f64
    ));
    // 导出数 = EAT 条目数（number_of_functions）。训练侧是 `len(exported_functions)`，
    // LIEF 对序号导出补名后仍是同一长度 —— 不是"有名字的导出数"。
    let exp_functions = pe
        .tables
        .exports
        .as_ref()
        .map(|e| e.number_of_functions as usize)
        .unwrap_or(0);
    v.push(fixed(exp_functions as f64));
    // 导入数 = **展平后的函数总数**（EMBER: len(imported_functions)），不是 DLL 数。
    // 服务侧曾把 DLL 数填进这一列（几十对几百），是"分数偏低且不报错"的典型偏斜。
    let imp_funcs: usize = pe.tables.imports.iter().map(|i| i.functions.len()).sum();
    v.push(fixed(imp_funcs as f64));
    v.push(fixed(if info.size_of_image > 0 {
        file_len as f64 / info.size_of_image as f64
    } else {
        0.0
    }));

    // —— coff（12）——
    v.push(fixed(info.timestamp as f64));
    // 机器类型闭集 {I386, AMD64, ARM64, MSIL} + other。训练侧实测值集（含 IA64/THUMB/ARMNT/
    // '???'/R4000…）都落进 other；MSIL 在训练侧近乎不出现（EMBER 2018 语料），服务侧
    // 也不会有文件被判成 MSIL —— 这一列事实上是 other 的孪生，保留是因为布局是契约。
    let m = info.machine;
    for want in [
        r6_pe::machine::I386,
        r6_pe::machine::AMD64,
        r6_pe::machine::ARM64,
    ] {
        v.push(fixed(u8::from(m == want) as f64));
    }
    v.push(0); // coff.machine=MSIL：服务侧永不发射（见上），与训练侧的实际分布一致
    v.push(fixed(u8::from(
        m != r6_pe::machine::I386 && m != r6_pe::machine::AMD64 && m != r6_pe::machine::ARM64,
    ) as f64));
    let chars = info.characteristics;
    for bit in [0x0100u16, 0x0002, 0x0020, 0x0001, 0x2000] {
        v.push(fixed(u8::from(chars & bit != 0) as f64));
    }
    let known_coff: u16 = 0x0100 | 0x0002 | 0x0020 | 0x0001 | 0x2000;
    v.push(fixed(u8::from(chars & !known_coff != 0) as f64));

    // —— optional（22）——
    let sub = info.subsystem;
    for want in [2u16, 3, 1, 10] {
        v.push(fixed(u8::from(sub == want) as f64));
    }
    v.push(fixed(u8::from(!matches!(sub, 2 | 3 | 1 | 10)) as f64));
    v.push(fixed(u8::from(info.pe32plus) as f64));
    for x in [
        info.major_image_version,
        info.minor_image_version,
        u16::from(info.linker_major),
        u16::from(info.linker_minor),
        info.major_operating_system_version,
        info.minor_operating_system_version,
        info.major_subsystem_version,
        info.minor_subsystem_version,
    ] {
        v.push(fixed(x as f64));
    }
    v.push(fixed(info.size_of_headers as f64));
    let dllc = info.dll_characteristics;
    for bit in [0x0100u16, 0x0040, 0x4000, 0x0020, 0x0400] {
        v.push(fixed(u8::from(dllc & bit != 0) as f64));
    }
    let known_dll: u16 = 0x0100 | 0x0040 | 0x4000 | 0x0020 | 0x0400;
    v.push(fixed(u8::from(dllc & !known_dll != 0) as f64));

    // —— section（10）——
    // 入口所在节：入口 RVA 落在哪个节（节范围 = max(VirtualSize, SizeOfRawData)，与
    // `PeView::section_at_rva` 同口径）；不在任何节 = blank。
    // 为什么不兜底取第一个可执行节：EMBER 训练集实测 blank 占 16.8%，兜底口径下 blank
    // 只可能是"没有任何可执行节"（本机良性语料实测只剩 2.2%），与训练数据对不上。
    // 为什么不把入口当文件偏移（当年 old-LIEF 的写法）：本机实测两种口径 blank 率几乎
    // 一样（14.9% vs 16.1%），证据不足以去复刻一个解析器 bug；取正确语义。
    // 四口径的完整对照表与复现命令：`tools/entry_probe.py`。
    let ep = info.address_of_entry_point;
    let entry_sec = pe
        .section_at_rva(ep)
        .map(|s| s.name_str().trim().to_string())
        .unwrap_or_default();
    v.push(fixed(u8::from(entry_sec == ".text") as f64));
    v.push(fixed(u8::from(entry_sec == "CODE") as f64));
    v.push(fixed(u8::from(entry_sec.is_empty()) as f64));
    v.push(fixed(
        u8::from(entry_sec != ".text" && entry_sec != "CODE" && !entry_sec.is_empty()) as f64,
    ));
    v.push(fixed(pe.sections.len() as f64));
    let rsz_sum: u64 = pe.sections.iter().map(|s| u64::from(s.raw_size)).sum();
    let rsz_max: u64 = pe
        .sections
        .iter()
        .map(|s| u64::from(s.raw_size))
        .max()
        .unwrap_or(0);
    let vsz_sum: u64 = pe.sections.iter().map(|s| u64::from(s.virtual_size)).sum();
    v.push(fixed(rsz_sum as f64));
    v.push(fixed(rsz_max as f64));
    v.push(fixed(vsz_sum as f64));
    // 节熵：在**原始字节**上算，范围按文件结尾截断（pe_oracle 侧同口径：min(raw, len)…
    // min(raw+rsz, len)，不可读的节记 0.0 并**参与** min/mean —— LIEF 对空内容也是 0）。
    let mut ents: Vec<f64> = Vec::with_capacity(pe.sections.len());
    for s in &pe.sections {
        let st = (s.raw_pointer as usize).min(file_len);
        let en = ((s.raw_pointer as u64 + s.raw_size as u64) as usize).min(file_len);
        ents.push(if en > st {
            shannon(&bytes[st..en])
        } else {
            0.0
        });
    }
    let ent_max = ents.iter().copied().fold(0.0f64, f64::max);
    let ent_min = ents.iter().copied().fold(f64::INFINITY, f64::min);
    let ent_mean = if ents.is_empty() {
        0.0
    } else {
        ents.iter().sum::<f64>() / ents.len() as f64
    };
    v.push(fixed(ent_max));
    v.push(fixed(if ents.is_empty() { 0.0 } else { ent_min }));
    v.push(fixed(ent_mean));
    v.push(fixed(
        pe.sections.iter().filter(|s| s.is_writable()).count() as f64,
    ));
    v.push(fixed(
        pe.sections.iter().filter(|s| s.is_executable()).count() as f64,
    ));

    // —— imports / exports（3）——
    v.push(fixed(pe.tables.imports.len() as f64));
    v.push(fixed(imp_funcs as f64));
    v.push(fixed(exp_functions as f64));

    // —— 直方图（256）——
    // **口径 = 节区原始数据的去重叠并集，不是整个文件**（§8.1zj 量出来的根因）。
    // 旧口径把 DOS 头、节表、证书表、对齐空隙与 **overlay** 全算进 256 列，于是
    // "在文件末尾追加 16 KB 伪随机字节"这一件攻击者不需要任何技巧就能做的事，
    // 会把 256 列全部推开（实测平均每对动 260.8 列）—— 那既让"内容不变性"这一关
    // 在数学上过不了，也留了一个**灌水稀释内容信号**的活绕过面。
    // 现在节外的字节不进直方图：文件长度仍然在 `general.size` / `general.size_over_vsize`
    // 两列里看得见，而这两列已按实测标成可控列（见 [`MUTABLE_COLUMNS`] 的头注释）。
    let mut hist = [0u32; 256];
    for (s, e) in content_ranges(&pe.sections, bytes.len()) {
        for b in &bytes[s..e] {
            hist[*b as usize] += 1;
        }
    }
    for c in hist {
        v.push(fixed((c as f64).ln_1p()));
    }

    // —— 数据目录（2）——
    // EMBER 训练侧取 LIEF 的 **15** 项（reserve 那第 16 项不在其中，实测 4000/4000 全是 15）。
    // 服务侧曾写死 16 并合计 16 项：dd.count 对每个文件偏 +1、dd.size.sum 多算一项。
    let nd = (info.number_of_rva_and_sizes as usize).min(15);
    v.push(fixed(nd as f64));
    let dd_sum: u64 = pe.dirs.iter().take(nd).map(|d| u64::from(d.size)).sum();
    v.push(fixed(dd_sum as f64));

    debug_assert_eq!(v.len(), N_DIMS, "r6-vec3 维数漂移");
    v
}

/// 节区原始数据的**去重叠并集**（升序、互不重叠、已按文件长度夹好）。
///
/// 三件事各防一种错，都不显眼：
/// - **合并重叠**：畸形 PE 可以让两个节指向同一段字节。不合并，那段字节被数两遍，
///   攻击者就能靠多造几个节头把他对直方图的影响放大 N 倍 —— 那是"用元数据改内容指纹"，
///   正是这次口径要防的那一类。
/// - **按文件长度夹住**：`raw_size` 吹到远超文件末尾是真实存在的畸形（`r6_eval::adversarial`
///   的 `struct_raw_beyond_eof` 就造这个）。夹住之后切片不会越界、不会 panic。
/// - **`raw_size == 0` 与空区间跳过**：空节不贡献字节；`raw_pointer` 落在文件外的节整条丢掉
///   （它没有盘上对应物，硬算等于把 0 字节当成签名）。
fn content_ranges(sections: &[Section], file_len: usize) -> Vec<(usize, usize)> {
    let mut rs: Vec<(usize, usize)> = sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| {
            let start = s.raw_pointer as usize;
            let end = start.saturating_add(s.raw_size as usize).min(file_len);
            (start, end)
        })
        .filter(|(s, e)| s < e)
        .collect();
    rs.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(rs.len());
    for (s, e) in rs {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layouts;

    /// 列名清单：与 `extract` 的 push 顺序一一对位。它只在测试里用，但它是**顺序的第二个
    /// 独立描述** —— 与 TSV 对不上就红，逼着改的人想清楚"值和名字是不是一起搬的家"。
    const NAMES: &[&str] = &[
        "general.size",
        "general.vsize",
        "general.has_relocations",
        "general.has_resources",
        "general.has_signature",
        "general.has_tls",
        "general.exports",
        "general.imports",
        "general.size_over_vsize",
        "coff.timestamp",
        "coff.machine=I386",
        "coff.machine=AMD64",
        "coff.machine=ARM64",
        "coff.machine=MSIL",
        "coff.machine=other",
        "coff.char=CHARA_32BIT_MACHINE",
        "coff.char=EXECUTABLE_IMAGE",
        "coff.char=LARGE_ADDRESS_AWARE",
        "coff.char=RELOCS_STRIPPED",
        "coff.char=DLL",
        "coff.char.unusual",
        "opt.subsystem=WINDOWS_GUI",
        "opt.subsystem=WINDOWS_CUI",
        "opt.subsystem=NATIVE",
        "opt.subsystem=EFI_APPLICATION",
        "opt.subsystem=other",
        "opt.magic=PE32PLUS",
        "opt.major_image_version",
        "opt.minor_image_version",
        "opt.major_linker_version",
        "opt.minor_linker_version",
        "opt.major_operating_system_version",
        "opt.minor_operating_system_version",
        "opt.major_subsystem_version",
        "opt.minor_subsystem_version",
        "opt.sizeof_headers",
        "opt.dllchar=NX_COMPAT",
        "opt.dllchar=DYNAMIC_BASE",
        "opt.dllchar=GUARD_CF",
        "opt.dllchar=HIGH_ENTROPY_VA",
        "opt.dllchar=NO_SEH",
        "opt.dllchar.unusual",
        "section.entry=.text",
        "section.entry=CODE",
        "section.entry=blank",
        "section.entry=other",
        "section.count",
        "section.size.sum",
        "section.size.max",
        "section.vsize.sum",
        "section.entropy.max",
        "section.entropy.min",
        "section.entropy.mean",
        "section.writable.count",
        "section.exec.count",
        "imports.num_dlls",
        "imports.num_funcs",
        "exports.count",
    ];

    #[test]
    fn the_extractor_order_matches_the_layout_asset() {
        let names = layouts::vec3_names();
        assert_eq!(names.len(), 316);
        assert_eq!(
            NAMES.len(),
            58,
            "非直方图列应是 58 个（后接 hist[256]+dd 两列）"
        );
        for (i, n) in NAMES.iter().enumerate() {
            assert_eq!(&names[i], n, "第 {i} 列的名字与布局文件不一致");
        }
        let h0 = 58;
        for i in 0..256 {
            assert_eq!(names[h0 + i], format!("hist[{i}]"), "直方图区第 {i} 列错位");
        }
        assert_eq!(names[h0 + 256], "dd.count");
        assert_eq!(names[h0 + 257], "dd.size.sum");
    }

    #[test]
    fn every_mutable_column_name_exists_in_the_layout() {
        let names = layouts::vec3_names();
        // 错别字在这里最便宜：一个名字写错，那一列就永远被当成"不可控"，
        // 而现象只是"可控刷分没被压住"——没人会去查。
        for m in MUTABLE_COLUMNS {
            assert!(
                names.contains(m),
                "可控列表里的 {m:?} 不在布局中（错别字？）"
            );
        }
        assert_eq!(
            MUTABLE_COLUMNS.len(),
            17,
            "可控列的数量变了要重新论证，别默默改（15→17 是 §8.1zj 实测把长度派生两列补进来的）"
        );
        assert!(
            MUTABLE_COLUMNS.len() * 4 < names.len(),
            "可控列占到布局的四分之一以上，说明判据放松了"
        );
        // 内容列与直方图必须**不在**表里。直方图那 256 列现在真的不可动了 —— 因为口径已经
        // 改成"只覆盖节区原始数据"（[`content_ranges`]），追加 overlay 不再推开任何桶，
        // 由 `appended_overlay_moves_the_size_columns_but_no_histogram_bin` 钉住。
        for not_mutable in [
            "section.entropy.max",
            "opt.dllchar=GUARD_CF",
            "general.has_signature",
            "dd.count",
            "hist[0]",
            "hist[255]",
        ] {
            assert!(!is_mutable(not_mutable), "{not_mutable} 不该是可控列");
        }
        assert!(is_mutable("coff.timestamp"));
        assert!(is_mutable("imports.num_funcs"));
        // 这两列是 §8.1zj 实测"表外"的那两列：文件长度是零技巧的可变位，标成不可变
        // 等于把"追加 16 KB 就能改的读数"算进不可变依据。
        assert!(is_mutable("general.size"));
        assert!(is_mutable("general.size_over_vsize"));
    }

    #[test]
    fn fixed_point_matches_the_python_oracle_convention() {
        // floor(x·1000+0.5)，对非负数与 f64::round 逐位一致（Python 侧同一写法）
        assert_eq!(fixed(0.0), 0);
        assert_eq!(fixed(0.0005), 1); // 0.5 恰在中间：half-up
        assert_eq!(fixed(0.0004), 0);
        assert_eq!(fixed(6.967987802473689), 6968);
        assert_eq!(fixed(255.0), 255_000);
        assert_eq!(fixed(f64::NAN), 0);
    }

    #[test]
    fn synthetic_pe_yields_the_expected_anchors() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).unwrap();
        let v = extract(&pe, &bytes, None);
        let names = layouts::vec3_names();
        let get = |name: &str| -> i64 {
            let i = names.iter().position(|n| *n == name).expect("列名必须在");
            v[i]
        };
        // 合成件：AMD64 / PE32+ / 单 .text 节 / 无可选版本号 / 无导出
        assert_eq!(get("general.size"), bytes.len() as i64 * 1000);
        assert_eq!(get("general.vsize"), 0x4000 * 1000);
        assert_eq!(get("coff.machine=AMD64"), 1000);
        assert_eq!(get("coff.machine=I386"), 0);
        assert_eq!(get("opt.magic=PE32PLUS"), 1000);
        assert_eq!(get("opt.subsystem=WINDOWS_GUI"), 1000);
        assert_eq!(get("opt.major_subsystem_version"), 0);
        assert_eq!(get("section.entry=.text"), 1000);
        assert_eq!(get("section.count"), 1000);
        assert_eq!(get("section.size.sum"), 0x200 * 1000);
        assert_eq!(get("section.exec.count"), 1000);
        assert_eq!(get("section.writable.count"), 0);
        assert_eq!(get("imports.num_dlls"), 0);
        assert_eq!(get("exports.count"), 0);
        // dd.count = min(NumberOfRvaAndSizes, 15) = 15（合成件声明 16）
        assert_eq!(get("dd.count"), 15 * 1000);
        // 直方图：口径是**节区原始数据的去重叠并集**，不是整个文件（§8.1zj 的读数驱动）。
        // 这里绕开产线自己走一遍 ranges，钉住三件事：log1p、段内偏移、以及"节外的字节没进桶"。
        let mut want = [0u32; 256];
        for (s, e) in content_ranges(&pe.sections, bytes.len()) {
            for b in &bytes[s..e] {
                want[*b as usize] += 1;
            }
        }
        let h0 = 58;
        assert_eq!(v[h0], fixed((want[0] as f64).ln_1p()));
        assert_eq!(v[h0 + 1], fixed((want[1] as f64).ln_1p()));
        assert_eq!(v[h0 + 255], fixed((want[255] as f64).ln_1p()));
        // **反向的一条牙**：合成件只有一个节，节外还有 DOS/NT 头与对齐空隙，所以覆盖的字节
        // 必须严格少于整个文件。不写这条，"口径改成节区"可以被实现成"还是数了全文件"而测试照绿。
        let covered: usize = want.iter().map(|c| *c as usize).sum();
        assert!(
            covered < bytes.len(),
            "直方图覆盖了 {} 字节 = 整个文件 {} 字节 ⇒ 口径没改过来，overlay 又能推开 256 列",
            covered,
            bytes.len()
        );
        assert!(
            covered > 0,
            "直方图一个字节都没覆盖：那 256 列会全成 0，模型学到的是空特征"
        );
        assert!(
            want.iter().filter(|c| **c > 0).count() >= 2,
            "节区里只有一个字节值，桶的断言退化成一列"
        );
        // size_over_vsize = 0x800 / 0x4000 = 0.125
        assert_eq!(get("general.size_over_vsize"), 125);
    }

    /// 口径的正命题：**在文件末尾追加数据，256 个直方图列一个都不许动**。
    /// 这是 §8.1zj 量出来的那个活绕过面（追加 16 KB 推开 260.8 列）被钉成测试的形式。
    #[test]
    fn appended_overlay_moves_the_size_columns_but_no_histogram_bin() {
        let base = r6_pe::synthetic_pe_for_test();
        let mut grown = base.clone();
        let start = grown.len();
        grown.resize(start + 0x4000, 0);
        for (i, x) in grown.iter_mut().enumerate().skip(start) {
            *x = ((i.wrapping_mul(2654435761)) >> 13) as u8;
        }
        let pe0 = PeView::parse(&base).unwrap();
        let pe1 = PeView::parse(&grown).unwrap();
        let a = extract(&pe0, &base, None);
        let b = extract(&pe1, &grown, None);
        let names = layouts::vec3_names();
        let h0 = names
            .iter()
            .position(|n| *n == "hist[0]")
            .expect("hist[0] 必须在");
        for i in h0..h0 + 256 {
            assert_eq!(
                a[i], b[i],
                "{} 被追加的 overlay 推动了 ⇒ 灌水稀释内容信号",
                names[i]
            );
        }
        // 而"文件变大了"这件事**必须**还看得见：否则等于把 overlay 的存在从特征里抹掉。
        let moved: Vec<&str> = (0..a.len())
            .filter(|&i| a[i] != b[i])
            .map(|i| names[i])
            .collect();
        assert_eq!(
            moved,
            vec!["general.size", "general.size_over_vsize"],
            "除长度派生的两列以外任何列都不该因追加而变；变了说明还有整文件口径的残留"
        );
    }

    /// 口径的反命题：**改节区里的一个字节，直方图必须动** —— 否则上面那条测试可以靠
    /// "直方图恒为空"这种退化实现来通过。
    #[test]
    fn changing_a_section_byte_moves_the_histogram() {
        let mut bytes = r6_pe::synthetic_pe_for_test();
        let pe = PeView::parse(&bytes).unwrap();
        let (s, _) = *content_ranges(&pe.sections, bytes.len())
            .first()
            .expect("合成件必须有一个带原始数据的节");
        let before = extract(&pe, &bytes, None);
        bytes[s] ^= 0xA5;
        let pe2 = PeView::parse(&bytes).unwrap();
        let after = extract(&pe2, &bytes, None);
        let names = layouts::vec3_names();
        let h0 = names.iter().position(|n| *n == "hist[0]").unwrap();
        let moved = (h0..h0 + 256).filter(|&i| before[i] != after[i]).count();
        assert!(
            moved >= 1,
            "改了节里一个字节而 256 列全不动 ⇒ 直方图是个死列"
        );
    }

    /// `content_ranges` 的三种畸形各防一件事：重叠放大、越界 panic、空节。
    #[test]
    fn content_ranges_merges_overlap_clamps_to_eof_and_drops_empty() {
        let sec = |ptr: u32, size: u32| Section {
            name: [0; 8],
            virtual_size: 0,
            virtual_address: 0,
            raw_size: size,
            raw_pointer: ptr,
            characteristics: 0,
        };
        let file_len = 1000usize;
        // 乱序 + 重叠：[100,300) 与 [200,400) 合成 [100,400)，那段重叠字节只数一次
        let got = content_ranges(&[sec(200, 200), sec(100, 200)], file_len);
        assert_eq!(
            got,
            vec![(100, 400)],
            "重叠必须并成一段，否则同一段字节被数两遍"
        );
        // raw_size 吹到远超文件末尾（`struct_raw_beyond_eof` 造的就是这个）⇒ 夹住而不是越界
        let got = content_ranges(&[sec(900, 0x0FFF_F000), sec(0, 0)], file_len);
        assert_eq!(
            got,
            vec![(900, 1000)],
            "越界要夹到文件末尾；raw_size=0 的空节该整条丢掉"
        );
        // 完全落在文件外的节：没有盘上对应物，硬算等于把不存在的字节当成签名
        let got = content_ranges(&[sec(5000, 16)], file_len);
        assert!(got.is_empty(), "文件外的节不贡献字节：{got:?}");
        // 相邻但不重叠：保持两段（合并它们会把不该数的空隙数进去）
        let got = content_ranges(&[sec(0, 100), sec(100, 100)], file_len);
        assert_eq!(
            got,
            vec![(0, 200)],
            "首尾相接的两段可以并一段：中间没有空隙"
        );
        let got = content_ranges(&[sec(0, 100), sec(120, 100)], file_len);
        assert_eq!(
            got,
            vec![(0, 100), (120, 220)],
            "有空隙就不许并：那 20 字节不属于任何节"
        );
    }
}
