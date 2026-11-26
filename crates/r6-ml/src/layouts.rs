//! 特征布局的**编译期内置**（`crates/r6-ml/layouts/*.tsv`）。
//!
//! 为什么把布局当资产编进二进制：布局是"哪一维是什么"的**唯一真源**，而它一旦与模型不匹配，
//! 表现不是报错，是**分数偏低**——没人会去查的现象。所以：
//! - 训练侧（`tools/ember_reader.py`）读同一份 TSV；
//! - 本地打分侧（`tools/vec1_oracle.py`）读同一份 TSV；
//! - Rust 侧用 `include_str!` 把它编进来（[`vec3`]），三者不可能各自漂。
//!
//! 名字清单另存一份 `r6-vec3.names.txt` 供逐行比对：TSV 是给人读的（带注释与分组说明），
//! names 是给机器比对的（一行一个名字，没有注释）。两条通道都由**同一次生成**产出，
//! 而下面的测试会断言两者一致 —— 手改其中一个而不改另一个，测试当场红。

use crate::trees::FeatureLayout;

/// `r6-vec3`：316 维，全部由我们自己的解析器供应（见布局文件头注释）。
/// 它与 `r6-vec2` **同名同序**，只有 256 个 `hist[i]` 的含义不同（节区原始数据，不是整文件）；
/// 之所以升号而不改口径沿用，理由写在布局文件的头注释里。
pub const VEC3_TSV: &str = include_str!("../layouts/r6-vec3.tsv");
/// 与 [`VEC3_TSV`] 同源的纯名字清单（一行一个），用于逐行比对。
pub const VEC3_NAMES: &str = include_str!("../layouts/r6-vec3.names.txt");

/// `r6-vec1220`：1220 维布局，列定义沿用了 **SevenEngine** 的口径（见 README 致谢）。
///
/// 我们做的不是"重新设计一套 1220 维"，而是把他的实现逐行核实、规范化成
/// `.tsv` + `.names.txt` 两份同源资产：同一份规格表产出名字表与抽取函数，
/// 因此列名与列序不可能各自漂移。
///
/// 为什么强调"不许漂"：这份布局被模型权重绑定过。改一列的顺序，
/// 名字表、抽取器与模型就会静默错配 —— 不报错，只是分数整体偏掉。
pub const VEC1220_TSV: &str = include_str!("../layouts/r6-vec1220.tsv");
pub const VEC1220_NAMES: &str = include_str!("../layouts/r6-vec1220.names.txt");

/// `r6-vec1280`：`r6-vec1220` 的 1220 列 + 60 列导入意图能力特征（2026-11-22）。
/// 由 `tools/gen_vec1280_layout.py` 生成；前 1220 列与 r6-vec1220 **逐列同义同序**。
pub const VEC1280_TSV: &str = include_str!("../layouts/r6-vec1280.tsv");
pub const VEC1280_NAMES: &str = include_str!("../layouts/r6-vec1280.names.txt");

/// `r6-elfvec`：64 维 ELF 结构特征（非 PE 面的第一个模型布局）。
/// 由 `tools/gen_elf_vector_layout.py` 生成，两份资产同源。
pub const ELFVEC_TSV: &str = include_str!("../layouts/r6-elfvec.tsv");
pub const ELFVEC_NAMES: &str = include_str!("../layouts/r6-elfvec.names.txt");
pub const ELFVEC2_TSV: &str = include_str!("../layouts/r6-elfvec2.tsv");
pub const ELFVEC2_NAMES: &str = include_str!("../layouts/r6-elfvec2.names.txt");

/// `r6-vecdyn`：融合模型布局 —— 静态辅助段 + L4 仿真执行事实 + 内嵌云库。
/// 由 `tools/gen_vecdyn_layout.py` 生成，两份资产同源。
pub const VECDYN_TSV: &str = include_str!("../layouts/r6-vecdyn.tsv");
pub const VECDYN_NAMES: &str = include_str!("../layouts/r6-vecdyn.names.txt");
/// 工具链中立子集布局（剔除 `r6-vecdyn.fingerprint.txt` 列出的指纹列）。
pub const VECDYN_NT_TSV: &str = include_str!("../layouts/r6-vecdyn-nt.tsv");
pub const VECDYN_NT_NAMES: &str = include_str!("../layouts/r6-vecdyn-nt.names.txt");
/// 工具链指纹列清单（实测产出：`tools/dyn_epsilon.py`）。
pub const FINGERPRINT_NAMES: &str = include_str!("../layouts/r6-vecdyn.fingerprint.txt");

/// 装载内置布局。名字与顺序都来自 TSV；TSV 解析失败就是编译期资产坏了，必须炸出来。
pub fn vec3() -> FeatureLayout {
    FeatureLayout::parse_compact(VEC3_TSV).expect("内置的 r6-vec3 布局必须能解析")
}

/// 装载 1220 维内置布局（测试与工具用；引擎只通过注册表拿名字表）。
pub fn vec1220() -> FeatureLayout {
    FeatureLayout::parse_compact(VEC1220_TSV).expect("内置的 r6-vec1220 布局必须能解析")
}

/// 装载 1280 维内置布局（1220 + 60 列导入意图）。
pub fn vec1280() -> FeatureLayout {
    FeatureLayout::parse_compact(VEC1280_TSV).expect("内置的 r6-vec1280 布局必须能解析")
}

/// 名字清单的逐行形式。**委托给注册表**，不再自己解析一份 —— 两处各写一遍的
/// 表现是"顺序改了但测试还绿"（顺序是布局的一部分）。
pub fn vec3_names() -> Vec<&'static str> {
    names_for_layout(crate::vec2::LAYOUT).expect("内置的 r6-vec3 布局必须已登记")
}

// ── 布局注册表（阶段 1，2026-11-15）──────────────────────────────────────────
//
// 为什么要有这一层：`gbdt.rs::names_for_layout` 原先硬编码「只认 r6-vec3」，
// `vec2.rs::is_mutable` 是另一份硬编码，`scan.rs` 又永远调 `vec2::extract`。
// 三处各写死一份契约，换布局时不会一起报错，只会各自给出一个仍然自洽、
// 合起来却是错的结果 —— 正是 r6-vec2→vec3 升号要防的那类"偏且不报错"。
//
// 阶段 1 只建**能力**：注册表目前仍只有 r6-vec3 一项，因此所有现有模型的
// 行为逐位不变。以后新布局在此登记，引擎按 id 自动路由，换模型不重编译引擎。
//
// 三条纪律：
// 1. 名字表 / 可变表 / 抽取器 id / 抽取函数由**同一个 LayoutDef** 声明，不许分开维护。
// 2. 未注册的 layout 一律 `None`（拒载 / fail-closed），不补零、不回退旧抽取器。
// 3. `names_sha256` 的拼接口径固定为「一行一名 + \n」，顺序即布局顺序。
//    它是训练侧 contract 与内容包 manifest 对齐的锚点（阶段 2 启用）。

use r6_pe::PeView;

/// 抽取器签名。用函数指针而非 trait 对象：注册表是编译期常量，不需要堆分配。
///
/// 第三个参数是**参考时刻**（Unix 秒，`None` = 调用方没有时钟）。加它而不是另开一个
/// `extract_for_at`：两条抽取路径的失败形态恰恰是"引擎走了没时钟那条、952/953 恒 0
/// 而无人发现"。统一签名让"传不传时钟"成为每个调用点的**显式表态**，编译器替人查漏。
/// 只有 `r6-vec1220` 真的用它（952/953）；`r6-vec3` 忽略。
pub type Extractor = for<'a> fn(&PeView<'a>, &[u8], Option<i64>) -> Vec<i64>;

/// **非 PE 抽取器**：只吃原始字节与时刻，不需要 `PeView`。
///
/// 为什么要单独一个签名，而不是把 `Extractor` 改成 `Option<&PeView>`：
///
/// 1. **已注册的两个 PE 布局一个字节都不用动** —— 改签名要同时改 `vec2::extract`、
///    `vec1220::extract_at` 与 400+ 条既有测试，而它们现在是对的。
///    为"新功能"去动"已经验过的路径"，是把风险从新代码搬到旧代码。
/// 2. **"这个布局要不要 PE"必须是编译期常量，不是运行期判断**。
///    运行期 `if let Some(pe)` 分支会让「ELF 布局被喂了一份 PE」这种事
///    悄无声息地走到某个分支并给出一个分数 —— 而那个分数的意义没人说得清。
///    分成两个字段后，喂错面的调用会**返回 None**（`extract_for_fmt` fails closed），
///    与「布局不在册」同一种失败形态。
/// 3. 语义上它们本来就是两件事：PE 抽取器读的是**已解析的目录树**，
///    非 PE 抽取器读的是**字节本身**。混成一个签名只是省了一个字段，
///    代价是两条路径的失败模式叠在一起、分不清是哪条坏了。
pub type ByteExtractor = fn(&[u8], Option<i64>) -> Vec<i64>;

/// **融合抽取器签名**（2026-11-21，`r6-vecdyn` 引入）。
///
/// 为什么要有第三种形态：前两种都装不下**动态观测**。
/// - [`Extractor`] 只吃 `PeView` + 字节 + 时钟 —— 那是纯静态解析期就有的东西；
/// - [`ByteExtractor`] 只吃字节 —— 非 PE 面的结构特征。
///
/// 而融合模型的主干是 **L4 仿真执行事实**（这份 PE 跑起来调了哪些 API、
/// 碰了哪些内存、有没有取回并执行过代码块）。它不是 `PeView` 的一部分，
/// 也不在字节里 —— 它是**仿真的产物**，在 `r6-engine` 的扫描过程中才产生。
///
/// 用一个签名把三样东西捆在一起也是错的：把 `Option<&Outcome>` 塞进
/// [`Extractor`] 会让 400+ 条既有测试的签名全变（它们现在是对的），
/// 为"新功能"去动"已经验过的路径"是把风险从新代码搬到旧代码。
///
/// 所以：**第三种形态，独立字段，`Option` 可空**。
/// `None` = 这个布局不是融合布局（PE 布局）；`Some(f)` = 融合抽取器。
/// 融合布局的抽取器。
///
/// **带投影**：签名里有 `names`（目标布局的列名表）。抽取器先产出**全量**向量，
/// 再按 `names` 投影出目标列子集。
///
/// 为什么要有投影而不是各写一个抽取器：`r6-vecdyn`（111 列）与
/// `r6-vecdyn-nt`（91 列，剔除工具链指纹）**共享同一套语义**，
/// 只是列集不同。两份抽取器必然漂移 —— 而漂移的表现不是报错，
/// 是**某几列的语义悄悄换了**（第 940..964 维那 24 个 `sig` 列就是这么死的）。
pub type DynExtractor = fn(&crate::vecdyn::DynInputs<'_>, &[&str]) -> Vec<i64>;

/// 布局面向的输入格式。`extract_for_fmt` 用它做**格式闸**：
/// 声明 `Pe` 的布局拿到非 PE 字节、声明非 PE 的布局拿到 PE，都返回 None。
///
/// 这条闸是 2026-11-21 那类误报的根治：`r6_elf_beacon_http` 用一个 `\x7fELF`
/// **字面串**当"格式闸"，结果在一份 Mach-O 里命中了（`docs/规则v10b`）。
/// 字面串不是闸，`format` 才是。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Pe,
    Elf,
}

/// 一个布局的完整契约。
///
/// `PartialEq` 手写而**不 derive**：字段里的 `extractor` 是函数指针，
/// Rust 明确警告比较函数地址"不产生有意义的结果"（同一函数在不同 codegen unit
/// 地址可能不同，不同函数合并后也可能同址）。契约的相等性只由
/// `id / extractor_id / names / mutable` 决定 —— 函数由 `extractor_id` 唯一标识。
#[derive(Debug, Clone, Copy)]
pub struct LayoutDef {
    pub id: &'static str,
    /// 引擎按这个 id 选抽取器；训练包 manifest 必须声明同一个值。
    pub extractor_id: &'static str,
    /// names.txt 全文（`include_str!` 编译期内置）。
    pub names: &'static str,
    /// 攻击者可单方改写的列名。与 v1 特征表、启发层同源。
    pub mutable: &'static [&'static str],
    /// 本布局面向的输入格式（格式闸，见 [`InputFormat`]）。
    pub format: InputFormat,
    extractor: Extractor,
    /// 非 PE 布局用的字节抽取器；PE 布局为 None，非 PE 布局的 `extractor` 是一个
    /// **恒定返回空**的占位（永不被调用，见 [`LayoutDef::extract`]）。
    ///
    /// 用占位而不是 `Option<Extractor>`：`Extractor` 是 `for<'a> fn(&PeView<'a>, ...)`，
    /// 想造一个"永不该被调用"的值只能靠一个真实函数，而两个字段都可选会让
    /// 「两个都没填」变成一种可能的错。这里让**至少有一个字段非空**由构造方式保证。
    bytes_extractor: Option<ByteExtractor>,
    /// 融合抽取器（`r6-vecdyn` 用）。`None` = 这个布局不吃动态观测。
    ///
    /// 与 `extractor` / `bytes_extractor` 并列而不是合并：三者对应三种**不同的输入面**
    /// （PE 结构 / 非 PE 字节 / 仿真产物），合并成一个签名会让"喂错面"变成静默的偏斜。
    dyn_extractor: Option<DynExtractor>,
}

impl PartialEq for LayoutDef {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.extractor_id == other.extractor_id
            && self.names == other.names
            && self.mutable == other.mutable
            && self.format == other.format
            // 融合抽取器的**有无**是契约的一部分（有没有动态段），
            // 函数本身不比地址 —— 它由 `extractor_id` 唯一标识。
            && self.dyn_extractor.is_some() == other.dyn_extractor.is_some()
    }
}

impl Eq for LayoutDef {}

impl LayoutDef {
    pub fn names_vec(&self) -> Vec<&'static str> {
        self.names
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.is_empty())
            .collect()
    }

    /// 名字表摘要。改一列的名字、插一列、重排一列，这里都会变 ——
    /// 这是「改义不改名」目前唯一可被机器判定的锚点。
    pub fn names_sha256(&self) -> String {
        let mut buf = String::new();
        for n in self.names_vec() {
            buf.push_str(n);
            buf.push('\n');
        }
        r6_hash::sha256(buf.as_bytes()).hex()
    }

    pub fn is_mutable(&self, name: &str) -> bool {
        self.mutable.contains(&name)
    }

    /// 这个布局是不是**融合布局**（吃动态观测）。
    ///
    /// 调用方据此选抽取路径：融合布局走 [`LayoutDef::extract_dyn`]，
    /// 其余走 [`LayoutDef::extract`] / [`LayoutDef::extract_bytes`]。
    pub fn is_fusion(&self) -> bool {
        self.dyn_extractor.is_some()
    }

    pub fn extract(&self, pe: &PeView<'_>, bytes: &[u8], now: Option<i64>) -> Vec<i64> {
        debug_assert_eq!(
            self.format,
            InputFormat::Pe,
            "布局 {} 声明的是非 PE 面，却走了 PE 抽取路径（调用方应走 extract_bytes）",
            self.id
        );
        (self.extractor)(pe, bytes, now)
    }

    /// 非 PE 抽取路径。PE 布局上调用它是**编程错误**，返回空而不是给一个分数：
    /// 一个"看起来像分数"的返回值比 panic 更难发现（分数的意义无人能解释）。
    pub fn extract_bytes(&self, bytes: &[u8], now: Option<i64>) -> Option<Vec<i64>> {
        self.bytes_extractor.map(|f| f(bytes, now))
    }

    /// **融合抽取路径**（`r6-vecdyn`）。
    ///
    /// 布局没有融合抽取器时返回 `None`（fail-closed）——
    /// 不退回 PE 抽取器、不补零：那正是「同名同序不同义」的静默偏斜。
    pub fn extract_dyn(&self, inputs: &crate::vecdyn::DynInputs<'_>) -> Option<Vec<i64>> {
        self.dyn_extractor.map(|f| f(inputs, &self.names_vec()))
    }}

const R6_VEC3_DEF: LayoutDef = LayoutDef {
    id: crate::vec2::LAYOUT,
    extractor_id: "vec2@1",
    names: VEC3_NAMES,
    mutable: crate::vec2::MUTABLE_COLUMNS,
    format: InputFormat::Pe,
    extractor: crate::vec2::extract,
    bytes_extractor: None,
    dyn_extractor: None,
};

/// 第二个布局（2026-11-16）。**为什么可以共存**：`CalibratedTrees::parse` 用模型文件里
/// 声明的 layout id 查这张表，`scan.rs` 按同一 id 路由抽取器；`r6-vec3` 的定义一个字节
/// 没改，现有 `.mod` / `.cal` 装载与打分路径逐位不变。新布局只有显式下发一份声明
/// `r6-vec1220` 的模型时才会被用到 —— 本轮**没有**下发这样的模型，所以它是能力，
/// 不是判据变更。
const R6_VEC1220_DEF: LayoutDef = LayoutDef {
    id: crate::vec1220::LAYOUT,
    extractor_id: crate::vec1220::EXTRACTOR_ID,
    names: VEC1220_NAMES,
    mutable: crate::vec1220::MUTABLE_COLUMNS,
    format: InputFormat::Pe,
    // 指向**带时钟**的那一版：注册表是引擎唯一入口，指错就等于 952/953 永远读不到真值。
    extractor: crate::vec1220::extract_at,
    bytes_extractor: None,
    dyn_extractor: None,
};

/// 第四个布局（2026-11-22）：`r6-vec1220` 的 1220 列 + 60 列导入意图能力特征。
///
/// **为什么单独升号而不是直接改 r6-vec1220**：布局 id 是模型装载期的契约。
/// 改 1220 的维数而不换 id，会让所有历史 v7/v10/v11 模型在装载期"维数不符"报错——
/// 那是最幸运的结果；更糟的是若校验被顺手放宽，旧模型会拿 1280 维输入按 1220 维解释，
/// 分数滑到没人解释得通的位置。升号让"换布局"必须同时换模型，装载期大声失败。
const R6_VEC1280_DEF: LayoutDef = LayoutDef {
    id: crate::vec1280::LAYOUT,
    extractor_id: crate::vec1280::EXTRACTOR_ID,
    names: VEC1280_NAMES,
    mutable: crate::vec1280::MUTABLE_COLUMNS,
    format: InputFormat::Pe,
    extractor: crate::vec1280::extract_at,
    bytes_extractor: None,
    dyn_extractor: None,
};

/// 第三个布局（2026-11-21）：ELF 结构特征。
///
/// **为什么不把 ELF 塞进 r6-vec1220**：那 1220 列全部由 `PeView` 派生（导入表、节表、
/// 资源目录、签名表）。ELF 没有这些结构，补零等于「1220 维里 900 维恒 0」——
/// 恰是训练期与服务期都恒定的列，树不可能在其上分裂，白占维数；
/// 更糟的是它与 PE 向量**长得一样**（同布局 id、同维数），装载期不会拒载，
/// 只是分数滑到没人解释得通的位置。单独布局让「模型拿错面」变成装载期的大声失败。
const R6_ELFVEC_DEF: LayoutDef = LayoutDef {
    id: crate::elfvec::LAYOUT,
    extractor_id: crate::elfvec::EXTRACTOR_ID,
    names: ELFVEC_NAMES,
    mutable: crate::elfvec::MUTABLE_COLUMNS,
    format: InputFormat::Elf,
    // 非 PE 布局永不走 PE 路径；`extract()` 上的 debug_assert 会抓住误用。
    extractor: crate::elfvec::panic_extractor,
    bytes_extractor: Some(crate::elfvec::extract),
    dyn_extractor: None,
};

/// 第五个布局（2026-11-22）：`r6-elfvec` 的 64 列 + 32 列内容特征。
///
/// **为什么必须新开布局而不是改 `r6-elfvec`**：改维数会让已训的 ELF 模型在装载期
/// 被 `CalibratedTrees::parse` 拒掉（模型 64 维 vs 布局 96 列），而那是一次
/// **静默的能力回退**。新布局让两代模型并存：旧模型继续按 64 维工作，
/// 新模型按 96 维工作，A/B 才可能逐列归因。
const R6_ELFVEC2_DEF: LayoutDef = LayoutDef {
    id: crate::elfvec2::LAYOUT,
    extractor_id: crate::elfvec2::EXTRACTOR_ID,
    names: ELFVEC2_NAMES,
    mutable: crate::elfvec2::MUTABLE_COLUMNS,
    format: InputFormat::Elf,
    extractor: crate::elfvec::panic_extractor,
    bytes_extractor: Some(crate::elfvec2::bytes_extractor_compat),
    dyn_extractor: None,
};

/// 第四个布局（2026-11-21）：融合模型 —— 静态辅助段 + L4 仿真执行事实 + 内嵌云库。
///
/// **为什么不能塞进 `r6-vec1220`**：那 1220 列全部由 `PeView` 派生（导入表、节表、
/// 资源目录、签名表），**没有一列是动态观测**。把仿真执行事实补零进去等于
/// "1220 维里 900 维恒 0"——恰是训练期与服务期都恒定的列，树不可能在其上分裂；
/// 更糟的是它与 PE 向量**长得一样**（同布局 id、同维数），装载期不会拒载，
/// 只是分数滑到没人解释得通的位置。单独布局让「模型拿错面」变成装载期的大声失败。
///
/// **输入面必须是纯 `Content` 面**（`r6-engine::model_gate::InputSurface`）：
/// `emu.*` 是文件字节的确定性函数 ⇒ `Content`；
/// 外部沙箱证据（`Behavior` 面）与联网实时 API（外部信息）**不进这个布局**。
/// 只有 `Content` 面的模型能拿确证级（model_gate 第一关）。
const R6_VECDYN_DEF: LayoutDef = LayoutDef {
    id: crate::vecdyn::LAYOUT,
    extractor_id: crate::vecdyn::EXTRACTOR_ID,
    names: VECDYN_NAMES,
    mutable: crate::vecdyn::MUTABLE_COLUMNS,
    format: InputFormat::Pe,
    // PE 结构解析仍是这个布局的**一部分**（静态辅助段将来要放进来），
    // 但抽取走融合路径：仿真事实只有仿真跑完才有。
    extractor: crate::vecdyn::panic_extractor,
    bytes_extractor: None,
    dyn_extractor: Some(crate::vecdyn::extract),
};

/// 第五个布局（2026-11-21）：`r6-vecdyn-nt` —— **工具链中立**的融合列子集。
///
/// **为什么必须是一个独立布局，而不是训练时临时筛列**：
/// `CalibratedTrees::parse` 要求模型的 `n_features` **等于**布局名表的列数
/// （`crates/r6-ml/src/gbdt.rs` 第 ③ 条校验：补零会让分数照出、只是全错）。
/// 也就是说"训练用了哪几列"是**布局的一部分**，不是训练脚本的私有选择。
/// 只在 Python 侧筛列 ⇒ 产出的 `.mod` 在 Rust 侧**硬失败**（这正是实测到的：
/// "模型要 91 维，布局 r6-vecdyn 有 111 列 —— 拒载"）。
///
/// **列集从哪来**：`layouts/r6-vecdyn.fingerprint.txt` —— 跨 gcc/MSVC 恒定不同的
/// 20 列，由 `tools/dyn_epsilon.py` 在 180 件 label_preserving 样本上实测得出。
/// 实测事实：同一份 C 源码，gcc 六种优化配置的仿真结果**完全一致**，
/// MSVC 三种配置也完全一致，但 gcc 与 MSVC 之间**系统性不同**
/// （`api_call` 5 vs 3、`timing_probe` 0 vs 2、`needs_dynamic_review` 0 vs 1）。
/// ⇒ 仿真执行事实**不是**工具链无关的，它编码了工具链。
/// 剔除这些列 = 商空间投影的第一步（见 docs/判据几何-理论框架-2026-11-20.md）。
const R6_VECDYN_NT_DEF: LayoutDef = LayoutDef {
    id: crate::vecdyn::LAYOUT_NT,
    extractor_id: crate::vecdyn::EXTRACTOR_ID,
    names: VECDYN_NT_NAMES,
    mutable: crate::vecdyn::MUTABLE_COLUMNS,
    format: InputFormat::Pe,
    extractor: crate::vecdyn::panic_extractor,
    bytes_extractor: None,
    dyn_extractor: Some(crate::vecdyn::extract),
};

/// 唯一真源。新增布局只能在这里登记，且必须同时补齐五项。
const REGISTRY: &[LayoutDef] = &[
    R6_VEC3_DEF,
    R6_VEC1220_DEF,
    R6_VEC1280_DEF,
    R6_ELFVEC_DEF,
    R6_ELFVEC2_DEF,
    R6_VECDYN_DEF,
    R6_VECDYN_NT_DEF,
];

pub fn get(layout_id: &str) -> Option<&'static LayoutDef> {
    REGISTRY.iter().find(|d| d.id == layout_id)
}

pub fn names_for_layout(layout_id: &str) -> Option<Vec<&'static str>> {
    get(layout_id).map(LayoutDef::names_vec)
}

pub fn is_mutable(layout_id: &str, name: &str) -> bool {
    get(layout_id).is_some_and(|d| d.is_mutable(name))
}

pub fn extract_for(
    layout_id: &str,
    pe: &PeView<'_>,
    bytes: &[u8],
    now: Option<i64>,
) -> Option<Vec<i64>> {
    get(layout_id).map(|d| d.extract(pe, bytes, now))
}

/// **融合抽取路径**（`r6-vecdyn`）。
///
/// 与 [`extract_for`] 的差别不是"多一个参数"，是**多一种输入面**：
/// 融合布局的主干是仿真执行事实，它不在 PE 字节里，只有仿真跑完才有。
///
/// 布局没有融合抽取器 ⇒ `None`（fail-closed），**不退回 PE 抽取器**。
pub fn extract_dyn_for(
    layout_id: &str,
    inputs: &crate::vecdyn::DynInputs<'_>,
) -> Option<Vec<i64>> {
    get(layout_id).and_then(|d| d.extract_dyn(inputs))
}

/// **格式闸**：按布局声明的输入面路由，面不符返回 None。
///
/// 与 [`extract_for`] 的差别不是"多一个参数"，是**多一道闸**：
///
/// - `extract_for` 只知道"按这个布局抽"，抽的是 PE；非 PE 布局在它那里无法表达。
/// - 本函数拿 `is_pe` 与 `d.format` 比对。声明 `Pe` 的布局喂了非 PE 字节 ⇒ None；
///   声明非 PE 的布局喂了 PE ⇒ None。**两种都不给分**，而不是给一个"看起来像分数"的值。
///
/// 这条闸是 2026-11-21 那类误报的根治：`r6_elf_beacon_http` 用一个 `\x7fELF`
/// **字面串**当格式闸，结果在一份 Mach-O 里命中。字面串不是闸，`format` 才是。
pub fn extract_for_input(
    layout_id: &str,
    is_pe: bool,
    pe: Option<&PeView<'_>>,
    bytes: &[u8],
    now: Option<i64>,
) -> Option<Vec<i64>> {
    let d = get(layout_id)?;
    match d.format {
        InputFormat::Pe => {
            if !is_pe {
                return None; // 面不符：PE 布局不评非 PE 输入
            }
            pe.map(|p| d.extract(p, bytes, now))
        }
        InputFormat::Elf => {
            if is_pe {
                return None; // 面不符：ELF 布局不评 PE 输入
            }
            d.extract_bytes(bytes, now)
        }
    }
}

/// **统一抽取入口**：按布局声明的输入面路由（引擎与 CLI 共用这一份）。
///
/// 为什么需要它：融合布局的输入面是**仿真事实**，不在 PE 字节里。
/// 引擎 `scan.rs` 与 CLI `model.rs` 各自写一份路由 ⇒ 迟早有一份漏掉融合分支
/// ⇒ 那条路径上 `panic_extractor` 直接 panic（实测 2026-11-21：
/// `astra model --mod … --cal …` 打融合模型即 panic，因为那条路走的是
/// `extract_for_input` → PE 抽取器 → `vecdyn::panic_extractor`）。
/// 路由只写一份，两处都调它。
///
/// 融合布局且 `dyn_inputs` 为 `None` ⇒ 返回 `None`（fail-closed）：
/// 不退回 PE 抽取器、不补零 —— 补零会被模型读成"观测到没有"，
/// 那正是 schema 铁律 2（缺席 ≠ 0）要防的事。
pub fn extract_routed(
    layout_id: &str,
    is_pe: bool,
    pe: Option<&PeView<'_>>,
    bytes: &[u8],
    now: Option<i64>,
    dyn_inputs: Option<&crate::vecdyn::DynInputs<'_>>,
) -> Option<Vec<i64>> {
    let d = get(layout_id)?;
    if d.is_fusion() {
        return d.extract_dyn(dyn_inputs?);
    }
    match d.format {
        InputFormat::Pe => {
            if !is_pe {
                return None; // 面不符：PE 布局不评非 PE 输入
            }
            pe.map(|p| d.extract(p, bytes, now))
        }
        InputFormat::Elf => {
            if is_pe {
                return None; // 面不符：ELF 布局不评 PE 输入
            }
            d.extract_bytes(bytes, now)
        }
    }
}

pub fn extractor_id(layout_id: &str) -> Option<&'static str> {
    get(layout_id).map(|d| d.extractor_id)
}

pub fn names_sha256(layout_id: &str) -> Option<String> {
    get(layout_id).map(LayoutDef::names_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trees::TreeEnsemble;

    #[test]
    fn the_two_assets_agree_line_by_line() {
        let layout = vec3();
        let names = vec3_names();
        assert_eq!(layout.name, crate::vec2::LAYOUT);
        assert_eq!(
            layout.name, "r6-vec3",
            "布局文件的 id 与抽取器声称的 id 必须是同一个，且写在这里让人改的时候想一下"
        );
        assert_eq!(
            layout.features.len(),
            names.len(),
            "TSV 与 names 的行数不同 —— 有人在一边加了列"
        );
        for (i, (a, b)) in layout.features.iter().zip(&names).enumerate() {
            assert_eq!(a, b, "第 {i} 维的名字不一致");
        }
    }

    #[test]
    fn the_layout_has_the_shape_the_model_expects() {
        let l = vec3();
        assert_eq!(l.features.len(), 316);
        // 抽查几维：直方图必须在末尾成块，且索引可查（模型用下标寻址）
        assert_eq!(l.index_of("general.size"), Some(0));
        assert_eq!(l.index_of("general.vsize"), Some(1));
        let h0 = l.index_of("hist[0]").expect("直方图第一维必须在");
        assert_eq!(
            l.index_of("hist[255]"),
            Some(h0 + 255),
            "直方图必须连续成块"
        );
        assert_eq!(h0 + 256, 314, "直方图之后只该剩 datadirectories 的两列");
    }

    #[test]
    fn the_twelve_unfillable_columns_are_gone() {
        // 这 12 列是 r6-vec2（→ 现在的 r6-vec3）相对 r6-vec1 的全部差别；它们回来一个，训练/服务偏斜就回来一个
        let l = vec3();
        for gone in [
            "general.symbols",
            "general.has_debug",
            "strings.numstrings",
            "strings.avlength",
            "strings.printables",
            "strings.entropy",
            "strings.paths",
            "strings.urls",
            "strings.registry",
            "strings.MZ",
            "opt.sizeof_code",
            "opt.sizeof_heap_commit",
        ] {
            assert_eq!(l.index_of(gone), None, "{gone} 不该出现在 r6-vec3 里");
        }
    }

    #[test]
    fn a_layout_that_disagrees_with_its_model_is_rejected() {
        // "模型按 328 维训、布局只有 316 维"是**最可能真实发生**的错配（换布局时忘了重训）。
        // 它必须能被发现：如果哪天 predict_raw 开始"凑合跑"，这条测试就红了。
        let m = TreeEnsemble::parse_compact(
            "ensemble	m	1	r6-vec1	328	1	sigmoid
tree	0	1000
node	0	320	0	-1	-2
leaf	0	0	0
leaf	0	1	0
",
        )
        .expect("模型自身自洽（它声明了 328 维，节点用 320）——错配要在**用时**发现");
        assert_eq!(m.n_features, 328);
        let e = m.predict_raw(&vec![0i64; 316]).unwrap_err();
        assert!(format!("{e}").contains("布局漂移"), "{e}");
    }

    // ── 阶段 1：注册表的拒载 / 一致性 / 路由测试 ──────────────────────────────

    const MODEL: &str = "ensemble\ttiny\t1\tr6-vec3\t316\t1\tsigmoid\n\
tree\t0\t1000\n\
node\t0\t9\t0\t-1\t-2\n\
leaf\t0\t0\t-1000\n\
leaf\t0\t1\t5000\n";
    const CAL: &str =
        "calibration\ttiny-cal\t3\tr6-vec3\nanchor\t50\t100\nanchor\t200\t400\ncap\t400\n";

    #[test]
    fn registry_only_admits_registered_layouts() {
        assert_eq!(get(crate::vec2::LAYOUT).unwrap().id, "r6-vec3");
        // 旧布局 r6-vec2 与 r6-vec1 必须拒载：列名没变、hist 口径变了，
        // 装载成功的表现是"照常出分、分数偏掉、没人去查"。
        assert!(get("r6-vec2").is_none());
        assert!(get("r6-vec1").is_none());
        assert!(get("unknown").is_none());
        // 每加一个布局都要同步补这里的断言与抽取器测试。
        // （2026-11-21 复核：这道断言此前停在 2，而注册表里已有 3 项 ——
        //  r6-elfvec 登记时没同步它，是**既有红测**，不是本次改动造成的。）
        assert_eq!(
            REGISTRY.len(),
            7,
            "r6-vec3 + r6-vec1220 + r6-vec1280 + r6-elfvec + r6-elfvec2 + r6-vecdyn + r6-vecdyn-nt；每加一个布局都要同步补这里的断言与抽取器测试"
        );
        // 新布局必须在册，旧布局仍必须拒载 —— 加一个布局不能顺手放宽历史约束。
        assert_eq!(get("r6-vec1220").unwrap().id, "r6-vec1220");
        assert_eq!(get("r6-vec1220").unwrap().extractor_id, "seven@1");
        assert_eq!(get("r6-vec1220").unwrap().names_vec().len(), 1220);
        assert_eq!(get("r6-vec1280").unwrap().id, "r6-vec1280");
        assert_eq!(get("r6-vec1280").unwrap().extractor_id, "seven@1+intent@1");
        assert_eq!(get("r6-vec1280").unwrap().names_vec().len(), 1280);
        assert_eq!(get("r6-elfvec").unwrap().id, "r6-elfvec");
        assert_eq!(get("r6-elfvec").unwrap().names_vec().len(), 64);
        assert_eq!(get("r6-elfvec2").unwrap().id, "r6-elfvec2");
        assert_eq!(get("r6-elfvec2").unwrap().extractor_id, "elfvec2@1");
        assert_eq!(get("r6-elfvec2").unwrap().names_vec().len(), 96);
        assert_eq!(get("r6-vecdyn").unwrap().id, "r6-vecdyn");
        assert_eq!(get("r6-vecdyn").unwrap().extractor_id, "vecdyn@1");
        assert_eq!(get("r6-vecdyn").unwrap().names_vec().len(), 111);
    }

    #[test]
    fn vec1220_layout_assets_agree_line_by_line() {
        let layout = vec1220();
        assert_eq!(layout.name, "r6-vec1220");
        assert_eq!(layout.features.len(), 1220);
        let names = names_for_layout("r6-vec1220").unwrap();
        assert_eq!(names.len(), 1220);
        assert_eq!(layout.features, names, "TSV 与 names.txt 逐行不一致");
        // 两份资产同源（生成器一次性产出），名字表摘要必须能被注册表重算。
        let d = get("r6-vec1220").unwrap();
        assert_eq!(d.names_sha256().len(), 64);
        assert_ne!(d.names_sha256(), get("r6-vec3").unwrap().names_sha256());
    }

    #[test]
    fn the_two_layouts_never_share_an_extractor_or_names() {
        // 这条是「偏且不报错」的正面防线：两个布局的 id / 抽取器 / 名字表必须全不同。
        let a = get("r6-vec3").unwrap();
        let b = get("r6-vec1220").unwrap();
        assert_ne!(a, b);
        assert_ne!(a.extractor_id, b.extractor_id);
        assert_ne!(a.names, b.names);
        assert!(!is_mutable("r6-vec1220", "coff.timestamp"),
            "新布局没有 r6-vec3 的列，不该沿用它的可控表");
    }

    /// 融合布局**不能**走 PE 抽取路径 —— 走那条路会命中 `vecdyn::panic_extractor`。
    ///
    /// 这条测试守的是 2026-11-21 实测到的那个缺陷：
    /// `astra model --mod <融合模型> --cal <表>` 直接 panic，
    /// 引擎 `scan.rs` 的 GBDT 分支同理（它写死了 `extract_for`）。
    /// 修法是引入**唯一一份路由** `extract_routed`；本测试钉住它的行为：
    /// 融合布局 + 没有仿真输入 ⇒ `None`（fail-closed），**不 panic、不补零**。
    #[test]
    fn a_fusion_layout_without_observations_is_refused_not_panicked() {
        // 融合布局在册，且确实是融合布局。
        for id in ["r6-vecdyn", "r6-vecdyn-nt"] {
            let d = get(id).expect("融合布局必须在注册表里");
            assert!(d.is_fusion(), "{id} 应当是融合布局");
        }
        // 走 PE 抽取路径 ⇒ panic（这是"错误用法会大声失败"的既有设计，不改）。
        // 但**统一路由**不能走那条路：没有仿真观测 ⇒ None。
        let pe_bytes: &[u8] = &[];
        let r = extract_routed("r6-vecdyn-nt", true, None, pe_bytes, None, None);
        assert!(
            r.is_none(),
            "融合布局缺仿真观测时必须返回 None（fail-closed），不该给一个补零向量"
        );
    }

    /// 融合布局**有**仿真观测时，统一路由必须给出与全量布局同源的列。
    ///
    /// 钉的是"投影按名字对齐"这条契约：`r6-vecdyn-nt` 是 `r6-vecdyn` 的子集，
    /// 两者的向量必须能从同一个抽取器出来，且 nt 的列数 = 91。
    #[test]
    fn the_routed_fusion_extraction_has_the_declared_width() {
        let inputs = crate::vecdyn::DynInputs { emu: None, cloud: None };
        let full = extract_routed("r6-vecdyn", true, None, &[], None, Some(&inputs))
            .expect("全量融合布局应当抽得出来");
        let nt = extract_routed("r6-vecdyn-nt", true, None, &[], None, Some(&inputs))
            .expect("中立子集融合布局应当抽得出来");
        assert_eq!(full.len(), 111);
        assert_eq!(nt.len(), 91);
        // 缺席时掩码列必须表达"没观测到"，不能是"观测到没有"。
        let nt_names = names_for_layout("r6-vecdyn-nt").unwrap();
        let i = nt_names
            .iter()
            .position(|n| *n == "mask.emu_ran")
            .expect("掩码列必须在");
        assert_eq!(nt[i], 0, "缺席时 mask.emu_ran 必须是 0（缺席 ≠ 0 的反面：这里 0 表示'没跑'）");
    }

    #[test]
    fn registry_names_agree_with_the_tsv() {
        let l = vec3();
        let n = names_for_layout("r6-vec3").unwrap();
        assert_eq!(n.len(), 316);
        assert_eq!(l.features, n, "TSV 与 names.txt 逐行不一致");
        assert_eq!(n, vec3_names(), "vec3_names 必须委托注册表，不许另写一份");
    }

    #[test]
    fn names_sha256_is_stable_but_sensitive_to_any_edit() {
        let d = get("r6-vec3").unwrap();
        let h = d.names_sha256();
        assert_eq!(h.len(), 64);
        assert_eq!(h, d.names_sha256(), "同一份名字表两次摘要必须一致");
        assert_eq!(Some(h.clone()), names_sha256("r6-vec3"));

        // 「改义不改名」——只是交换两列顺序，摘要必须变。
        let mut swapped = d.names_vec();
        swapped.swap(0, 1);
        let mut buf = String::new();
        for n in swapped {
            buf.push_str(n);
            buf.push('\n');
        }
        assert_ne!(h, r6_hash::sha256(buf.as_bytes()).hex(), "重排两列却没变");

        // 追加一列也必须变。
        let mut appended = d.names_vec();
        appended.push("extra.column");
        let mut buf2 = String::new();
        for n in appended {
            buf2.push_str(n);
            buf2.push('\n');
        }
        assert_ne!(h, r6_hash::sha256(buf2.as_bytes()).hex(), "加一列却没变");
    }

    #[test]
    fn mutable_table_is_the_single_source() {
        let d = get("r6-vec3").unwrap();
        assert_eq!(d.mutable.len(), 17);
        // 逐列比对：注册表与 vec2::is_mutable 对 316 个名字的判断必须完全相同。
        for name in d.names_vec() {
            assert_eq!(d.is_mutable(name), crate::vec2::is_mutable(name), "{name}");
            assert_eq!(is_mutable("r6-vec3", name), d.is_mutable(name), "{name}");
        }
        // 表里的每个名字必须真的存在于布局中（错别字会让封顶静默失效）。
        for name in crate::vec2::MUTABLE_COLUMNS {
            assert!(d.is_mutable(name), "{name} 未在注册表中");
            assert!(
                d.names_vec().contains(name),
                "{name} 不在 316 列里 —— 表里写了错别字"
            );
        }
        assert!(
            !is_mutable("unknown-layout", "coff.timestamp"),
            "未注册布局不许默认按旧表判可控"
        );
    }

    #[test]
    fn extractor_routes_to_vec2_exactly() {
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = r6_pe::PeView::parse(&bytes).unwrap();
        let via = extract_for("r6-vec3", &pe, &bytes, None).expect("已注册布局必须有抽取器");
        let direct = crate::vec2::extract(&pe, &bytes, None);
        assert_eq!(via.len(), 316);
        assert_eq!(via, direct, "路由结果必须与直接调用逐位相同");
        assert!(extract_for("r6-vec2", &pe, &bytes, None).is_none());
        assert!(extract_for("unknown", &pe, &bytes, None).is_none());
        assert_eq!(extractor_id("r6-vec3"), Some("vec2@1"));
        assert_eq!(extractor_id("unknown"), None);
    }

    #[test]
    fn vec3_ignores_the_clock_bitwise() {
        // 316 维是**交付中的**布局（vec3 模型仍在册）。给它加一个 now 参数是为了统一
        // 签名，不是因为要用时钟 —— 这条断言把"忽略"变成可执行的，而不是注释里的承诺。
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = r6_pe::PeView::parse(&bytes).unwrap();
        let a = crate::vec2::extract(&pe, &bytes, None);
        let b = crate::vec2::extract(&pe, &bytes, Some(1_795_000_000));
        let c = crate::vec2::extract(&pe, &bytes, Some(2_000_000_000));
        assert_eq!(a, b, "r6-vec3 没有依赖时刻的列，给不给时钟必须逐位相同");
        assert_eq!(b, c, "r6-vec3 不得随时钟取值变化");
    }

    #[test]
    fn calibrated_trees_exposes_the_registered_contract() {
        let t = crate::gbdt::CalibratedTrees::parse(MODEL, CAL).unwrap();
        let d = get("r6-vec3").unwrap();
        assert_eq!(t.layout(), "r6-vec3");
        assert_eq!(t.extractor_id(), d.extractor_id);
        assert_eq!(t.names_sha256(), d.names_sha256());
        assert_eq!(t.n_features(), 316);
    }

    #[test]
    fn an_unregistered_layout_is_refused_not_padded() {
        let m = MODEL.replace("r6-vec3\t316", "r6-vec9\t316");
        let c = CAL.replace("r6-vec3", "r6-vec9");
        let e = crate::gbdt::CalibratedTrees::parse(&m, &c).unwrap_err();
        assert!(format!("{e}").contains("不进证据链"), "{e}");
    }

    #[test]
    fn every_registered_layout_has_a_working_extractor() {
        // `CalibratedTrees::parse` 保证 layout 在册 ⇒ 引擎侧 `extract_for` 对同一 id
        // 必然 Some。这条把「装载校验」与「引擎路由」钉在同一个集合上：
        // 将来有人只登记布局却忘了配抽取器，这里当场红，而不是等运行时静默不评分。
        // 也说明 scan.rs 那个 `else`（无抽取器 → fail-closed）在当前设计下是
        // **不可达的纵深防御**，不是一条已经被触发过的新路径。
        //
        // 2026-11-21：注册表有**三种**抽取器形态（PE 结构 / 非 PE 字节 / 融合），
        // 逐个按它**声明的输入面**喂对应的字节 —— 混着喂会让非 PE 布局撞上
        // `extract()` 的 debug_assert，PE 布局拿不到自己那一路。
        let bytes = r6_pe::synthetic_pe_for_test();
        let pe = r6_pe::PeView::parse(&bytes).unwrap();
        for d in REGISTRY {
            let v = if d.dyn_extractor.is_some() {
                // 融合布局：仿真执行事实只有仿真跑完才有，这里用"没跑仿真"的那一档。
                let inputs = crate::vecdyn::DynInputs {
                    emu: None,
                    cloud: None,
                };
                extract_dyn_for(d.id, &inputs)
                    .unwrap_or_else(|| panic!("布局 {} 已登记却没有可用的融合抽取器", d.id))
            } else {
                match d.format {
                    InputFormat::Pe => extract_for(d.id, &pe, &bytes, None)
                        .unwrap_or_else(|| panic!("布局 {} 已登记却没有可用抽取器", d.id)),
                    InputFormat::Elf => d
                        .extract_bytes(&minimal_elf(), None)
                        .unwrap_or_else(|| panic!("布局 {} 已登记却没有可用抽取器", d.id)),
                }
            };
            assert_eq!(
                v.len(),
                d.names_vec().len(),
                "{} 抽取器维数与名字表不符",
                d.id
            );
        }
    }

    /// 一个**最小可解析**的 64 位 ELF 头（64 字节，无节表无程序头）。
    /// 只用来喂非 PE 布局的抽取器 —— 它能走通头部字段的边界检查，
    /// 其余列落在"缺失"分支上，正是我们要的那一档。
    fn minimal_elf() -> Vec<u8> {
        let mut d = vec![0u8; 64];
        d[0..4].copy_from_slice(b"\x7fELF");
        d[4] = 2; // ELFCLASS64
        d[5] = 1; // ELFDATA2LSB
        d[6] = 1; // EV_CURRENT
        d[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        d[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // e_machine = x86-64
        d
    }

    #[test]
    fn reading_uses_the_registrys_mutable_table() {
        // 分裂在第 9 维 coff.timestamp（可控列）。这条钉住：判据走的是
        // 注册表那条路，而不是原来硬编码的 vec2::is_mutable。
        let t = crate::gbdt::CalibratedTrees::parse(MODEL, CAL).unwrap();
        let mut v = vec![0i64; 316];
        v[9] = 1000;
        let r = t.read(&v).unwrap();
        assert_eq!(r.mutable_share_permille, 1000);
        assert!(r.rests_only_on_mutable());
    }
}
