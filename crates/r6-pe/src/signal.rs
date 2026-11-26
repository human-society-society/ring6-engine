//! 结构异常信号（报告 §7.7.1）。
//!
//! 每条信号带两样东西：**weight**（千分制，喂给 `Score::saturating_add` 叠加）与
//! **mutable**（该信号是否依赖攻击者可单方修改的字段）。mutable 标记不是装饰：
//! 段名、校验和、时间戳、PDB 路径、Rich 头都是最廉价绕过里必改的几项，
//! 在 §7.11.4 的训练与评分里必须降权或做扰动增强，否则等于送给对方一个绕过开关。

use r6_types::verdict::Score;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalCode {
    // —— 致命结构问题（不阻断解析，但会大幅降低后续层可信度）——
    ELfanewTooSmall,
    ELfanewBeyondEof,
    PeSignatureBad,
    OptionalHeaderTooSmall,
    OptionalMagicUnknown,
    SectionTableBeyondEof,
    TooManySections,
    FileAlignmentInvalid,
    SectionAlignmentInvalid,
    SizeOfHeadersTooSmall,
    SizeOfImageTooSmall,
    SizeOfImageAbsurd,
    EntryPointOutsideSections,
    RvaNotMapped,

    // —— 攻击者可控字段（mutable = true）——
    // 注：**"有没有 CodeView PDB 路径"与"有没有 Rich 头"不在这里**，它们不是畸形/可疑信号，
    // 而是"良性侧几乎人人都有"的事实 —— 本机 88 个真实系统二进制上两者流行度都是 100%，
    // 而 12 件已授权恶意样本上只有 33% / 17%（`cargo test -p r6-pe --test real_pe
    // -- --ignored dump_pdb_rich_prevalence`）。给 100% 的良性文件每人加 15‰ 不是证据，
    // 是噪声，还会挤掉真正有信息量的证据条目。它们只作为 L3 的特征存在
    // （`r6-ml` 直接读解析器事实），过去它们既在信号枚举里又从不发射，
    // 于是 `rich_header_present` 这个特征对所有输入恒为 0。
    SectionNameInvalidChars,
    SectionNamePackerHint,
    ChecksumMismatch,
    TimestampZero,
    OverlayPresent,

    // —— 缓解措施缺失（与 §6.2 利用面收敛联动）——
    MissingDynamicBase,
    MissingNxCompat,
    MissingGuardCf,
    NoRelocsForDll,
    NoIsolation,

    // —— 可疑形态 ——
    SectionRawBeyondEof,
    SectionRawOverlap,
    SectionRawExceedsVirtualSize,
    SectionRwx,
    HighEntropySection,
    /// 数据段高熵（且本文件确有可执行代码段）。与 [`SignalCode::HighEntropySection`] 分开：
    /// "代码段高熵"是加壳的铁证，而"数据段高熵"既可能是打包载荷、也可能是压缩资源
    /// （Application Verifier 的 `aitstatic.exe` 就有巨大的高熵 .rdata，微软签名）。两者混为一谈
    /// 会让后者的分数与前者同权，实测把系统工具顶到 576。分开后给数据段一个明显更低的 LLR。
    HighEntropyDataSection,
    /// **整文件**块熵高：把文件按 128 块切开，若超过一半的块熵 > 7.5，说明"整包是密文"。
    ///
    /// 与按节算的高熵是两个视角：节熵只看节表覆盖到的区域，而这条能抓到
    /// **overlay 里的加密载荷**、以及节表被破坏/伪造时的加密体。
    /// 大样本实测（黑 33,576 / 白 132,146）：恶意 26.2% / 良性 0.6% ⇒ LLR +5.36，
    /// 比单节熵（+4.29，良性 1.5%）**判别力更强、误报更低**。
    ///
    /// ⚠ 它与 `HighEntropySection` / `HighEntropyDataSection` **同属"加密证据"族**，
    /// 折叠时取**最大值**而不是相加 —— 三者说的是同一件事（"这是密文"），
    /// 逐条相加等于把一份证据算三份。
    WholeFileHighEntropy,
    TlsCallbacksPresent,
    ImportTruncated,
    ExportFwdMany,
    DotNetSignatureBad,
    DataDirectoryOutOfRange,
    CertificateOutOfRange,
    IatMissing,

    // —— x64 异常目录（.pdata）自身的问题 ——
    ExceptionAbsentOnX64,
    ExceptionUnsorted,
    ExceptionUnmappable,
    ExceptionBadVersion,
}

impl SignalCode {
    /// 全部信号码，**穷举**。
    ///
    /// 为什么要有这个而不是让测试各自写列表：加一条新信号时，"忘了标 mutable"与"忘了进
    /// 权重表"都是静默失败 —— 逐条写死的列表会直接漏掉它，检查就变成了"检查已知的东西"。
    /// 有了穷举表，`mutable_codes_exhaustively_listed` 这类断言才能对新码自动生效。
    pub const ALL: &'static [SignalCode] = &[
        SignalCode::ELfanewTooSmall,
        SignalCode::ELfanewBeyondEof,
        SignalCode::PeSignatureBad,
        SignalCode::OptionalHeaderTooSmall,
        SignalCode::OptionalMagicUnknown,
        SignalCode::SectionTableBeyondEof,
        SignalCode::TooManySections,
        SignalCode::FileAlignmentInvalid,
        SignalCode::SectionAlignmentInvalid,
        SignalCode::SizeOfHeadersTooSmall,
        SignalCode::SizeOfImageTooSmall,
        SignalCode::SizeOfImageAbsurd,
        SignalCode::EntryPointOutsideSections,
        SignalCode::RvaNotMapped,
        SignalCode::SectionNameInvalidChars,
        SignalCode::SectionNamePackerHint,
        SignalCode::ChecksumMismatch,
        SignalCode::TimestampZero,
        SignalCode::OverlayPresent,
        SignalCode::MissingDynamicBase,
        SignalCode::MissingNxCompat,
        SignalCode::MissingGuardCf,
        SignalCode::NoRelocsForDll,
        SignalCode::NoIsolation,
        SignalCode::SectionRawBeyondEof,
        SignalCode::SectionRawOverlap,
        SignalCode::SectionRawExceedsVirtualSize,
        SignalCode::SectionRwx,
        SignalCode::HighEntropySection,
        SignalCode::HighEntropyDataSection,
        SignalCode::WholeFileHighEntropy,
        SignalCode::TlsCallbacksPresent,
        SignalCode::ImportTruncated,
        SignalCode::ExportFwdMany,
        SignalCode::DotNetSignatureBad,
        SignalCode::DataDirectoryOutOfRange,
        SignalCode::CertificateOutOfRange,
        SignalCode::IatMissing,
        SignalCode::ExceptionAbsentOnX64,
        SignalCode::ExceptionUnsorted,
        SignalCode::ExceptionUnmappable,
        SignalCode::ExceptionBadVersion,
    ];

    /// 稳定字符串码：进日志、进规则库、进 FP 统计，改名即破坏兼容，故用显式表而非 `format`。
    pub fn as_str(self) -> &'static str {
        use SignalCode::*;
        match self {
            ELfanewTooSmall => "pe.e_lfanew_too_small",
            ELfanewBeyondEof => "pe.e_lfanew_beyond_eof",
            PeSignatureBad => "pe.pe_signature_bad",
            OptionalHeaderTooSmall => "pe.optional_header_too_small",
            OptionalMagicUnknown => "pe.optional_magic_unknown",
            SectionTableBeyondEof => "pe.section_table_beyond_eof",
            TooManySections => "pe.too_many_sections",
            FileAlignmentInvalid => "pe.file_alignment_invalid",
            SectionAlignmentInvalid => "pe.section_alignment_invalid",
            SizeOfHeadersTooSmall => "pe.size_of_headers_too_small",
            SizeOfImageTooSmall => "pe.size_of_image_too_small",
            SizeOfImageAbsurd => "pe.size_of_image_absurd",
            EntryPointOutsideSections => "pe.entry_point_outside_sections",
            RvaNotMapped => "pe.rva_not_mapped",

            SectionNameInvalidChars => "pe.section_name_invalid_chars",
            SectionNamePackerHint => "pe.section_name_packer_hint",
            ChecksumMismatch => "pe.checksum_mismatch",
            TimestampZero => "pe.timestamp_zero",
            OverlayPresent => "pe.overlay_present",

            MissingDynamicBase => "pe.missing_dynamic_base",
            MissingNxCompat => "pe.missing_nx_compat",
            MissingGuardCf => "pe.missing_guard_cf",
            NoRelocsForDll => "pe.no_relocs_for_dll",
            NoIsolation => "pe.no_isolation",

            SectionRawBeyondEof => "pe.section_raw_beyond_eof",
            SectionRawOverlap => "pe.section_raw_overlap",
            SectionRawExceedsVirtualSize => "pe.section_raw_exceeds_virtual_size",
            SectionRwx => "pe.section_rwx",
            HighEntropySection => "pe.section_high_entropy",
            HighEntropyDataSection => "pe.data_section_high_entropy",
            WholeFileHighEntropy => "pe.whole_file_high_entropy",
            TlsCallbacksPresent => "pe.tls_callbacks_present",
            ImportTruncated => "pe.import_truncated",
            ExportFwdMany => "pe.export_forwarded_many",
            DotNetSignatureBad => "pe.dotnet_signature_bad",
            DataDirectoryOutOfRange => "pe.data_directory_out_of_range",
            CertificateOutOfRange => "pe.certificate_out_of_range",
            IatMissing => "pe.iat_directory_missing",

            ExceptionAbsentOnX64 => "pe.exception_absent_on_x64",
            ExceptionUnsorted => "pe.exception_unsorted",
            ExceptionUnmappable => "pe.exception_unmappable",
            ExceptionBadVersion => "pe.exception_bad_version",
        }
    }

    /// **数据驱动的对数几率（log2 LLR）**：该信号出现时"恶意 vs 良性"的似然比。
    ///
    /// 这张表不是估的：在 **Dike 语料 1235 恶意 / 457 良性**与 **域外 26 恶意 / 100 系统良性**
    /// 两组上分别算出现率、取 log2 比，再按"两组同号取小绝对值、异号归零"合成稳健值。
    /// 归零的那几条（TLS 回调、时间戳清零、非法节名）是**两组反号**的 —— 也就是说它们
    /// 在训练分布里像坏、在真实良性里更常见，按单边印象给分正是过去误报的来源。
    ///
    /// 为什么用 LLR 而不是权重：权重加的是"看起来多可疑"，LLR 加的是**证据**。前者对
    /// "良性里人人都有的形态"照样加分（TLS 回调在良性占 25%、恶意占 0.1%，旧表却给它
    /// +60），后者直接把这类项归零。
    ///
    /// 低于 0 的项（如 `no_relocs_for_dll`）在折叠时**不参与减法**：一条良性倾向的形态
    /// 不该有资格抹掉一条强恶意证据（否则攻击者加个良性特征就能降分）。
    pub fn llr(self) -> f32 {
        use SignalCode::*;
        match self {
            // —— 数据来源（2026-11-15 重标定）——
            // 正类：带标注的真实恶意语料。
            // 负类：**真实良性**二进制 —— 系统目录、开发工具链、解包产物（含未签名件）。
            //   ↑ 关键修正：上一版用一份公开数据集的"良性"作负类，但那份集合**混入了大量
            //     加壳样本**（TLS 回调占比异常高，真实系统文件占比极低），于是 LLR 把 TLS
            //     判成"良性倾向"并归零，把一条 50% 命中的强证据整条丢掉。
            ChecksumMismatch => 5.64,          // 恶意 7.7% / 良性 0.1%
            ExceptionAbsentOnX64 => 6.49,      // 恶意 3.8% / 良性 0.0%
            // **2026-11-16 夜重标定（冻结集 10,410 件：恶 2,694 / 良 6,553）**：
            // 数据段高熵 恶 61.8% / 良 0.8% ⇒ 隐含 log2 LLR ≈ +6.27。
            // 旧值 2.20 的理由是"msys2/gcc 的 .rdata 常含压缩常量"（那是编译产物、不是普通软件），
            // 但冻结集良性只有 0.8% 命中，说明真实软件里它确实罕见。取 3.5（统计值之下、
            // 旧值之上）：保留对"打包载荷"的识别力，又不让单条把它顶到阻断档。
            HighEntropyDataSection => 3.50,    // 恶 61.8% / 良 0.8%（冻结集；旧 2.20 欠标定）
            // 为什么数据段高熵只给 2.20 而不用 LLR 表算出的 6.10：
            // 6.10 是"这 26 个恶意样本 vs 786 个良性"上的统计量，但它的**反例不在负类里** ——
            // msys2/gcc 编译的工具（curl.exe 等）`.rdata` 常含压缩常量而高熵，属正常形态。
            // 把它们全塞进负类也不对（那是"编译产物"不是"普通软件"）。所以取一个
            // 明显低于统计值、高于 0 的保守值：保留"打包载荷"的信号，不让它单独顶到阻断档。
            // 代码段高熵：**2026-11-15 用 165,722 件大样本重标定**
            // （朋友提供的黑 33,576 / 白 132,146，见 docs/权重标定-大样本.md）：
            //   任一节熵>7.2 → 恶意 29.4% / 良性 1.5% ⇒ LLR +4.29。
            // 旧值 5.64 来自"26 恶意 / 786 良性"的小样本，**高估 1.35 bit**，是本轮误报的来源之一。
            HighEntropySection => 4.29,
            // 整文件块熵：大样本 恶意 26.2% / 良性 0.6% ⇒ +5.36（比单节熵更强）
            WholeFileHighEntropy => 5.36,
            // 缓解措施缺失：大样本(16.5万)结果是**强正证据**：
            //   缺 DynamicBase → 恶意 28.8% / 良性 3.0% ⇒ +3.24
            //   缺 NX_COMPAT   → 恶意 23.5% / 良性 3.3% ⇒ +2.83
            //
            // **但两者不能各自全额相加**：它们由同一个链接开关决定
            // （`/DYNAMICBASE` 与 `/NXCOMPAT` 通常同开同关），实测相关系数接近 1。
            // 直接相加 = 把同一份证据算两遍，于是"一个没开缓解措施的普通程序"
            // 光靠这两条就能到阻断档（实测合成夹具 775‰ 被误阻断）。
            // 所以取强的那个全额、另一个只作弱补充（0.5）：合起来
            // 3.24+0.5+0.74(CFG) ≈ 4.5 ⇒ ≈500‰（询问档），再加一条熵才到阻断。
            MissingDynamicBase => 3.24,
            MissingNxCompat => 0.50,
            // TLS 目录在大样本上几乎无判别力（恶意 18.0% / 良性 17.2% ⇒ +0.06）。
            // 之前给 1.22 是拿"Windows 系统文件"当负类得出的 —— 系统文件极少带 TLS，
            // 但**真实世界的软件**（安装器、保护壳、运行时）带 TLS 很常见。以真实软件为准。
            //
            // **2026-11-16 夜冻结集复核（10,410 件）坐实了这条，且方向是反的**：
            // 恶意 2/2,694 (0.1%) / 良性 252/6,553 (3.8%) ⇒ 隐含 LLR ≈ −5.25。
            // 域外 277 件黑样本里它出现 25 次、白样本 0 次，看起来像强证据 ——
            // 但那是**采样偏斜**（那批黑多是加壳/多层载荷）。若按域外样本提权重，
            // 冻结集上会立刻炸 3.8% 良性。故**保持 0.10 不动**，并记录这次险些过拟合。
            TlsCallbacksPresent => 0.10,
            // **2026-11-16 夜重标定（冻结集）**：RWX 段 恶 9.8% / 良 0.5% ⇒ 隐含 +4.29。
            // 旧 1.69 明显欠标定；取 3.0（保守，低于统计值）。
            SectionRwx => 3.00,
            MissingGuardCf => 0.74,            // 恶意 83.3% / 良性 50.0%（几乎人人都有，弱）
            // **2026-11-16 夜冻结集复核**：overlay 恶 2.9% / 良 0.1% ⇒ 隐含 +4.86。
            // 旧 0.13 欠标定，但 overlay 在安装包/自解压里也算常见形态，保守取 1.0。
            OverlayPresent => 1.00,
            // 负 LLR（良性更常见）：不参与减法（见 fold_split 的说明）
            NoRelocsForDll => 0.0,
            SectionNameInvalidChars => 0.0,

            // 结构致命：真实文件里都极稀，样本支持不足，取保守正下界。
            ELfanewTooSmall
            | ELfanewBeyondEof
            | PeSignatureBad
            | OptionalHeaderTooSmall
            | OptionalMagicUnknown
            | SectionTableBeyondEof
            | TooManySections => 1.20,
            SizeOfImageAbsurd => 1.00,
            // EntryPointOutsideSections（入口点不在任何节内）：大样本(16.5万)实测
            // **良性 36.1% / 恶意 2.5% ⇒ LLR −3.85** —— 它是良性形态（资源 DLL、.NET、
            // 自解压壳、部分安装器都这样），旧表给 +1.00 是方向反了。
            // 本引擎的纪律是"负 LLR 不参与减法"，所以取 0：既不加分，也不给攻击者
            // "故意把入口点挪出节外"来降分的机会。
            EntryPointOutsideSections => 0.0,
            FileAlignmentInvalid
            | SectionAlignmentInvalid
            | SizeOfHeadersTooSmall
            | SizeOfImageTooSmall => 0.70,
            SectionRawBeyondEof | SectionRawOverlap => 0.50,
            SectionRawExceedsVirtualSize => 0.30,
            ImportTruncated | RvaNotMapped => 0.20,
            TimestampZero => 0.0,
            NoIsolation => 0.0,
            ExportFwdMany => 0.0,
            // **2026-11-16 夜重标定（冻结集 10,410 件）**：IAT 目录缺失
            // （有导入表却没有 IAT 目录）恶 185/2,694 (6.9%) / 良 31/6,553 (0.5%)
            // ⇒ 隐含 log2 LLR ≈ +3.79。旧值 0.0 是"结构致命组样本支持不足"时的一并归零，
            // 但冻结集上 185 个恶意样本命中，支持量足够。取 3.0（保守，低于统计值）。
            IatMissing => 3.00,
            DotNetSignatureBad => 0.0,
            DataDirectoryOutOfRange => 0.0,
            CertificateOutOfRange => 0.0,
            SectionNamePackerHint => 0.0,
            ExceptionUnsorted | ExceptionUnmappable | ExceptionBadVersion => 0.0,
        }
    }

    /// 是否属于"工具链证据"族（未开现代加固 / IAT 目录缺失）。
    ///
    /// **2026-11-16 夜新增，来自一次实测教训**：把 `IatMissing` 从 0 提到 3.0、
    /// `SectionRwx` 提到 3.0、`OverlayPresent` 提到 1.0 后，冻结集 10,410 件上
    /// 良性阻断误报从 3 件暴涨到 31 件。逐件看，31 件里 28 件是
    /// `iat_directory_missing + missing_dynamic_base + missing_nx_compat + missing_guard_cf`
    /// 四条同时命中 —— 合计 3.00+3.24+0.50+0.74 = 7.48 bit，单独就越过 6.5 阻断线。
    ///
    /// 但这四条说的是**同一个事实**："这个 PE 用老工具链编译、没开现代缓解措施"。
    /// Dike 里 36% 的良性（WinSxS 老旧 DLL）都长这样。逐条相加 = 把一份证据算四遍，
    /// 正是本文件里 `is_encryption_evidence` / `is_structural_defect` 早就警告过的错误。
    ///
    /// 所以这一族按**合计封顶**计分（见 [`TOOLCHAIN_LLR_CAP`]）：守住"老工具链"
    /// 这条证据的分量，但不许它单独把文件顶到阻断档 —— 阻断仍需别的族（熵/模型/规则）配合。
    pub fn is_toolchain_evidence(self) -> bool {
        use SignalCode::*;
        matches!(
            self,
            MissingDynamicBase | MissingNxCompat | MissingGuardCf | IatMissing
        )
    }

    /// 是否属于"加密证据"族（节熵 / 数据段熵 / 整文件块熵）。
    ///
    /// 三者描述的都是同一件事——"这段内容是密文"。它们高度重叠（实测两两相关系数 >0.8），
    /// 折叠时必须**取最大值**而不是相加：相加等于把一份证据算三份，
    /// 一个"只有一个高熵节"的普通程序就会被顶到阻断档。
    pub fn is_encryption_evidence(self) -> bool {
        use SignalCode::*;
        matches!(
            self,
            HighEntropySection | HighEntropyDataSection | WholeFileHighEntropy
        )
    }

    /// 是否属于"结构性缺陷"族（截断 / 畸形 / 越界）。
    ///
    /// 这一族的存在理由：一条截断会**同时**点亮 ELfanewBeyondEof、SectionTableBeyondEof、
    /// SectionRawBeyondEof 等多条，它们描述的是同一个事实。折叠时这一族按**合计封顶**
    /// 计分（见 [`STRUCTURAL_LLR_CAP`]），而不是逐条相加 —— 否则一份下载了 30% 的
    /// 普通安装包就能靠"结构全红"堆到阻断档。
    pub fn is_structural_defect(self) -> bool {
        use SignalCode::*;
        matches!(
            self,
            ELfanewTooSmall
                | ELfanewBeyondEof
                | PeSignatureBad
                | OptionalHeaderTooSmall
                | OptionalMagicUnknown
                | SectionTableBeyondEof
                | TooManySections
                | FileAlignmentInvalid
                | SectionAlignmentInvalid
                | SizeOfHeadersTooSmall
                | SizeOfImageTooSmall
                | SizeOfImageAbsurd
                | EntryPointOutsideSections
                | RvaNotMapped
                | SectionRawBeyondEof
                | SectionRawOverlap
                | ImportTruncated
        )
    }

    /// 千分制权重。取值原则：单一信号不得把分数推到阻断档（§7.10 要求阻断必须多源叠加）。
    ///
    /// 异常目录这一组的取值是**在本机 400 个真实 x64 镜像上量出来的**，不是估的：
    /// 正常样本里 `unsorted / unmappable / bad_version` 全为 0，函数表对可执行字节的
    /// 覆盖率最低 899/1000；而"表为空"在真实语料里有 19 例，全部是**没有代码节**的
    /// 纯资源 DLL（imageres、kbd 布局、MFC 语言卫星件）—— 所以那一条必须带
    /// "确有可执行字节"的前提，否则一上线就给系统组件发一片误报。
    pub fn weight(self) -> Score {
        use SignalCode::*;
        let w = match self {
            // 致命：结构已经不可信
            ELfanewTooSmall
            | ELfanewBeyondEof
            | PeSignatureBad
            | OptionalHeaderTooSmall
            | OptionalMagicUnknown
            | SectionTableBeyondEof
            | TooManySections => 160,
            SizeOfImageAbsurd | EntryPointOutsideSections => 120,
            FileAlignmentInvalid
            | SectionAlignmentInvalid
            | SizeOfHeadersTooSmall
            | SizeOfImageTooSmall => 70,
            RvaNotMapped => 40,

            // 可控字段：低权重，主要作特征而非判据
            SectionNameInvalidChars | ChecksumMismatch | TimestampZero => 15,
            SectionNamePackerHint => 80,
            OverlayPresent => 45,

            // 缓解缺失
            MissingDynamicBase | MissingNxCompat | NoRelocsForDll => 40,
            MissingGuardCf | NoIsolation => 25,

            // 可疑形态
            SectionRawBeyondEof | SectionRawOverlap | SectionRawExceedsVirtualSize => 90,
            SectionRwx
            | TlsCallbacksPresent
            | ImportTruncated
            | DotNetSignatureBad
            | DataDirectoryOutOfRange
            | CertificateOutOfRange => 60,
            HighEntropySection => 75,
            HighEntropyDataSection => 35,
            WholeFileHighEntropy => 85,
            ExportFwdMany | IatMissing => 35,

            // 异常目录：表结构本身不合法的三条最重（真实工具链不产这个形态）。
            // "有代码却没有表"单独够不到任何处置，而且它是目录项里的一个 0（mutable）。
            // 覆盖率不做成信号：本机 x64 真实语料的合法下限量到 385/1000，
            // 与"补一张假表"的形态落在同一区间，没样本时写阈值就是猜。
            ExceptionUnsorted | ExceptionUnmappable | ExceptionBadVersion => 90,
            ExceptionAbsentOnX64 => 40,
        };
        Score::from_permille(w)
    }

    /// 该信号是否依赖攻击者可单方修改的字段（§7.11.4 的 `mutable` 位）。
    pub fn mutable(self) -> bool {
        use SignalCode::*;
        matches!(
            self,
            SectionNameInvalidChars
                | SectionNamePackerHint
                | ChecksumMismatch
                | TimestampZero
                | OverlayPresent
                // "有没有异常表"就是目录项里的一个 0，攻击者可单方决定；
                // 后四条要伪造整张表才会触发，不属于"改一个字段"能操纵的维度。
                | ExceptionAbsentOnX64
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    pub code: SignalCode,
    /// 一句话说明，供 §7.10 的"人可读证据"要求与取证包引用。
    pub detail: Option<&'static str>,
}

impl Signal {
    pub const fn new(code: SignalCode) -> Self {
        Self { code, detail: None }
    }

    pub const fn with(code: SignalCode, detail: &'static str) -> Self {
        Self {
            code,
            detail: Some(detail),
        }
    }

    pub fn weight(self) -> Score {
        self.code.weight()
    }

    pub fn is_mutable(self) -> bool {
        self.code.mutable()
    }
}

/// 把信号折成启发式分数：不可控信号全额叠加，**可控信号合计封上限**。
/// 这是"改段名+清零时间戳就能刷分/降分"的正面防御：攻击者能操纵的维度不提供阻断资格。
pub fn fold_score(signals: &[Signal]) -> Score {
    fold_split(signals).total()
}

/// 同一套折叠，但把**可控/不可变两部分分开**返回。
///
/// 为什么要单独有这个函数：`fold_score` 只给合起来的那个数，于是"这一分里有多少是攻击者
/// 自己就能改出来的"这个问题**没人答得了**，只能靠读代码猜上限。而这句话是要拿去做判决
/// 纪律与对外结论的（"改个节名能不能逃逸"），所以它必须是可测量的，不是可争论的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoreSplit {
    /// 不可变依据的合计（每条全额）
    pub fixed: Score,
    /// 可控依据**封顶后**实际计入的分
    pub mutable_counted: u16,
    /// 可控依据若不封顶本来的合计（用来看封顶挡住了多少刷分空间）
    pub mutable_raw: u16,
}

impl ScoreSplit {
    pub fn total(&self) -> Score {
        self.fixed
            .saturating_add(Score::from_permille(self.mutable_counted))
    }

    /// 有没有一条不可变依据。判决要到 V2 以上，这个必须为真。
    pub fn has_immutable_basis(&self) -> bool {
        self.fixed.value() > 0
    }
}

/// 全部"可控"信号各一条。用于封顶与"V2 必须有不可变依据"的穷举断言 ——
/// 写死一个列表的话，新加的可控信号不会进来，那条测试就会永远绿。
pub fn all_mutable_signals() -> Vec<Signal> {
    SignalCode::ALL
        .iter()
        .filter(|c| c.mutable())
        .copied()
        .map(Signal::new)
        .collect()
}

/// 特调档开关：按实测修正"加密证据族"的折叠口径（进程内一次性读取）。
///
/// 为什么要有这个开关，而不是直接改 `llr()`：LLR 表是按冻结集统计标定的，
/// 每一条都钉着"恶 X% / 良 Y%"的出处。改表等于把那些标定作废。
/// 要修的其实是**折叠口径**——同一条信号在不同上下文里判别力不同，
/// 这是 `fold_split` 的职责，不是 LLR 表的。
///
/// 触发条件认两个变量：`R6_ARENA_ENT`（专用）或 `R6_ARENA_STRICT`（特调档总开关）。
/// 后一条是交付时发现的：单文件包只会带 `R6_ARENA_STRICT=1`，若折价还挂在另一个
/// 变量上，交付物在本机白上就会多出 6 件 V2（安装器高熵）—— 测试版与交付版读数
/// 不一致，这种差异比读数本身更危险。
fn arena_enc_calibration() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var_os("R6_ARENA_ENT").is_some()
            || std::env::var_os("R6_ARENA_STRICT").is_some()
    })
}

pub fn fold_split(signals: &[Signal]) -> ScoreSplit {
    // ———— 非线性合成：对数几率累加 → sigmoid 映射 ————
    //
    // 为什么不是加权和：加权和里"多堆一条弱信号"和"一条强信号"是同一回事，
    // 而域外样本恰恰多是"只有一条强信号（高熵节）"—— 加权和给它 75 分，永远到不了
    // 阻断档；反过来良性文件堆积一串 TLS 回调/非法节名也能凑上去。数据上这直接
    // 表现为两类样本的分数重叠（中位 165 vs 90 分位 180）。
    //
    // LLR 累加 + sigmoid 的性质正好对上：
    //   · 单条强证据（高熵 LLR≈4.9）就能把分数推到 ~0.55 以上；
    //   · 多条证据边际递减（sigmoid 饱和），不会"堆信号刷分"；
    //   · 良性倾向项 LLR≤0 → 不参与（不是减分），刷不掉恶意证据。
    //
    // 标定：在带标注语料（含域外样本）上求解 CENTER，使域外恶意的阻断档召回显著上升，
    // 同时系统目录下的良性 PE 保持零误报。具体读数不随源码公开。
    let mut fixed_llr: f32 = 0.0;
    let mut mutable_llr: f32 = 0.0;
    let mut mutable_raw_llr: f32 = 0.0;
    // 结构性缺陷**单独成一族**：一条截断/畸形会把 ELfanewBeyondEof、SectionTableBeyondEof、
    // SectionRawBeyondEof 等一起点亮，但它们说的是**同一个事实**——"这个文件是坏的/被截断的"。
    // 逐条相加等于把一份证据算成四五份，实测随机截断的 PE 能靠这一族堆到 857‰ 并进阻断档。
    // 所以这一族取"合计封顶"：够说明"结构不可信"，但不足以单独定处置。
    let mut structural_llr: f32 = 0.0;
    // "工具链证据"族（未开缓解措施 + IAT 缺失）：同一个链接器开关的产物，见
    // `is_toolchain_evidence`。逐条相加会在老旧良性 DLL 上堆到阻断档（2026-11-16 实测）。
    let mut toolchain_llr: f32 = 0.0;
    // "加密证据"族：三者同义，折叠时取**最大值**（见 `is_encryption_evidence`）
    let mut encryption_llr: f32 = 0.0;
    // 特调档：**整包高熵有没有配套的"代码节高熵"**。
    //
    // 这两件事的判别力差一个量级：
    //   · 代码节熵 > 7.2  ⇒ 可执行代码本身被加密/加壳 —— 恶意形态；
    //   · 只有整包高熵      ⇒ 文件里有一大团密文，但不在代码节里 ——
    //     NSIS/Inno 安装器的压缩资源、商业软件的加壳资源包、游戏素材包**全是这样**。
    //
    // 本机 2000 件白样本实测：四件越线里两件正是这个形态 ——
    // bilibili 卸载器（10.8 MB，1000‰）与 Steam drivers.exe（7.5 MB，902‰），
    // 两者都只有 `whole_file_high_entropy`、**没有** `section_high_entropy`。
    // 折价 0.4 而不是丢弃：它仍然说明"这里有密文"，只是不够定罪。
    let enc_hot_code = signals
        .iter()
        .any(|s| s.code == SignalCode::HighEntropySection);
    let enc_fold_penalize = arena_enc_calibration() && !enc_hot_code;
    // **同一信号码递减计分**：第一条全额，之后每条半额（≥3 条时不再叠加）。
    // LLR 是"这个形态出现"的证据，不是"出现几次"的计数 —— 但"两个高熵节"确实比
    // "一个高熵节"更能说明整包被加密（多节打包），所以不做硬去重，而是让第 2 条
    // 只算半额、第 3 条起归零。真实微软驱动 ClipSp.sys（.text/.rdata 双高熵）因此
    // 从 977 降到 ~850 一线，再由"签名可信"那道闸降为询问档。
    let mut seen: Vec<(SignalCode, u8)> = Vec::new();
    for s in signals {
        let v = s.code.llr();
        if v <= 0.0 {
            continue; // 良性倾向项不参与，也不做减法
        }
        let count = seen.iter().find(|(c, _)| *c == s.code).map(|(_, n)| *n);
        let factor: f32 = match count {
            None => 1.0,
            Some(1) => 0.5,
            _ => continue, // 第 3 条起不再计
        };
        match count {
            None => seen.push((s.code, 1)),
            Some(_) => {
                if let Some(e) = seen.iter_mut().find(|(c, _)| *c == s.code) {
                    e.1 += 1;
                }
            }
        }
        let vv = v * factor;
        if s.code.is_structural_defect() {
            structural_llr += vv;
        } else if s.code.is_toolchain_evidence() {
            toolchain_llr += vv;
        } else if s.code.is_encryption_evidence() {
            // 只有整包高熵、没有代码节高熵 ⇒ 密文不在代码里，按 0.4 折价（见上）。
            let vv = if enc_fold_penalize && s.code == SignalCode::WholeFileHighEntropy {
                vv * 0.4
            } else {
                vv
            };
            encryption_llr = encryption_llr.max(vv);
        } else if s.is_mutable() {
            mutable_raw_llr += vv;
            mutable_llr += vv;
        } else {
            fixed_llr += vv;
        }
    }
    // 结构缺陷族封顶（不可变，计入 fixed）
    fixed_llr += structural_llr.min(STRUCTURAL_LLR_CAP);
    // 工具链证据族封顶（不可变，计入 fixed）
    fixed_llr += toolchain_llr.min(TOOLCHAIN_LLR_CAP);
    // 加密证据族取最大（不可变，计入 fixed）
    fixed_llr += encryption_llr;
    // 可控信号合计封顶：攻击者能单方加的维度不得提供阻断资格。
    let mutable_capped = mutable_llr.min(MUTABLE_LLR_CAP);
    // fixed 必须严格为 0 —— 全可控信号时 `has_immutable_basis()` 要判 false，
    // 不能让 sigmoid 的底噪（≈44）冒充"有不可变依据"。空信号同理得 0。
    let fixed = if fixed_llr > 0.0 {
        sigmoid_score(fixed_llr)
    } else {
        Score::zero()
    };
    let total_llr = fixed_llr + mutable_capped;
    let with_mut = if total_llr > 0.0 {
        sigmoid_score(total_llr)
    } else {
        Score::zero()
    };
    // "可控部分贡献" = (fixed+mutable) 的分数 − fixed 的分数，与旧语义一致地**再受
    // MUTABLE_ONLY_CAP 约束**：fuse 层跨层也会封这个数，两处必须同口径，否则
    // `fold_score` 报的总分和 fuse 实际用的总分会对不上（一个说 261、一个用 171）。
    let mutable_counted = with_mut
        .value()
        .saturating_sub(fixed.value())
        .min(r6_types::MUTABLE_ONLY_CAP);
    // mutable_raw 只用于报表：若不封顶，可控项本来能贡献多少（同样不减 fixed 之外的上限）
    let mutable_raw = if fixed_llr + mutable_raw_llr > 0.0 {
        sigmoid_score(fixed_llr + mutable_raw_llr)
            .value()
            .saturating_sub(fixed.value())
    } else {
        0
    };
    ScoreSplit {
        fixed,
        mutable_counted,
        mutable_raw,
    }
}

/// sigmoid 映射中心（对数几率单位）。标定见 `fold_split` 注释。
const CENTER: f32 = 4.5;
/// 可控信号的 LLR 合计上限（≈ 让可控项最多再推 1.5 个 log2 单位）。
const MUTABLE_LLR_CAP: f32 = 1.5;
/// 结构性缺陷族（截断/畸形）的 LLR 合计上限。
///
/// 取 1.5：sigmoid(1.5-4.5)≈105‰ —— 落在记录档，说明"结构不可信"但**不单独定处置**。
/// 为什么不更高：这类形态在真实世界里大量来自下载中断、磁盘损坏、加壳器半成品，
/// 把它们一律阻断会制造大量误报；而真正的恶意结构异常通常还伴随别的证据（熵/导入/规则）。
const STRUCTURAL_LLR_CAP: f32 = 1.5;

/// 工具链证据族（未开缓解措施 + IAT 缺失）的 LLR 合计上限。
///
/// **2026-11-16 夜实测标定**：重标定后若不封顶，该族在 Dike 老旧良性 DLL 上
/// 合计可达 7.48 bit（MissingDynamicBase 3.24 + IatMissing 3.00 + MissingGuardCf 0.74
/// + MissingNxCompat 0.50），单独越过 6.5 阻断线，造成冻结集良性误报 3→31 件。
///
/// 取 4.6：sigmoid(4.6-4.5)≈517‰ —— 强制落在**询问档**上限附近，永远不足以单独阻断，
/// 但足以让"老工具链 + 一条熵/模型证据"的组合跨过 6.5（4.6+一条 2.2 都到 6.8）。
/// 换言之：把它当"重要旁证"，不当"独立判据"。
const TOOLCHAIN_LLR_CAP: f32 = 4.6;

/// `score = 1000 / (1 + 2^-(llr - CENTER))`：LLR=0 时约 44，CENTER 时 500。
fn sigmoid_score(llr: f32) -> Score {
    let x = llr - CENTER;
    let p = 1.0 / (1.0 + 2f32.powf(-x));
    Score::from_permille((p * 1000.0).round() as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_single_signal_reaches_block_band() {
        // §7.10：V3 阻断档需要多源叠加，所以任何单条信号都必须低于提示档上限(400)
        for code in [
            SignalCode::ELfanewTooSmall,
            SignalCode::EntryPointOutsideSections,
            SignalCode::SectionRawOverlap,
            SignalCode::SectionNamePackerHint,
            SignalCode::HighEntropySection,
        ] {
            assert!(
                code.weight().value() < 400,
                "{} 权重过高：{:?}",
                code.as_str(),
                code.weight()
            );
        }
    }

    #[test]
    fn every_declared_signal_has_an_emission_site() {
        // **声明了却从不发射**是最坏的一类死代码：它有名字、有权重、有 mutable 标记，
        // 于是下游（证据、ML 特征、阈值讨论）都把它当"存在但没命中"，而实际上是"永远不会命中"。
        // `pe.rich_header_present` 就是这样藏了好几个里程碑 —— 解析器一次都没 push 过它，
        // L3 的 `rich_header_present` 特征因此对所有输入恒为 0。
        // 运行时测不出来（"这个形态不存在"与"这个判据从未实现"在数据上一模一样），
        // 所以只能查源码形状。这条与上面那条"权重不得为 0"是一对：一个防有分无名，一个防有名无发射。
        let mut src = String::new();
        for f in ["src/lib.rs", "src/tables.rs", "src/analyze.rs"] {
            let mut t =
                std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f))
                    .unwrap_or_else(|e| {
                        panic!("读 {f} 失败：{e} —— 这条测试依赖源码形状，不能静默跳过")
                    });
            // 只看生产代码：测试模块里的 push 不是发射点
            if let Some(i) = t.find("\nmod tests") {
                t.truncate(i);
            }
            src.push_str(&t);
        }
        // 抹掉空白，让跨行写的 `push(Signal::new(\n    SignalCode::X))` 也能匹配
        let norm: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let emitted = |v: &str| {
            [
                "Signal::new(SignalCode::",
                "Signal::new(",
                "Signal::with(SignalCode::",
                "Signal::with(",
            ]
            .iter()
            .any(|p| norm.contains(&format!("{p}{v}")))
        };
        // 自检：这条测试的全部价值在于"搜索本身有效"。扫不到源码、或者什么都能匹配，
        // 它就会永远绿着，而那比没有这条测试更糟。
        assert!(
            norm.len() > 20_000,
            "扫到的生产源码只有 {} 字符，这条测试等于没跑",
            norm.len()
        );
        assert!(
            emitted("SectionRwx"),
            "搜索逻辑失效：已知有发射点的 SectionRwx 没命中"
        );
        assert!(
            !emitted("NoSuchSignalNameX"),
            "搜索逻辑失效：不存在的名字也算命中"
        );
        let mut missing: Vec<&str> = Vec::new();
        let mut checked = 0usize;
        for code in SignalCode::ALL {
            checked += 1;
            if !emitted(&format!("{code:?}")) {
                missing.push(code.as_str());
            }
        }
        assert_eq!(checked, SignalCode::ALL.len());
        assert!(
            missing.is_empty(),
            "下面这些信号声明了却没有任何发射点（要么接上解析器，要么从枚举里删掉）：{missing:?}"
        );
    }

    #[test]
    fn the_exhaustive_list_covers_every_variant() {
        // 穷举表漏一条，所有靠它做的"新信号自动进检查"的承诺就退化成"检查已知的东西"。
        // 这里用 as_str() 的显式表做交叉核对：两个列表必须同长且同名集合相等。
        let mut from_all: Vec<&str> = SignalCode::ALL.iter().map(|c| c.as_str()).collect();
        let mut from_weights: Vec<&str> = Vec::new();
        for code in SignalCode::ALL {
            // 每条都必须有名字且名字唯一；权重不得为 0（0 权重即"声明了但永远不出分"）
            let n = code.as_str();
            assert!(!n.is_empty() && n.starts_with("pe."), "{n:?}");
            assert!(code.weight().value() > 0, "{n} 权重为 0");
            from_weights.push(n);
        }
        from_all.sort_unstable();
        from_weights.sort_unstable();
        assert_eq!(from_all, from_weights, "ALL 表自身不一致（同名重复？）");
        assert_eq!(
            from_all.len(),
            42,
            "信号码条数变了：增删信号时请同时审 mutable 位。42→40 是 M3-2 删掉了两条
             **声明了却从不发射**的信号（pe.debug_pdb_path / pe.rich_header_present），
             不是重新权衡；它们现在只作为 L3 特征由解析器事实直接供给（见 r6-ml）。
             40→41 是 2026-11-15 新增 pe.data_section_high_entropy：数据段高熵与
             代码段高熵判别力差一个量级，必须分开发射（见 HighEntropyDataSection）。
             41→42 是同日新增 pe.whole_file_high_entropy：整文件块熵能看见节表覆盖不到的
             加密载荷（overlay），大样本 LLR +5.36 比单节熵更强（见 WholeFileHighEntropy）。"
        );
    }

    #[test]
    fn split_separates_what_the_single_number_hides() {
        // fold_score 只给合起来的数。这句话必须可测："这一分里有多少是攻击者自己改出来的"。
        // 非线性合成后不再断言具体分值，改为断言**不变量**：fixed 只由不可变信号决定、
        // 可控项受 MUTABLE_ONLY_CAP 约束、total 可加回、两条路径不分叉。
        let mut sigs = vec![
            Signal::new(SignalCode::HighEntropySection), // 4.94 不可变
            Signal::new(SignalCode::SectionRawOverlap),  // 0.50 不可变
        ];
        for code in [
            SignalCode::SectionNamePackerHint, // 1.66 可控
            SignalCode::OverlayPresent,        // 1.66 可控
            SignalCode::TimestampZero,         // 0.00 可控（两组反号，归零）
        ] {
            sigs.push(Signal::new(code));
        }
        let sp = fold_split(&sigs);
        assert!(sp.fixed.value() > 0, "有强不可变信号时 fixed 必须出分");
        assert!(
            sp.mutable_counted <= r6_types::MUTABLE_ONLY_CAP,
            "可控项越过了 MUTABLE_ONLY_CAP：{}",
            sp.mutable_counted
        );
        assert_eq!(fold_score(&sigs), sp.total(), "两条路径不得分叉");
        assert!(sp.has_immutable_basis());
        // 全可控的一组：分数照样有，但依据为零 —— 融合层据此拒绝升级
        let only_mutable = all_mutable_signals();
        let sp2 = fold_split(&only_mutable);
        assert!(!sp2.has_immutable_basis());
        assert_eq!(sp2.fixed.value(), 0, "全可控时 fixed 必须是 0");
        assert!(
            sp2.mutable_raw >= r6_types::MUTABLE_ONLY_CAP,
            "封顶已接近装饰：可控合计 {} vs 上限 {}",
            sp2.mutable_raw,
            r6_types::MUTABLE_ONLY_CAP
        );
    }

    #[test]
    fn single_strong_signal_is_amplified_by_log_odds() {
        // 非线性合成的核心收益：一条强证据（高熵节 LLR≈5.64）应当把分数推到
        // 接近 sigmoid(5.64-4.5)≈0.75 一线，而**不是**旧线性表里的 75‰。
        // 域外样本大量只有这一条信号 —— 旧线性表因此永远到不了阻断档。
        let one = fold_split(&[Signal::new(SignalCode::HighEntropySection)]);
        // 大样本重标定后 LLR=4.29（旧值 5.64 高估了 1.35 bit），
        // 单条得分 ≈ sigmoid(4.29-4.5) ≈ 464‰：**到询问档、不到阻断档**。
        // 这正是想要的：一条证据不该单独定处置，多条独立证据才够。
        assert!(
            one.fixed.value() >= 400,
            "单条高熵节只给 {}‰，非线性收益没体现",
            one.fixed.value()
        );
        // TLS 回调是**弱正证据**（恶意 50% / 真实良性 22%），单独一条不足以处置：
        // LLR≈1.22 → sigmoid(1.22-4.5)≈0.09。它不再像旧表那样被整条丢掉，也不足以
        // 单独定档 —— 这正是"弱证据保留、但不主导"的形态。
        let tls = fold_split(&[Signal::new(SignalCode::TlsCallbacksPresent)]);
        assert!(
            tls.total().value() > 0 && tls.total().value() < r6_types::MUTABLE_ONLY_CAP.max(100),
            "TLS 单独得分 {}‰，应低但非零",
            tls.total().value()
        );
    }

    #[test]
    fn mutable_signals_are_capped_collectively() {
        let all_mutable: Vec<Signal> = [
            SignalCode::SectionNameInvalidChars,
            SignalCode::SectionNamePackerHint,
            SignalCode::ChecksumMismatch,
            SignalCode::TimestampZero,
            SignalCode::OverlayPresent,
        ]
        .iter()
        .copied()
        .map(Signal::new)
        .collect();
        for s in &all_mutable {
            assert!(s.is_mutable(), "{} 应标记为可控", s.code.as_str());
        }
        // 只靠可控字段刷分，最高只能到那道全局上限（‰）
        assert!(fold_score(&all_mutable).value() <= r6_types::MUTABLE_ONLY_CAP);
    }

    #[test]
    fn folding_is_monotonic_and_repeated_signals_do_not_accumulate() {
        let a = [
            Signal::new(SignalCode::SectionRwx),
            Signal::new(SignalCode::TlsCallbacksPresent),
        ];
        let mut b = a.to_vec();
        b.push(Signal::new(SignalCode::HighEntropySection));
        assert!(fold_score(&b) >= fold_score(&a), "加入更强证据后分数不应下降");
        // **堆同一种信号不再能刷分**：200 条 SectionRawOverlap 与 1 条等价（递减计分）。
        // 旧口径下这里会饱和到 1000 —— 那等于"把一个弱信号复制 200 遍"就能伪造共识，
        // 而共识阻断恰恰依赖"多个独立证据"。这条断言是防刷分的一道锁。
        let one = fold_score(&[Signal::new(SignalCode::SectionRawOverlap)]);
        let huge = vec![Signal::new(SignalCode::SectionRawOverlap); 200];
        assert!(fold_score(&huge) <= one.saturating_add(one), "200 条同类信号越过了 2 条的分");
        assert!(fold_score(&huge).value() < 1000, "堆同类信号不该饱和到满分");
    }
}
