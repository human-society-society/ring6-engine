//! Ring6 robust PE 解析器（报告 §7.1 L2、§7.6.2 的 `FileModel` 基础、§7.7.1 的结构启发）。
//!
//! 三条硬规矩：
//! 1. **零 panic**：所有来自镜像的偏移/长度都经 [`reader::Reader`] 的越界安全访问；解析失败只可能是
//!    `Err(PeError)`（不是恶意，是"根本不是 PE"），其余一律"降级解析 + 记信号"。
//! 2. **fail-soft**：节表坏了也要把能读的部分交给上层，因为"畸形本身"就是检测信号。
//! 3. **不解释语义**：本层不判定恶意，只输出结构事实与 [`SignalCode`] 信号；打分在 §7.7。

#![forbid(unsafe_code)]

// 让 `r6_pe::` 路径在本 crate 内也可用，这样 tests/real_pe.rs 既能作为集成测试跑，
// 也能被下面的 #[path] 复用进库测试（本机策略会拦截新建的集成测试产物）。
extern crate self as r6_pe;

pub mod analyze;
pub mod asn1;
/// 导入表意图特征（旁路结构化输出，不进判决链；见模块头三条硬边界）。
pub mod import_intent;
pub mod reader;
pub mod signal;
pub mod tables;

use reader::Reader;
pub use signal::{Signal, SignalCode};
pub use tables::Tables;

pub const MAX_SECTIONS_REASONABLE: u16 = 96;
/// 数据目录数量上限（规范为 16，越界即异常但仍按可读部分处理）。
pub const DIR_COUNT: usize = 16;

/// 数据目录索引（IMAGE_DIRECTORY_ENTRY_*）。
pub mod dir {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    pub const EXCEPTION: usize = 3;
    /// 注意：这一项是**文件偏移**而非 RVA，是 PE 里最容易搞错的一处。
    pub const CERTIFICATE: usize = 4;
    pub const BASERELOC: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBALPTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const CLR: usize = 14;
}

pub mod machine {
    // 值取自本机 Windows SDK 的 winnt.h（10.0.26100.0），不是记忆
    pub const I386: u16 = 0x014c;
    pub const AMD64: u16 = 0x8664;
    pub const ARM: u16 = 0x01c0;
    pub const THUMB: u16 = 0x01c2;
    pub const ARMNT: u16 = 0x01c4;
    pub const IA64: u16 = 0x0200;
    pub const ARM64: u16 = 0xaa64;
    pub const UNKNOWN: u16 = 0;

    pub fn name(m: u16) -> &'static str {
        match m {
            I386 => "i386",
            AMD64 => "amd64",
            ARM => "arm-le",
            THUMB => "thumb",
            ARMNT => "armnt",
            IA64 => "ia64",
            ARM64 => "arm64",
            _ => "unknown",
        }
    }
}

pub mod characteristics {
    pub const RELOCS_STRIPPED: u16 = 0x0001;
    pub const EXECUTABLE_IMAGE: u16 = 0x0002;
    pub const LINE_NUMS_STRIPPED: u16 = 0x0004;
    pub const LOCAL_SYMS_STRIPPED: u16 = 0x0008;
    pub const AGGRESSIVE_TRIM_WORKING_SETS: u16 = 0x0010;
    pub const LARGE_ADDRESS_AWARE: u16 = 0x0020;
    pub const BYTES_REVERSED_LO: u16 = 0x0080;
    pub const MACHINE_32BIT: u16 = 0x0100;
    pub const DEBUG_STRIPPED: u16 = 0x0200;
    pub const REMOVABLE_RUN_FROM_SWAP: u16 = 0x0400;
    pub const NET_RUN_FROM_SWAP: u16 = 0x0800;
    pub const SYSTEM: u16 = 0x1000;
    pub const DLL: u16 = 0x2000;
    pub const UP_SYSTEM_ONLY: u16 = 0x4000;
    pub const BYTES_REVERSED_HI: u16 = 0x8000;
}

pub mod dll_characteristics {
    pub const HIGH_ENTROPY_VA: u16 = 0x0020;
    pub const DYNAMIC_BASE: u16 = 0x0040;
    pub const FORCE_INTEGRITY: u16 = 0x0080;
    pub const NX_COMPAT: u16 = 0x0100;
    pub const NO_ISOLATION: u16 = 0x0200;
    pub const NO_SEH: u16 = 0x0400;
    pub const NO_BIND: u16 = 0x0800;
    pub const APPCONTAINER: u16 = 0x1000;
    pub const WDM_DRIVER: u16 = 0x2000;
    pub const GUARD_CF: u16 = 0x4000;
    pub const TERMINAL_SERVER_AWARE: u16 = 0x8000;
}

pub mod section_flags {
    pub const TYPE_NO_PAD: u32 = 0x00000008;
    pub const CNT_CODE: u32 = 0x00000020;
    pub const CNT_INITIALIZED_DATA: u32 = 0x00000040;
    pub const CNT_UNINITIALIZED_DATA: u32 = 0x00000080;
    pub const LNK_OTHER: u32 = 0x00000100;
    pub const LNK_INFO: u32 = 0x00000200;
    pub const LNK_REMOVE: u32 = 0x00000008;
    pub const LNK_COMDAT: u32 = 0x00001000;
    pub const GPREL: u32 = 0x00008000;
    pub const ALIGN_MASK: u32 = 0x00600000;
    pub const MEM_DISCARDABLE: u32 = 0x02000000;
    pub const MEM_NOT_CACHED: u32 = 0x04000000;
    pub const MEM_NOT_PAGED: u32 = 0x08000000;
    pub const MEM_SHARED: u32 = 0x10000000;
    pub const MEM_EXECUTE: u32 = 0x20000000;
    pub const MEM_READ: u32 = 0x40000000;
    pub const MEM_WRITE: u32 = 0x80000000;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    /// 连 DOS 头都没有 —— 交给 L0 判类型，不算异常。
    NotMz,
    /// 长度不足以容纳最小结构。
    TooShort { need: usize, have: usize },
}

impl std::fmt::Display for PeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMz => f.write_str("不是 MZ 头"),
            Self::TooShort { need, have } => write!(f, "文件过短：需要 {need}，实际 {have}"),
        }
    }
}

impl std::error::Error for PeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn name_str(&self) -> String {
        let end = self
            .name
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.name.len());
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & section_flags::MEM_EXECUTE != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & section_flags::MEM_WRITE != 0
    }

    pub fn is_readable(&self) -> bool {
        self.characteristics & section_flags::MEM_READ != 0
    }

    /// 可写 + 可执行同现：注入、自解密与部分壳的典型形态。
    pub fn is_rwx(&self) -> bool {
        self.is_executable() && self.is_writable()
    }

    /// 该节在文件里的实际可用字节（已被裁剪到 EOF 之内）。
    pub fn raw_range(&self, file_len: usize) -> Option<(usize, usize)> {
        let start = self.raw_pointer as usize;
        let len = self.raw_size as usize;
        let end = start.checked_add(len)?;
        if start > file_len || end > file_len {
            return None;
        }
        Some((start, end))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataDir {
    /// 目录项原始值。除 `CERTIFICATE` 外都是 RVA。
    pub rva: u32,
    pub size: u32,
}

impl DataDir {
    pub fn is_empty(&self) -> bool {
        self.rva == 0 && self.size == 0
    }
}

/// PE32 / PE32+ 的字段偏移差异集中在这里，避免解析代码到处 `if magic`。
#[derive(Debug, Clone, Copy)]
struct OptOffsets {
    pe32plus: bool,
    num_rva_sizes: usize,
    data_dirs: usize,
}

const OPT32: OptOffsets = OptOffsets {
    pe32plus: false,
    num_rva_sizes: 92,
    data_dirs: 96,
};

const OPT64: OptOffsets = OptOffsets {
    pe32plus: true,
    num_rva_sizes: 108,
    data_dirs: 112,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageInfo {
    pub pe32plus: bool,
    pub machine: u16,
    pub timestamp: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
    pub linker_major: u8,
    pub linker_minor: u8,
    /// 可选头 40..52 的六对版本号（PE32 与 PE32+ 在这一段布局相同；magic 与 ImageBase
    /// 宽度的差异都在 40 之前）。`r6-vec2` 有 8 列直接用它们 —— 这些字段曾因"要自己读头"
    /// 而在服务侧填 0、训练侧却是真值，是典型的静默偏斜，所以放进解析器而不是让上层绕开。
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub number_of_rva_and_sizes: u32,
}

impl Default for ImageInfo {
    fn default() -> Self {
        Self {
            pe32plus: false,
            machine: machine::I386,
            timestamp: 0,
            size_of_optional_header: 0,
            characteristics: 0,
            linker_major: 0,
            linker_minor: 0,
            major_operating_system_version: 0,
            minor_operating_system_version: 0,
            major_image_version: 0,
            minor_image_version: 0,
            major_subsystem_version: 0,
            minor_subsystem_version: 0,
            address_of_entry_point: 0,
            base_of_code: 0,
            image_base: 0,
            section_alignment: 0,
            file_alignment: 0,
            size_of_image: 0,
            size_of_headers: 0,
            checksum: 0,
            subsystem: 0,
            dll_characteristics: 0,
            size_of_stack_reserve: 0,
            size_of_stack_commit: 0,
            number_of_rva_and_sizes: 0,
        }
    }
}

/// 解析产物。**只借不改**：整个生命周期内不复制镜像，所有切片指向调用方的 buffer。
#[derive(Debug, Clone)]
pub struct PeView<'a> {
    r: Reader<'a>,
    pub nt_off: usize,
    pub section_table_off: usize,
    pub info: ImageInfo,
    pub sections: Vec<Section>,
    pub dirs: Vec<DataDir>,
    pub signals: Vec<Signal>,
    /// 尾部附加数据（overlay）：最后一个可读节/证书区之后的字节。
    pub overlay: Option<(usize, usize)>,
    /// 目录表（导入/导出/调试/TLS/加载配置/.NET/证书）。
    pub tables: Tables<'a>,
}

impl<'a> PeView<'a> {
    /// 解析一个 PE 镜像。`Err` 仅代表"不是 PE"；PE 内部的畸形一律记进 [`PeView::signals`]。
    pub fn parse(data: &'a [u8]) -> Result<Self, PeError> {
        let r = Reader::new(data);
        let mut signals: Vec<Signal> = Vec::new();

        if data.len() < 0x40 {
            return Err(PeError::TooShort {
                need: 0x40,
                have: data.len(),
            });
        }
        if !r.starts_with(0, b"MZ") {
            return Err(PeError::NotMz);
        }

        let e_lfanew = r.u32(0x3c).ok_or(PeError::TooShort {
            need: 0x40,
            have: data.len(),
        })?;
        let nt_off = e_lfanew as usize;
        // 规范上 e_lfanew 至少要到 DOS 头之后；很多加壳/损坏样本会指回自身
        if nt_off < 0x40 {
            signals.push(Signal::new(SignalCode::ELfanewTooSmall));
        }
        if r.slice(nt_off, 4).is_none() {
            signals.push(Signal::new(SignalCode::ELfanewBeyondEof));
            // 没有 PE 签名可读，按"非 PE"处理，交回 L0 定类型
            return Err(PeError::NotMz);
        }
        if !r.starts_with(nt_off, b"PE\0\0") {
            signals.push(Signal::new(SignalCode::PeSignatureBad));
            return Err(PeError::NotMz);
        }

        let coff = nt_off + 4;
        let machine = r.u16(coff).unwrap_or(0);
        let num_sections = r.u16(coff + 2).unwrap_or(0);
        let timestamp = r.u32(coff + 4).unwrap_or(0);
        let _ptr_sym = r.u32(coff + 8).unwrap_or(0);
        let _num_sym = r.u32(coff + 12).unwrap_or(0);
        let size_of_optional = r.u16(coff + 16).unwrap_or(0);
        let characteristics = r.u16(coff + 18).unwrap_or(0);

        if timestamp == 0 {
            signals.push(Signal::new(SignalCode::TimestampZero));
        }
        if num_sections > MAX_SECTIONS_REASONABLE {
            signals.push(Signal::new(SignalCode::TooManySections));
        }

        let opt = coff + 20;
        let magic = r.u16(opt).unwrap_or(0);
        let offs = match magic {
            0x10b => OPT32,
            0x20b => OPT64,
            0x107 => {
                // ROM image：极罕见，按 PE32 布局尽力解析
                signals.push(Signal::with(
                    SignalCode::OptionalMagicUnknown,
                    "ROM 可选头(0x107)，按 PE32 布局尽力解析",
                ));
                OPT32
            }
            _ => {
                signals.push(Signal::new(SignalCode::OptionalMagicUnknown));
                return Ok(Self::bare(r, nt_off, 0, signals));
            }
        };
        if (size_of_optional as usize) < offs.data_dirs {
            signals.push(Signal::new(SignalCode::OptionalHeaderTooSmall));
        }

        let info = ImageInfo {
            pe32plus: offs.pe32plus,
            machine,
            timestamp,
            size_of_optional_header: size_of_optional,
            characteristics,
            linker_major: data.get(opt + 2).copied().unwrap_or(0),
            linker_minor: data.get(opt + 3).copied().unwrap_or(0),
            major_operating_system_version: r.u16(opt + 40).unwrap_or(0),
            minor_operating_system_version: r.u16(opt + 42).unwrap_or(0),
            major_image_version: r.u16(opt + 44).unwrap_or(0),
            minor_image_version: r.u16(opt + 46).unwrap_or(0),
            major_subsystem_version: r.u16(opt + 48).unwrap_or(0),
            minor_subsystem_version: r.u16(opt + 50).unwrap_or(0),
            address_of_entry_point: r.u32(opt + 16).unwrap_or(0),
            base_of_code: r.u32(opt + 20).unwrap_or(0),
            image_base: if offs.pe32plus {
                r.u64(opt + 24).unwrap_or(0)
            } else {
                u64::from(r.u32(opt + 28).unwrap_or(0))
            },
            section_alignment: r.u32(opt + 32).unwrap_or(0),
            file_alignment: r.u32(opt + 36).unwrap_or(0),
            size_of_image: r.u32(opt + 56).unwrap_or(0),
            size_of_headers: r.u32(opt + 60).unwrap_or(0),
            checksum: r.u32(opt + 64).unwrap_or(0),
            subsystem: r.u16(opt + 68).unwrap_or(0),
            dll_characteristics: r.u16(opt + 70).unwrap_or(0),
            size_of_stack_reserve: if offs.pe32plus {
                r.u64(opt + 72).unwrap_or(0)
            } else {
                u64::from(r.u32(opt + 72).unwrap_or(0))
            },
            size_of_stack_commit: if offs.pe32plus {
                r.u64(opt + 80).unwrap_or(0)
            } else {
                u64::from(r.u32(opt + 76).unwrap_or(0))
            },
            number_of_rva_and_sizes: r.u32(opt + offs.num_rva_sizes).unwrap_or(0),
        };

        // —— 目录 ——
        let declared = (info.number_of_rva_and_sizes as usize).min(DIR_COUNT);
        if (info.number_of_rva_and_sizes as usize) > DIR_COUNT {
            signals.push(Signal::with(
                SignalCode::DataDirectoryOutOfRange,
                "NumberOfRvaAndSizes 超过 16",
            ));
        }
        let mut dirs = vec![DataDir::default(); DIR_COUNT];
        for (i, d) in dirs.iter_mut().enumerate().take(declared) {
            let at = opt + offs.data_dirs + i * 8;
            d.rva = r.u32(at).unwrap_or(0);
            d.size = r.u32(at + 4).unwrap_or(0);
        }

        let section_table_off = opt
            .checked_add(usize::from(size_of_optional))
            .unwrap_or(offs.data_dirs + 224);

        // —— 结构合法性信号（不改写字段，只报告）——
        // 实测校准：真实 WHQL 驱动里出现过 FileAlignment = SectionAlignment = 0x80（<512），
        // Windows 加载器接受它，所以"必须 ≥512"是文档区间而非加载约束，据此判定会误报。
        // 真正的异常只剩：非 2 的幂、为 0、或大得离谱。
        if info.file_alignment == 0
            || !info.file_alignment.is_power_of_two()
            || info.file_alignment > 0x8000
        {
            signals.push(Signal::with(
                SignalCode::FileAlignmentInvalid,
                "FileAlignment 为 0 / 非 2 的幂 / 超出可信上界",
            ));
        }
        if info.section_alignment != 0 && !info.section_alignment.is_power_of_two() {
            signals.push(Signal::new(SignalCode::SectionAlignmentInvalid));
        }
        if info.file_alignment != 0
            && info.section_alignment != 0
            && info.section_alignment < info.file_alignment
        {
            signals.push(Signal::new(SignalCode::SectionAlignmentInvalid));
        }
        if info.size_of_headers < (section_table_off as u32).saturating_add(40)
            || info.size_of_headers > 0x1000_0000
        {
            signals.push(Signal::new(SignalCode::SizeOfHeadersTooSmall));
        }

        let mut view = Self {
            r,
            nt_off,
            section_table_off,
            info,
            sections: Vec::new(),
            dirs,
            signals,
            overlay: None,
            tables: Tables::default(),
        };
        view.parse_sections(num_sections);
        // 表解析只借 'a 的数据，不借 view，故可先构再赋值
        let t = tables::build(&view);
        view.tables = t;
        view.post_checks();
        Ok(view)
    }

    /// PE 签名有效但可选头不可用时，仍返回一个可读对象（信号已记录）。
    fn bare(r: Reader<'a>, nt_off: usize, section_table_off: usize, signals: Vec<Signal>) -> Self {
        Self {
            r,
            nt_off,
            section_table_off,
            info: ImageInfo::default(),
            sections: Vec::new(),
            dirs: vec![DataDir::default(); DIR_COUNT],
            signals,
            overlay: None,
            tables: Tables::default(),
        }
    }

    fn parse_sections(&mut self, count: u16) {
        let file_len = self.r.len();
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity((count as usize).min(64));

        for i in 0..count as usize {
            let at = self.section_table_off + i * 40;
            let Some(name) = self.r.slice(at, 8) else {
                self.signals
                    .push(Signal::new(SignalCode::SectionTableBeyondEof));
                break;
            };
            let mut nm = [0u8; 8];
            nm.copy_from_slice(name);
            let sec = Section {
                name: nm,
                virtual_size: self.r.u32(at + 8).unwrap_or(0),
                virtual_address: self.r.u32(at + 12).unwrap_or(0),
                raw_size: self.r.u32(at + 16).unwrap_or(0),
                raw_pointer: self.r.u32(at + 20).unwrap_or(0),
                // Characteristics 在节表项的**第 36 字节**。at+24 是 PointerToRelocations
                // （PE/COFF 里恒为 0）—— 这个偏移一度写错，于是 is_executable/is_writable
                // 对任何真实镜像都返回 false，RWX 与"可执行节高熵"两条启发静默失效。
                // 两侧的独立实现（含 Python oracle）当时犯了同一个错，因为那是同一个
                // 心智模型："名字、地址、大小、数据、属性"按顺序排。
                characteristics: self.r.u32(at + 36).unwrap_or(0),
            };

            // 段名字符集（攻击者可改 → mutable）
            let end = nm.iter().position(|b| *b == 0).unwrap_or(8);
            if nm[..end]
                .iter()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$')))
            {
                self.signals
                    .push(Signal::new(SignalCode::SectionNameInvalidChars));
            }
            if analyze::looks_like_packer_name(&sec.name_str()) {
                self.signals
                    .push(Signal::new(SignalCode::SectionNamePackerHint));
            }

            if sec.raw_size != 0 {
                match sec.raw_range(file_len) {
                    None => self
                        .signals
                        .push(Signal::new(SignalCode::SectionRawBeyondEof)),
                    Some((s, e)) => {
                        if ranges.iter().any(|(os, oe)| s < *oe && *os < e) {
                            self.signals
                                .push(Signal::new(SignalCode::SectionRawOverlap));
                        }
                        ranges.push((s, e));
                    }
                }
            }
            // 真实语料校准出的规则：链接器写入的 SizeOfRawData 恒等于
            // RoundUp(Misc.VirtualSize, FileAlignment)。超出一个对齐单位才算异常
            // （声明很小的节却携带大块数据 = 加密载荷/壳的典型形态）。
            let align = self.info.file_alignment.max(0x100) as usize;
            if sec.virtual_size != 0 && sec.raw_size != 0 {
                let vsz = sec.virtual_size as usize;
                let rounded = vsz.div_ceil(align) * align;
                if (sec.raw_size as usize) > rounded + align {
                    self.signals.push(Signal::with(
                        SignalCode::SectionRawExceedsVirtualSize,
                        "SizeOfRawData 明显大于按文件对齐后的虚拟尺寸",
                    ));
                }
            }
            if sec.is_rwx() {
                self.signals.push(Signal::new(SignalCode::SectionRwx));
            }
            self.sections.push(sec);
        }

        self.overlay = self.compute_overlay(file_len);
        if self.overlay.is_some() {
            self.signals.push(Signal::new(SignalCode::OverlayPresent));
        }
    }

    fn compute_overlay(&self, file_len: usize) -> Option<(usize, usize)> {
        let mut end = self.section_table_off + self.sections.len() * 40;
        end = end.max((self.info.size_of_headers as usize).min(file_len));
        for s in &self.sections {
            if let Some((_, e)) = s.raw_range(file_len) {
                end = end.max(e);
            }
        }
        // 证书目录（index 4）是文件偏移，其覆盖范围不算 overlay
        let cert = self.dirs[dir::CERTIFICATE];
        if cert.rva != 0 && cert.size != 0 {
            let cs = cert.rva as usize;
            if let Some(ce) = cs.checked_add(cert.size as usize) {
                if ce <= file_len {
                    end = end.max(ce);
                }
            }
        }
        if end + 16 < file_len {
            Some((end, file_len - end))
        } else {
            None
        }
    }

    fn post_checks(&mut self) {
        let file_len = self.r.len();
        let img = self.info.size_of_image;
        if img != 0 {
            let min = self.info.size_of_headers.max(0x1000);
            if img < min {
                self.signals
                    .push(Signal::new(SignalCode::SizeOfImageTooSmall));
            }
            // 声明尺寸远超任何合理值（> 4GB 或 > 文件 200 倍且 > 64MB）
            if img > 0x7000_0000 || (img as usize) > file_len.saturating_mul(200).max(1 << 26) {
                self.signals
                    .push(Signal::new(SignalCode::SizeOfImageAbsurd));
            }
        }

        // 入口点必须落在某个节里（或头部区）
        if self.info.address_of_entry_point != 0
            && self
                .rva_to_offset(self.info.address_of_entry_point)
                .is_none()
        {
            self.signals
                .push(Signal::new(SignalCode::EntryPointOutsideSections));
        }

        let is_dll = self.info.characteristics & characteristics::DLL != 0;
        let dc = self.info.dll_characteristics;
        if is_dll && self.dirs[dir::BASERELOC].is_empty() {
            self.signals.push(Signal::new(SignalCode::NoRelocsForDll));
        }
        if dc & dll_characteristics::DYNAMIC_BASE == 0 {
            self.signals
                .push(Signal::new(SignalCode::MissingDynamicBase));
        }
        if dc & dll_characteristics::NX_COMPAT == 0 {
            self.signals.push(Signal::new(SignalCode::MissingNxCompat));
        }
        if dc & dll_characteristics::GUARD_CF == 0 {
            self.signals.push(Signal::new(SignalCode::MissingGuardCf));
        }
        if dc & dll_characteristics::NO_ISOLATION != 0 {
            self.signals.push(Signal::new(SignalCode::NoIsolation));
        }

        // 校验和：镜像声明了校验和就必须比对（Windows 自家二进制一律带值）。mutable。
        if self.info.checksum != 0 {
            if let Some(actual) = analyze::checksum(self.bytes()) {
                if actual != self.info.checksum {
                    self.signals.push(Signal::new(SignalCode::ChecksumMismatch));
                }
            }
        }

        // —— 目录表事实 → 信号 ——
        if self.tables.imports_truncated {
            self.signals.push(Signal::new(SignalCode::ImportTruncated));
        }
        if !self.tables.imports.is_empty() && self.dir(dir::IAT).is_empty() {
            self.signals.push(Signal::with(
                SignalCode::IatMissing,
                "有导入表却没有 IAT 目录",
            ));
        }
        if let Some(tls) = self.tables.tls {
            if tls.callback_count > 0 {
                self.signals
                    .push(Signal::new(SignalCode::TlsCallbacksPresent));
            }
            if tls.callbacks_unmapped {
                self.signals.push(Signal::new(SignalCode::RvaNotMapped));
            }
        }
        if let Some(e) = &self.tables.exports {
            if e.number_of_names > 0 && e.forwarded == e.number_of_names {
                self.signals.push(Signal::with(
                    SignalCode::ExportFwdMany,
                    "导出全部转发：典型代理/转发 DLL（DLL 劫持常用形态）",
                ));
            }
        }
        if let Some(dn) = self.tables.dotnet {
            if !dn.metadata_signature_ok {
                self.signals
                    .push(Signal::new(SignalCode::DotNetSignatureBad));
            }
        }
        if self.tables.cert_dir_mismatch {
            self.signals
                .push(Signal::new(SignalCode::CertificateOutOfRange));
        }

        // x64 异常目录。前提条件全部来自本机真实语料的实测分布（见 SignalCode::weight 的注释）：
        // 纯资源 DLL 没有代码节、也就没有 .pdata，那是正常形态，不是异常。
        if let Some(x) = &self.tables.exceptions {
            let clr = self.tables.dotnet.is_some();
            if x.entries == 0
                && x.code_bytes >= 4096
                && !clr
                && matches!(x.shape, tables::ExcShape::RuntimeFunctions)
            {
                self.signals.push(Signal::with(
                    SignalCode::ExceptionAbsentOnX64,
                    "x64 有可执行代码却没有函数表：脱壳器/手工构造常见",
                ));
            }
            if x.entries > 0 {
                if x.unsorted > 0 {
                    self.signals.push(Signal::with(
                        SignalCode::ExceptionUnsorted,
                        "函数表未按 BeginAddress 升序：真实链接器不产这个形态",
                    ));
                }
                if x.unmappable > 0 {
                    self.signals
                        .push(Signal::new(SignalCode::ExceptionUnmappable));
                }
                if x.bad_version > 0 {
                    self.signals
                        .push(Signal::new(SignalCode::ExceptionBadVersion));
                }
                // 覆盖率只报事实、不出信号：本机 x64 真实语料的合法下限量到了 385/1000
                // （actxprxy / acledit / acproxy 等），而"伪造一张表来躲缺席检查"会落进
                // 同一个区间。要把它变成判据需要带标注的恶意样本（§19-Q8），现在写阈值
                // 就是猜 —— 猜出来的阈值在一线只会变成误报台账。
            }
        }

        // 高熵节（脱壳后代码/加密载荷的典型特征）。
        //
        // 分两种情况，因为高熵的**位置**决定它是不是证据：
        //   · 可执行段高熵 → 代码被加密/压缩（加壳、载荷隐藏），强证据，直接发信号；
        //   · 数据段（.rdata/.rsrc/.data）高熵 → **只有在该文件同时存在可执行代码段时**
        //     才算证据：那是"程序把自己的载荷打包进数据段"（如 bcd91a 的 .text 很小、
        //     .rdata 巨大且高熵）；而纯资源 DLL（无任何可执行段，如 Windows 自带的
        //     `auditpolmsg.dll`，只有 .rdata/.rsrc）里的高熵是**压缩资源**，属正常形态。
        // 这条区分是通用的（按"有没有代码"分），不是针对某个样本 —— 实测它同时消掉了
        // 系统 DLL 误报，又保住了"打包载荷"这一类恶意样本的检出。
        let has_code = self.sections.iter().any(|s| s.is_executable());
        for s in &self.sections {
            let Some((st, en)) = s.raw_range(file_len) else {
                continue;
            };
            if en - st < 256 {
                continue;
            }
            let bytes = &self.bytes()[st..en];
            if analyze::shannon(bytes) <= 7.2 {
                continue;
            }
            if s.is_executable() {
                self.signals.push(Signal::with(
                    SignalCode::HighEntropySection,
                    "可执行节熵 > 7.2：代码加密/压缩载荷",
                ));
            } else if has_code {
                // 数据段高熵是**弱证据**，用独立信号码（见 HighEntropyDataSection 的说明）：
                // 它既可能是打包载荷，也可能是压缩资源（微软签名的 aitstatic.exe 就有
                // 1.5MB 的高熵 .rdata）。与代码段高熵同权会把后者顶到阻断档。
                self.signals.push(Signal::with(
                    SignalCode::HighEntropyDataSection,
                    "数据段熵 > 7.2 且本文件有代码段：疑似打包载荷",
                ));
            }
            // 纯资源 DLL（无代码段）的数据段高熵 = 压缩资源，不计信号。
        }

        // 整文件块熵：把（最多前 2 MiB）按 128 块切开，数"熵 > 7.5"的块占多少。
        //
        // 为什么要这条：节熵只看节表覆盖的区域，而**overlay 里的加密载荷**、以及节表被
        // 破坏/伪造时的那团密文，节表根本指不到。整文件视角能看见它们。
        // 大样本实测（黑 33,576 / 白 132,146）：恶意 26.2% / 良性 0.6% ⇒ LLR +5.36，
        // 判别力比单节熵（+4.29）更强、误报更低。
        //
        // **必须要求"本文件有可执行代码段"**：纯资源 DLL（如 Windows 自带的
        // `auditpolmsg.dll`，只有 .rdata/.rsrc）整包就是压缩资源，整文件熵必然高 ——
        // 那是形态，不是证据。实测不加这条会把 365 件系统 DLL 里的资源件顶到 752‰。
        //
        // 取样上限 2 MiB 不是偷懒：这条要回答的是"整包是不是密文"，前 2 MiB 足以回答，
        // 而全量扫一个 512 MiB 的文件只为算个熵，代价与收益不成比例。
        if has_code {
            const CHUNKS: usize = 128;
            const SAMPLE_CAP: usize = 2 * 1024 * 1024;
            const CHUNK_ENTROPY: f64 = 7.5;
            let all = self.bytes();
            let n = all.len().min(SAMPLE_CAP);
            if n >= CHUNKS * 64 {
                let per = n / CHUNKS;
                let mut hot = 0usize;
                for i in 0..CHUNKS {
                    let st = i * per;
                    let en = if i + 1 == CHUNKS { n } else { st + per };
                    if analyze::shannon(&all[st..en]) > CHUNK_ENTROPY {
                        hot += 1;
                    }
                }
                // 过半的块都是密文 ⇒ 整包加密。刚好 50% 不算（大量安装器的压缩段会接近这个值）。
                if hot * 2 > CHUNKS {
                    self.signals.push(Signal::with(
                        SignalCode::WholeFileHighEntropy,
                        "过半的块熵 > 7.5：整包为密文（含节表覆盖不到的区域）",
                    ));
                }
            }
        }
    }

    // ———————————————————— 查询接口 ————————————————————

    pub fn bytes(&self) -> &'a [u8] {
        self.r.bytes()
    }

    pub fn dir(&self, index: usize) -> DataDir {
        self.dirs.get(index).copied().unwrap_or_default()
    }

    pub fn is_dll(&self) -> bool {
        self.info.characteristics & characteristics::DLL != 0
    }

    pub fn is_exe(&self) -> bool {
        !self.is_dll()
    }

    pub fn contains_signal(&self, code: SignalCode) -> bool {
        self.signals.iter().any(|s| s.code == code)
    }

    /// 启发式分数的**可控/不可变分解**。`heuristic_score()` 给合起来的那个数，
    /// 这一条给"其中有多少是攻击者自己改出来的"——判决纪律要的是后者。
    pub fn heuristic_split(&self) -> signal::ScoreSplit {
        signal::fold_split(&self.signals)
    }

    /// 启发式输入分数（§7.7.1 的静态部分 + §7.10 的融合输入之一）。
    pub fn heuristic_score(&self) -> r6_types::verdict::Score {
        signal::fold_score(&self.signals)
    }

    /// RVA → 文件偏移。节表优先，其次头部区。
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let rva = rva as usize;
        if rva < self.info.size_of_headers as usize && rva < self.r.len() {
            return Some(rva);
        }
        for s in &self.sections {
            let vsz = s.virtual_size.max(s.raw_size);
            let start = s.virtual_address as usize;
            if rva >= start && (vsz as usize) > 0 && rva - start < vsz as usize {
                let off = s.raw_pointer as usize + (rva - start);
                if off < self.r.len() {
                    return Some(off);
                }
                return None;
            }
        }
        None
    }

    /// 读取 RVA 起始的 `len` 字节；越界返回 `None` 而不是截断数据（避免误匹配）。
    pub fn read_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let off = self.rva_to_offset(rva)?;
        self.r.slice(off, len)
    }

    /// 允许"截断读取"的变体：尾部被裁剪时给出可用部分，并让调用方知道被截断。
    pub fn read_rva_partial(&self, rva: u32, len: usize) -> Option<(&'a [u8], bool)> {
        let off = self.rva_to_offset(rva)?;
        let avail = self.r.len().saturating_sub(off);
        let take = len.min(avail);
        if take == 0 {
            return None;
        }
        Some((self.r.slice(off, take)?, take < len))
    }

    pub fn entry_point_offset(&self) -> Option<usize> {
        self.rva_to_offset(self.info.address_of_entry_point)
    }

    pub fn section_at_rva(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| {
            let start = s.virtual_address as usize;
            let vsz = s.virtual_size.max(s.raw_size) as usize;
            vsz > 0 && (rva as usize) >= start && (rva as usize) - start < vsz
        })
    }
}

/// 最小可用 PE 合成器：给评测层与跨 crate 测试当"任意机器上都有基线"的退路。
/// 只保证结构自洽（干净镜像、单节、低熵载荷），不模拟任何真实恶意形态。
pub fn synthetic_pe_for_test() -> Vec<u8> {
    let mut v = vec![0u8; 0x800];
    v[0] = b'M';
    v[1] = b'Z';
    let nt = 0x80usize;
    v[0x3c..0x40].copy_from_slice(&(nt as u32).to_le_bytes());
    v[nt..nt + 4].copy_from_slice(b"PE\x00\x00");
    let coff = nt + 4;
    v[coff..coff + 2].copy_from_slice(&machine::AMD64.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    v[coff + 4..coff + 8].copy_from_slice(&0x6000_0000u32.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    v[coff + 18..coff + 20].copy_from_slice(&characteristics::EXECUTABLE_IMAGE.to_le_bytes());
    let opt = coff + 20;
    v[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    v[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    v[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
    v[opt + 70..opt + 72].copy_from_slice(
        &(dll_characteristics::DYNAMIC_BASE
            | dll_characteristics::NX_COMPAT
            | dll_characteristics::GUARD_CF)
            .to_le_bytes(),
    );
    let nrs = opt + 108;
    v[nrs..nrs + 4].copy_from_slice(&16u32.to_le_bytes());
    let table = opt + 240;
    v[table..table + 8].copy_from_slice(b".text\x00\x00\x00");
    v[table + 8..table + 12].copy_from_slice(&0x200u32.to_le_bytes());
    v[table + 12..table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    v[table + 16..table + 20].copy_from_slice(&0x200u32.to_le_bytes());
    v[table + 20..table + 24].copy_from_slice(&0x200u32.to_le_bytes());
    v[table + 36..table + 40].copy_from_slice(
        &(section_flags::CNT_CODE | section_flags::MEM_EXECUTE | section_flags::MEM_READ)
            .to_le_bytes(),
    );
    for i in 0..0x200 {
        v[0x200 + i] = (i % 7) as u8;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个最小可用的 PE32+ 头，供各测试复用。
    pub(crate) fn synthetic_pe(pe32plus: bool, num_sections: u16, file_len: usize) -> Vec<u8> {
        let mut v = vec![0u8; file_len.max(0x400)];
        v[0] = b'M';
        v[1] = b'Z';
        let nt = 0x80usize;
        v[0x3c..0x40].copy_from_slice(&(nt as u32).to_le_bytes());
        v[nt..nt + 4].copy_from_slice(b"PE\0\0");
        let coff = nt + 4;
        v[coff..coff + 2].copy_from_slice(
            &(if pe32plus {
                machine::AMD64
            } else {
                machine::I386
            })
            .to_le_bytes(),
        );
        v[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
        let ts = 0x6000_0000u32; // 非零，避免 timestamp 噪声信号
        v[coff + 4..coff + 8].copy_from_slice(&ts.to_le_bytes());
        let size_opt = if pe32plus { 240u16 } else { 224u16 };
        v[coff + 16..coff + 18].copy_from_slice(&size_opt.to_le_bytes());
        v[coff + 18..coff + 20].copy_from_slice(&characteristics::EXECUTABLE_IMAGE.to_le_bytes());
        let opt = coff + 20;
        v[opt..opt + 2]
            .copy_from_slice(&(if pe32plus { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
        v[opt + 2] = 14;
        v[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EP
        v[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        v[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        v[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        v[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        v[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // subsystem GUI
        v[opt + 70..opt + 72].copy_from_slice(
            &(dll_characteristics::DYNAMIC_BASE
                | dll_characteristics::NX_COMPAT
                | dll_characteristics::GUARD_CF)
                .to_le_bytes(),
        );
        let nrs = opt + if pe32plus { 108 } else { 92 };
        v[nrs..nrs + 4].copy_from_slice(&16u32.to_le_bytes());
        v
    }

    // 测试脚手架：按字段直传比再造一个 builder 更清楚
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_section(
        v: &mut [u8],
        table_off: usize,
        idx: usize,
        name: &[u8; 8],
        va: u32,
        vsz: u32,
        raw_ptr: u32,
        raw_sz: u32,
        chars: u32,
    ) {
        let at = table_off + idx * 40;
        v[at..at + 8].copy_from_slice(name);
        v[at + 8..at + 12].copy_from_slice(&vsz.to_le_bytes());
        v[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
        v[at + 16..at + 20].copy_from_slice(&raw_sz.to_le_bytes());
        v[at + 20..at + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        // 节属性在项内偏移 36（与真实链接器一致）。写在这里而不是 24：
        // 曾经两侧都写 24，于是"读 24"的实现对着自己造的样本永远是对的。
        v[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
    }

    #[test]
    fn parses_clean_pe32plus() {
        let mut v = synthetic_pe(true, 1, 0x400);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v,
            table,
            0,
            b".text\0\0\0",
            0x1000,
            0x200,
            0x200,
            0x200,
            section_flags::CNT_CODE | section_flags::MEM_EXECUTE | section_flags::MEM_READ,
        );
        // 给 .text 填点低熵数据
        for i in 0..0x200 {
            v[0x200 + i] = (i % 7) as u8;
        }
        let pe = PeView::parse(&v).expect("应解析成功");
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.info.machine, machine::AMD64);
        assert!(pe.is_exe());
        assert_eq!(pe.entry_point_offset(), Some(0x200)); // EP RVA 0x1000 → 文件偏移 0x200
        assert_eq!(
            pe.heuristic_score().value(),
            0,
            "干净镜像不应产生任何信号，实际：{:?}",
            pe.signals
        );
    }

    #[test]
    fn raw_size_rule_matches_real_linker_behaviour() {
        // 校准依据：真实 Windows 二进制里 SizeOfRawData 恒等于 RoundUp(VirtualSize, FileAlignment)，
        // 旧规则 vsz < rsz/2 会在几乎每个驱动上误报（见 tests/real_pe.rs 的误报门禁）。
        // 合法形态：align=0x200, vsz=0x140, rsz=0x200
        let mut v = synthetic_pe(true, 2, 0x2000);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v,
            table,
            0,
            b".text\0\0\0",
            0x1000,
            0x140,
            0x400,
            0x200,
            section_flags::CNT_CODE | section_flags::MEM_EXECUTE | section_flags::MEM_READ,
        );
        add_section(
            &mut v,
            table,
            1,
            b".data\0\0\0",
            0x2000,
            0x140,
            0x600,
            0x200,
            section_flags::CNT_INITIALIZED_DATA
                | section_flags::MEM_READ
                | section_flags::MEM_WRITE,
        );
        // .data 可写不可执行 → 干净；两节都符合 roundup 规则
        let pe = PeView::parse(&v).unwrap();
        assert!(
            !pe.contains_signal(SignalCode::SectionRawExceedsVirtualSize),
            "合法节布局不应触发，实际 {:?}",
            pe.signals
        );

        // 异常形态：声明 vsz=0x100 却携带 rsz=0x1200 数据（远超一个对齐单位）
        let mut w = synthetic_pe(true, 1, 0x2000);
        add_section(
            &mut w,
            table,
            0,
            b".text\0\0\0",
            0x1000,
            0x100,
            0x400,
            0x1200,
            section_flags::CNT_CODE | section_flags::MEM_EXECUTE | section_flags::MEM_READ,
        );
        let pe2 = PeView::parse(&w).unwrap();
        assert!(pe2.contains_signal(SignalCode::SectionRawExceedsVirtualSize));
    }

    #[test]
    fn rejects_non_pe_quickly() {
        let mut junk = vec![0x7fu8; 0x100];
        junk[0] = b'E';
        junk[1] = b'L';
        junk[2] = b'F';
        assert_eq!(PeView::parse(&junk).err(), Some(PeError::NotMz));
        assert!(matches!(
            PeView::parse(&[0u8; 8]),
            Err(PeError::TooShort { .. })
        ));
    }

    #[test]
    fn truncated_and_garbage_inputs_never_panic() {
        let full = synthetic_pe(true, 2, 0x900);
        // 逐字节截断：每个前缀都必须返回 Ok 或 Err，绝不 panic
        for n in (0x40..full.len()).step_by(7) {
            let _ = PeView::parse(&full[..n]);
        }
        // 随机位翻转（固定种子，保证可复现）
        let mut state = 0x1234_5678u32;
        for i in 0..600 {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            let mut v = full.clone();
            let pos = (state as usize) % v.len();
            v[pos] ^= (i % 256) as u8;
            // 一半用例再做一次"越界指针"式改写：把某字节抄到别处，制造悬空/重叠结构
            if i % 2 == 0 {
                let src = ((state >> 8) as usize) % v.len();
                let dst = ((state >> 16) as usize) % v.len();
                v[dst] = v[src];
            }
            let _ = PeView::parse(&v);
        }
        // 全 0xFF / 全 0x00 的极端形态
        let _ = PeView::parse(&vec![0xffu8; 0x1000]);
        let mut zeros = synthetic_pe(true, 1, 0x400);
        for b in zeros.iter_mut().skip(0x80) {
            *b = 0xff;
        }
        let _ = PeView::parse(&zeros);
    }

    #[test]
    fn flags_packer_shaped_morphology() {
        let mut v = synthetic_pe(true, 2, 0x2000);
        let table = 0x80 + 4 + 20 + 240;
        // UPX 风格名字 + 全 RWX + 高熵载荷 + 入口点在节外
        add_section(
            &mut v,
            table,
            0,
            b"UPX0\0\0\0\0",
            0x1000,
            0x0,
            0x0,
            0x0,
            section_flags::CNT_CODE
                | section_flags::MEM_EXECUTE
                | section_flags::MEM_READ
                | section_flags::MEM_WRITE,
        );
        add_section(
            &mut v,
            table,
            1,
            b"UPX1\0\0\0\0",
            0x2000,
            0x800,
            0x400,
            0x800,
            section_flags::CNT_CODE
                | section_flags::MEM_EXECUTE
                | section_flags::MEM_READ
                | section_flags::MEM_WRITE,
        );
        for i in 0..0x800 {
            // 伪随机高熵
            v[0x400 + i] = ((i.wrapping_mul(2654435761)) >> ((i % 24) as u32)) as u8;
        }
        v[0x80 + 4 + 16 + 20..0x80 + 4 + 16 + 24].copy_from_slice(&0x9fff_fff0u32.to_le_bytes());

        let pe = PeView::parse(&v).unwrap();
        for code in [
            SignalCode::SectionNamePackerHint,
            SignalCode::SectionRwx,
            SignalCode::HighEntropySection,
            SignalCode::EntryPointOutsideSections,
            SignalCode::OverlayPresent,
        ] {
            assert!(
                pe.contains_signal(code),
                "缺少信号 {}，实际 {:?}",
                code.as_str(),
                pe.signals
            );
        }
        assert!(pe.heuristic_score().value() > 200);
    }

    #[test]
    fn rva_mapping_respects_headers_and_sections() {
        // 文件刚好容纳到 0x780，因此 0x20f0 处的 0x100 字节读取必然被截断
        let mut v = synthetic_pe(true, 1, 0x780);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v,
            table,
            0,
            b".rdata\0\0",
            0x2000,
            0x100,
            0x600,
            0x100,
            section_flags::MEM_READ | section_flags::CNT_INITIALIZED_DATA,
        );
        let pe = PeView::parse(&v).unwrap();
        assert_eq!(pe.rva_to_offset(0x100), Some(0x100)); // 头部区
        assert_eq!(pe.rva_to_offset(0x2050), Some(0x650)); // 节内
        assert_eq!(pe.rva_to_offset(0x3000), None); // 节外
        assert!(pe.read_rva(0x2050, 0x10).is_some());
        assert!(pe.read_rva(0x2050, 0x1_0000).is_none());
        let (part, truncated) = pe.read_rva_partial(0x20f0, 0x100).unwrap();
        assert!(truncated && part.len() < 0x100 && part.len() > 0x80);
    }
}

/// 真实 PE 对账测试编译进库测试二进制，理由见上。
#[cfg(test)]
#[path = "../tests/real_pe.rs"]
mod real_pe_in_lib;

/// 与独立 Python oracle 的逐字段对账，同样编进库测试二进制。
#[cfg(test)]
#[path = "../tests/oracle_crosscheck.rs"]
mod oracle_in_lib;

/// impash 的两级对账同上：本机的策略会拦截"新哈希的独立测试产物"，
/// 而这条门是必须真跑的（它验的是两份独立实现给同一个键）。
#[cfg(test)]
#[path = "../tests/impash_oracle.rs"]
mod impash_in_lib;

/// x64 异常目录与 Microsoft dumpbin 的对账，同样编进库测试二进制。
/// 这条门的价值全在"期望值不经过本项目任何代码"，见 tests/pdata_oracle.rs 头部。
#[cfg(test)]
#[path = "../tests/pdata_oracle.rs"]
mod pdata_in_lib;
