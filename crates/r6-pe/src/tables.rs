//! 目录表解析：导入 / 延迟导入 / 导出 / 调试 / TLS / 加载配置 / .NET / 数字证书。
//!
//! 结构定义与偏移全部对照本机 Windows SDK（`um/winnt.h`、`um/wintrust.h`，10.0.26100.0）
//! 逐字段核对，不靠记忆。四个最容易出错的点在这里显式处理：
//! 1. **目录 4（证书）是文件偏移，不是 RVA**（其余目录才是 RVA）；
//! 2. **TLS 的 `AddressOfCallBacks` 是 VA**，要减 `ImageBase` 才是 RVA；
//! 3. **PE32 与 PE32+ 的加载配置字段偏移不同**（`ProcessHeapFlags` / `ProcessAffinityMask` 顺序颠倒）；
//! 4. **导出表字段顺序**是 `Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions,
//!    AddressOfNames, AddressOfNameOrdinals`，与直觉不同。
//!
//! 所有遍历都有硬性上限，因为输入是敌意的：计数字段可以是 0xFFFFFFFF。

use crate::reader::Reader;
use crate::{dir, machine, PeView};

pub const MAX_IMPORT_DESCRIPTORS: usize = 256;
pub const MAX_FUNCTIONS_TOTAL: usize = 8192;
pub const MAX_DELAY_DESCRIPTORS: usize = 256;
pub const MAX_EXPORT_NAMES: usize = 4096;
pub const MAX_DEBUG_ENTRIES: usize = 64;
pub const MAX_DEBUG_DATA: usize = 4096;
pub const MAX_PDB_PATH: usize = 1024;
pub const MAX_TLS_CALLBACKS: usize = 64;
pub const MAX_CERT_RECORDS: usize = 8;
pub const MAX_DLL_NAME: usize = 260;
pub const MAX_FUNC_NAME: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFunc<'a> {
    /// 按名字导入时为 Some；按序号导入时为 None。
    pub name: Option<&'a [u8]>,
    pub ordinal: Option<u32>,
    pub hint: u16,
    pub iat_rva: u32,
    /// 名字在文件里被截断。
    pub truncated: bool,
}

impl ImportedFunc<'_> {
    pub fn display(&self) -> String {
        match (self.name, self.ordinal) {
            (Some(n), _) => String::from_utf8_lossy(n).into_owned(),
            (None, Some(o)) => format!("#{o}"),
            (None, None) => "?".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import<'a> {
    pub dll: &'a [u8],
    pub functions: Vec<ImportedFunc<'a>>,
    /// 该 DLL 的 thunk 链未读完（越界或撞上上限）。
    pub truncated: bool,
    pub delayed: bool,
    /// TimeDateStamp != 0 表示导入表已被绑定过（bind.exe / 部分加壳器会写）。
    pub bound: bool,
}

impl Import<'_> {
    pub fn dll_str(&self) -> String {
        String::from_utf8_lossy(self.dll).into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exports<'a> {
    pub name: Option<&'a [u8]>,
    /// 按名导出的名字（上限 `MAX_EXPORT_NAMES`）。启发式与 S4 特征要用"导出面"识别可劫持 DLL。
    pub names: Vec<&'a [u8]>,
    pub ordinal_base: u32,
    pub number_of_functions: u32,
    pub number_of_names: u32,
    /// 转发导出（`Ordinal -> "OtherDll.Foo"`）计数。全部转发 = 代理 DLL，是 DLL 劫持常见形态。
    pub forwarded: u32,
    /// 名字表/序号表/函数表任一无法映射。
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry<'a> {
    pub kind: u32,
    pub timestamp: u32,
    pub major: u16,
    pub minor: u16,
    pub size_of_data: u32,
    /// 数据由 RVA 定位（否则退化用 PointerToRawData —— 现实里两种都碰到过坏的一个）。
    pub located_by_rva: bool,
    pub pdb_path: Option<&'a [u8]>,
    pub guid: Option<[u8; 16]>,
    pub age: Option<u32>,
}

impl DebugEntry<'_> {
    /// IMAGE_DEBUG_TYPE_CODEVIEW
    pub fn is_codeview(&self) -> bool {
        self.kind == 2
    }
    pub fn pdb_str(&self) -> Option<String> {
        self.pdb_path
            .map(|p| String::from_utf8_lossy(p).into_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsInfo {
    pub callback_count: u32,
    pub callbacks_truncated: bool,
    pub index_rva: u64,
    pub start_rva: u64,
    pub end_rva: u64,
    pub zero_fill: u32,
    /// 回调数组本身无法映射（目录声称有 TLS 却读不到回调）。
    pub callbacks_unmapped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadConfig {
    pub size: u32,
    pub major_version: u16,
    pub global_flags_clear: u32,
    pub global_flags_set: u32,
    pub process_heap_flags: u32,
    pub security_cookie: u64,
    pub seh_handler_table: u64,
    pub seh_handler_count: u64,
    pub uses_seh: bool,
    pub guard_flags: u32,
    pub guard_cf_function_count: u64,
    pub guard_cf_enabled: bool,
    pub guard_cfw_enabled: bool,
    pub retpoline: bool,
    pub code_integrity_flags: u16,
    pub code_integrity_catalog: u16,
    /// 声明的 Size 超出手头可读字节。
    pub partial: bool,
}

/// 目录 3 在不同架构下是**不同的东西**，当成一种结构读必错，所以先把形状记下来。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcShape {
    /// x64：`IMAGE_RUNTIME_FUNCTION_ENTRY` 数组（Begin@0 / End@4 / UnwindInfo@8）
    RuntimeFunctions,
    /// ARM64：动态值表（8 字节 kind/RVA 项）。本层只记账，不展开成函数表。
    DynamicValueTable,
    /// x86：该目录不使用 —— 32 位 SEH 在加载配置的 SafeSEH 表里（已解析）
    NotUsed,
    /// 其它机器类型：规范里没有 x64 意义上的异常目录，不猜
    Unknown,
}

/// x64 异常目录（`.pdata`）的汇总事实。
///
/// 三条与直觉不同、且都由**第三方权威**（Microsoft `dumpbin /UNWINDINFO`）在本机真实
/// 镜像上量出来的口径，写在这里是为了不让下一个读代码的人凭记忆改回去：
/// 1. **字段顺序是 Begin、End、UnwindInfo**（`um/winnt.h:21781`）。把 UnwindInfo 当成
///    第二个字段读，unwind 头会从"全部落在合法版本"变成"随机字节"。
/// 2. **unwind 记录不一定在 `.pdata` 节里**。本机 `kernel32.dll` 的 1530 条、`tcpip.sys`
///    的 8159 条全部指向 `.rdata`。所以"unwind 不在 .pdata 内"不能当异常 —— 那是给
///    系统组件发大面积误报的写法；这里只校验"能不能映射 + 头字段合不合法"。
/// 3. **unwind version 有 1 也有 2**。`tcpip.sys` 绝大多数记录是 version 2，`msvcrt.dll`
///    混着 1 和 2。把 `version != 1` 当异常会直接把内核组件推进可疑档。
///
/// Flags 高位域的语义按 `um/winnt.h` 的 `UNW_FLAG_*`（EHANDLER=1 / UHANDLER=2 /
/// CHAININFO=4），这是 dumpbin 对本机样本的解码口径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exceptions {
    pub shape: ExcShape,
    /// 目录声明的条目数（`size / 12`），可能大于实际读到的。
    pub declared: usize,
    /// 实际读到的条目数。
    pub entries: usize,
    /// 撞到上限或被截断，没读完整个表。
    pub truncated: bool,
    /// UNWIND_INFO 版本不在 {1,2} 的条数。
    pub bad_version: usize,
    /// version == 1 / version == 2 的条数。真实镜像两种都在用（`tcpip.sys` 以 2 为主，
    /// `msvcrt.dll` 混用），所以版本号要分别记账而不是只判"对不对"。
    pub version1: usize,
    pub version2: usize,
    /// UnwindInfoAddress 为 0、不可映射、或记录头越出文件字节数的条数。
    pub unmappable: usize,
    /// BeginAddress 不大于前一条的条数（真实链接器按升序写表）。
    pub unsorted: usize,
    /// 函数区间互相覆盖的条数。
    pub overlapping: usize,
    /// UNW_FLAG_EHANDLER：带终止处理器的函数数。
    pub ehandler: usize,
    /// UNW_FLAG_UHANDLER：带展开处理器的函数数。
    pub uhandler: usize,
    /// UNW_FLAG_CHAININFO：链式展开信息的函数数。
    pub chaininfo: usize,
    pub max_prolog: u8,
    pub max_codes: u8,
    /// 可执行节声明的字节数（按虚拟大小）。
    pub code_bytes: u64,
    /// 被函数区间覆盖到的可执行字节数（区间并集，截断时是已读部分的近似值）。
    pub covered_bytes: u64,
}

impl Exceptions {
    /// 已声明异常表却几乎不覆盖代码：加了个假表来躲"没有 .pdata"这一条的形态。
    /// 阈值留调用方决定，这里只给可复算的比值。
    pub fn coverage_permille(&self) -> u16 {
        if self.code_bytes == 0 {
            return 0;
        }
        let covered = self.covered_bytes.min(self.code_bytes);
        (covered.saturating_mul(1000) / self.code_bytes).min(1000) as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotNetInfo {
    pub header_size: u32,
    pub runtime_major: u16,
    pub runtime_minor: u16,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    pub flags: u32,
    /// 元数据头是否以 `BSJB` 开头。
    pub metadata_signature_ok: bool,
}

impl DotNetInfo {
    pub fn is_il_only(&self) -> bool {
        self.flags & 0x1 != 0
    }
    pub fn is_32bit_required(&self) -> bool {
        self.flags & 0x2 != 0
    }
    pub fn has_strong_name(&self) -> bool {
        self.flags & 0x8 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertRecord {
    pub length: u32,
    pub revision: u16,
    pub kind: u16,
    pub offset: usize,
}

impl CertRecord {
    /// WIN_CERT_TYPE_PKCS_SIGNED_DATA（Authenticode）
    pub fn is_pkcs_signed_data(&self) -> bool {
        self.kind == 0x0002
    }
}

/// 一次解析得到的全部目录表。
#[derive(Debug, Clone, Default)]
pub struct Tables<'a> {
    pub imports: Vec<Import<'a>>,
    pub delay_imports: Vec<Import<'a>>,
    pub imports_truncated: bool,
    /// 延迟描述符 `grAttrs` 的 RvaBased 位（bit0）；`None` = 没有延迟表。
    /// 规范只说了"链接器必须把它置 1"，没规定 0 时的语义；本引擎与 oracle 约定
    /// **0 = 其余字段是原始文件偏移**（老链接器的写法）。写在两边共用一份口径的注释里，
    /// 由合成样本钉住：这一位读错会让延迟导入的 DLL 名整体漂移，而名字是要进 impash 的。
    pub delay_rva_based: Option<bool>,
    pub exports: Option<Exports<'a>>,
    pub debug: Vec<DebugEntry<'a>>,
    /// x64 异常目录（`.pdata`）汇总；非 x64 且目录为空时为 `None`。
    pub exceptions: Option<Exceptions>,
    pub tls: Option<TlsInfo>,
    pub load_config: Option<LoadConfig>,
    pub dotnet: Option<DotNetInfo>,
    pub certs: Vec<CertRecord>,
    pub cert_dir_mismatch: bool,
}

impl Tables<'_> {
    /// 启发式要问的是"有没有某个 API"。比较一律大小写不敏感。
    pub fn has_dll(&self, needle: &str) -> bool {
        self.imports
            .iter()
            .chain(self.delay_imports.iter())
            .any(|i| eq_ignore_case(i.dll, needle.as_bytes()))
    }

    pub fn has_api(&self, needle: &str) -> bool {
        let n = needle.as_bytes();
        self.imports
            .iter()
            .chain(self.delay_imports.iter())
            .flat_map(|i| i.functions.iter())
            .any(|f| f.name.is_some_and(|name| eq_ignore_case(name, n)))
    }

    /// 一组 API 同时出现 —— 单 API 太容易命中，组合才是信号（§7.7.1）。
    pub fn has_all_apis(&self, needles: &[&str]) -> bool {
        needles.iter().all(|n| self.has_api(n))
    }

    /// 按名导出查询（大小写不敏感）。用于识别可被劫持/转发的 DLL 导出面。
    pub fn has_export(&self, needle: &str) -> bool {
        let n = needle.as_bytes();
        self.exports
            .as_ref()
            .is_some_and(|e| e.names.iter().any(|m| eq_ignore_case(m, n)))
    }

    pub fn api_count(&self) -> usize {
        self.imports
            .iter()
            .chain(self.delay_imports.iter())
            .map(|i| i.functions.len())
            .sum()
    }

    pub fn dll_count(&self) -> usize {
        self.imports.len() + self.delay_imports.len()
    }

    /// 导入哈希（impash）的两个层级，用作**抗改名的泛化特征**（报告 §7.6.1 的 S4）。
    ///
    /// 规范化口径与业界一致：DLL 名取小写、去掉前导路径与尾部 `.dll`，
    /// 集合排序后连接 —— 于是"改段名、改时间戳、重排节表"都动不了它，
    /// 而"换 API 组合"必然动它。这正是它比字符串特征耐住变形的原因。
    ///
    /// MD5 在这里**只是标识符**（与既有工具互通），不是完整性或安全凭据；
    /// 安全用途一律 SHA-256（见 `r6_hash::md5` 模块头）。
    ///
    /// 返回 `None` 表示"没有任何可哈希的导入"，与"哈希是空串"要分开：
    /// 把前者当后者会让所有无导入 PE 撞在同一个锚点上，那是一条会误伤一片的规则。
    pub fn impash_dlls(&self) -> Option<String> {
        Some(self.imp_dlls_key()?.hex())
    }

    /// 同 [`Tables::impash_dlls`]，但直接给摘要对象：引擎把键交给 S4 规则库时不必绕十六进制。
    pub fn imp_dlls_key(&self) -> Option<r6_hash::Md5> {
        let dlls = self.normalized_dlls()?;
        Some(r6_hash::md5(dlls.join(".").as_bytes()))
    }

    /// 同 [`Tables::impash_full`]，直接给摘要对象。
    pub fn imp_funcs_key(&self) -> Option<r6_hash::Md5> {
        let pairs = self.normalized_pairs()?;
        Some(r6_hash::md5(pairs.join(",").as_bytes()))
    }

    /// DLL+函数全集的 impash（`dll\func` 形式，序号写成 `#123`）。
    pub fn impash_full(&self) -> Option<String> {
        Some(self.imp_funcs_key()?.hex())
    }

    fn normalized_pairs(&self) -> Option<Vec<String>> {
        let mut pairs: Vec<String> = Vec::new();
        for imp in self.imports.iter().chain(self.delay_imports.iter()) {
            let Some(dll) = norm_dll(imp.dll) else {
                continue;
            };
            for f in &imp.functions {
                let name = match (f.name, f.ordinal) {
                    (Some(n), _) => String::from_utf8_lossy(n).to_ascii_lowercase(),
                    (None, Some(o)) => format!("#{o}"),
                    (None, None) => continue,
                };
                if name.is_empty() {
                    continue;
                }
                pairs.push(format!("{dll}\\{name}"));
            }
        }
        if pairs.is_empty() {
            return None;
        }
        pairs.sort();
        pairs.dedup();
        Some(pairs)
    }

    fn normalized_dlls(&self) -> Option<Vec<String>> {
        let mut dlls: Vec<String> = self
            .imports
            .iter()
            .chain(self.delay_imports.iter())
            .filter_map(|i| norm_dll(i.dll))
            .collect();
        if dlls.is_empty() {
            return None;
        }
        dlls.sort();
        dlls.dedup();
        Some(dlls)
    }

    pub fn first_pdb_path(&self) -> Option<String> {
        self.debug.iter().find_map(|d| d.pdb_str())
    }

    /// 是否有 Authenticode 签名记录（不代表签名有效，只代表存在）。
    pub fn has_signer(&self) -> bool {
        self.certs.iter().any(|c| c.is_pkcs_signed_data())
    }

    /// 从第一张 PKCS#7 证书里取出签名者身份。
    ///
    /// `bytes` 必须是**整个镜像**的字节（证书目录 4 用的是文件偏移，不是 RVA）。
    /// 返回 `None` 表示"没有可识别的签名结构"，**不表示"未签名"** —— 两者要在上层分开记账。
    ///
    /// 安全边界见 [`crate::asn1`] 模块头：这里不验签、不看有效期、不建链。
    /// 名字因此是**可伪造的字符串**，只能作为 S7 规则的其中一个条件参与判定。
    pub fn signer_names(&self, bytes: &[u8]) -> Option<crate::asn1::SignerNames> {
        self.all_signer_names(bytes).into_iter().next()
    }

    /// 全部可识别的签名身份：外层签名者在前，`msCounterSign` 嵌套层依次在后。
    ///
    /// WHQL/交叉签名的驱动上，Windows 详情里显示的是**嵌套层**那个名字（例如
    /// `CN=Microsoft Windows Hardware Compatibility Publisher`），外层是 OEM（`CN=Lenovo`）。
    /// S7 规则要能命中运维真正抄得到的那串，所以比对时必须把这一组都试一遍。
    pub fn all_signer_names(&self, bytes: &[u8]) -> Vec<crate::asn1::SignerNames> {
        let Some(rec) = self.certs.iter().find(|c| c.is_pkcs_signed_data()) else {
            return Vec::new();
        };
        // WIN_CERTIFICATE 头 8 字节，其后才是 PKCS#7
        let Some(start) = rec.offset.checked_add(8) else {
            return Vec::new();
        };
        let len = (rec.length as usize).saturating_sub(8);
        let Some(end) = start.checked_add(len) else {
            return Vec::new();
        };
        let Some(blob) = bytes.get(start..end) else {
            return Vec::new();
        };
        crate::asn1::signer_identities(blob)
    }
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// 规范化导入 DLL 名：小写、剥掉前导路径、去掉尾部 `.dll`。空名返回 `None`。
fn norm_dll(dll: &[u8]) -> Option<String> {
    let lowered = String::from_utf8_lossy(dll).to_ascii_lowercase();
    let base = lowered.rsplit(['\\', '/']).next().unwrap_or("");
    let trimmed = base.strip_suffix(".dll").unwrap_or(base);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub fn build<'a>(pe: &PeView<'a>) -> Tables<'a> {
    let mut imports_truncated = false;
    let mut cert_dir_mismatch = false;
    let imports = parse_imports(pe, &mut imports_truncated);
    let mut func_total = imports.iter().map(|i| i.functions.len()).sum();
    let mut delay_rva_based = None;
    let delay_imports = parse_delay_imports(pe, &mut func_total, &mut delay_rva_based);
    let certs = parse_certs(pe, &mut cert_dir_mismatch);
    Tables {
        imports,
        delay_imports,
        imports_truncated,
        delay_rva_based,
        exports: parse_exports(pe),
        debug: parse_debug(pe),
        exceptions: parse_exceptions(pe),
        tls: parse_tls(pe),
        load_config: parse_load_config(pe),
        dotnet: parse_dotnet(pe),
        certs,
        cert_dir_mismatch,
    }
}

// ————————————————————————————— 导入表 —————————————————————————————

/// IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk@0, TimeDateStamp@4, ForwarderChain@8, Name@12, FirstThunk@16
fn parse_imports<'a>(pe: &PeView<'a>, truncated: &mut bool) -> Vec<Import<'a>> {
    let d = pe.dir(dir::IMPORT);
    if d.is_empty() {
        return Vec::new();
    }
    let r = Reader::new(pe.bytes());
    let Some(mut off) = pe.rva_to_offset(d.rva) else {
        *truncated = true;
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut total_funcs = 0usize;

    for _ in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(desc) = r.slice(off, 20) else {
            *truncated = true;
            break;
        };
        let ilt_rva = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]);
        let ts = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]);
        let name_rva = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
        let iat_rva = u32::from_le_bytes([desc[16], desc[17], desc[18], desc[19]]);
        // 全零 descriptor 是终止符
        if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }
        let Some(dll) = pe
            .rva_to_offset(name_rva)
            .and_then(|o| r.cstr(o, MAX_DLL_NAME))
        else {
            *truncated = true;
            break;
        };
        // OriginalFirstThunk 为 0（已绑定或手工构造）时退化用 FirstThunk
        let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
        let (functions, chunk_truncated) = read_thunks(pe, thunk_rva, iat_rva, total_funcs);
        total_funcs = total_funcs.saturating_add(functions.len());
        out.push(Import {
            dll,
            functions,
            truncated: chunk_truncated,
            delayed: false,
            bound: ts != 0,
        });
        if chunk_truncated || total_funcs >= MAX_FUNCTIONS_TOTAL {
            *truncated = true;
            break;
        }
        off += 20;
    }
    out
}

/// 读一条 thunk 链（ILT 与 IAT 同宽）。
fn read_thunks<'a>(
    pe: &PeView<'a>,
    thunk_rva: u32,
    iat_rva: u32,
    already: usize,
) -> (Vec<ImportedFunc<'a>>, bool) {
    let Some(off) = pe.rva_to_offset(thunk_rva) else {
        return (Vec::new(), true);
    };
    read_thunks_at(pe, off, iat_rva, already)
}

/// 同上，但链首已经换算成文件偏移（延迟表按 grAttrs 走另一条换算路径时需要）。
fn read_thunks_at<'a>(
    pe: &PeView<'a>,
    mut off: usize,
    iat_rva: u32,
    already: usize,
) -> (Vec<ImportedFunc<'a>>, bool) {
    let mut funcs = Vec::new();
    let r = Reader::new(pe.bytes());
    // IAT 不可映射不算致命：仍解析名字，只是 iat_rva 记 0
    let iat_maps = pe.rva_to_offset(iat_rva).is_some();
    let wide = pe.info.pe32plus;
    let stride = if wide { 8 } else { 4 };
    let budget = MAX_FUNCTIONS_TOTAL.saturating_sub(already).max(1);

    for i in 0..budget {
        let Some(entry) = (if wide {
            r.u64(off)
        } else {
            r.u32(off).map(u64::from)
        }) else {
            return (funcs, true);
        };
        if entry == 0 {
            return (funcs, false); // 链尾
        }
        let ordinal_flag = if wide { 1u64 << 63 } else { 1u64 << 31 };
        let iat_entry_rva = if iat_maps {
            iat_rva.saturating_add((i * stride) as u32)
        } else {
            0
        };
        if entry & ordinal_flag != 0 {
            funcs.push(ImportedFunc {
                name: None,
                ordinal: Some((entry & 0xFFFF) as u32),
                hint: 0,
                iat_rva: iat_entry_rva,
                truncated: false,
            });
        } else {
            match read_hint_name(pe, (entry & 0x7FFF_FFFF) as u32) {
                Some((hint, name, tr)) => funcs.push(ImportedFunc {
                    name: Some(name),
                    ordinal: None,
                    hint,
                    iat_rva: iat_entry_rva,
                    truncated: tr,
                }),
                None => return (funcs, true),
            }
        }
        off += stride;
    }
    (funcs, true)
}

fn read_hint_name<'a>(pe: &PeView<'a>, rva: u32) -> Option<(u16, &'a [u8], bool)> {
    let r = Reader::new(pe.bytes());
    let off = pe.rva_to_offset(rva)?;
    let hint = r.u16(off)?;
    let name = r.cstr(off.checked_add(2)?, MAX_FUNC_NAME)?;
    if name.is_empty() {
        return None;
    }
    // 名字后是否还有那个 NUL：没有就说明被截断
    let truncated = match off.checked_add(2).and_then(|s| s.checked_add(name.len())) {
        Some(nul) => r.slice(nul, 1).is_none(),
        None => true,
    };
    Some((hint, name, truncated))
}

/// IMAGE_DELAYLOAD_DESCRIPTOR: Attributes@0, DllNameRVA@4, ModuleHandleRVA@8,
/// ImportAddressTableRVA@12, ImportNameTableRVA@16, BoundIAT@20, Unload@24, TimeDateStamp@28
fn parse_delay_imports<'a>(
    pe: &PeView<'a>,
    func_total: &mut usize,
    rva_based: &mut Option<bool>,
) -> Vec<Import<'a>> {
    let d = pe.dir(dir::DELAY_IMPORT);
    if d.is_empty() {
        return Vec::new();
    }
    let r = Reader::new(pe.bytes());
    let Some(mut off) = pe.rva_to_offset(d.rva) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..MAX_DELAY_DESCRIPTORS {
        let Some(desc) = r.slice(off, 32) else {
            break;
        };
        let attrs = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]);
        let name_rva = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]);
        let iat_rva = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
        let int_rva = u32::from_le_bytes([desc[16], desc[17], desc[18], desc[19]]);
        if name_rva == 0 {
            break;
        }
        // 描述符自己的字段按 grAttrs 选解析路径；thunk 链里的名字一律是 RVA
        // （IMAGE_THUNK_DATA 的定义就这么写的，与这一位无关）。
        let based = attrs & 1 != 0;
        if rva_based.is_none() {
            *rva_based = Some(based);
        }
        let Some(dll) = resolve_delay(pe, based, name_rva).and_then(|o| r.cstr(o, MAX_DLL_NAME))
        else {
            break;
        };
        let thunk_rva = if int_rva != 0 { int_rva } else { iat_rva };
        let Some(thunk_off) = resolve_delay(pe, based, thunk_rva) else {
            break;
        };
        let (functions, truncated) = read_thunks_at(pe, thunk_off, iat_rva, *func_total);
        *func_total = func_total.saturating_add(functions.len());
        out.push(Import {
            dll,
            functions,
            truncated,
            delayed: true,
            bound: u32::from_le_bytes([desc[28], desc[29], desc[30], desc[31]]) != 0,
        });
        if truncated {
            break;
        }
        off += 32;
    }
    out
}

/// 延迟描述符字段 → 文件偏移。bit0=1 是 RVA（现代链接器一律写 1），0 按约定读作原始偏移。
fn resolve_delay(pe: &PeView<'_>, rva_based: bool, value: u32) -> Option<usize> {
    if rva_based {
        pe.rva_to_offset(value)
    } else if (value as usize) < pe.bytes().len() {
        Some(value as usize)
    } else {
        None
    }
}

// ————————————————————————————— 异常目录 —————————————————————————————

/// 单次最多采信多少条运行期函数条目。敌意镜像可以把 `size` 写成 0xFFFFFFFF。
pub const MAX_EXCEPTION_ENTRIES: usize = 65_536;

/// UNWIND_INFO 的合法版本是 1 与 2：`tcpip.sys` 以 2 为主，`msvcrt.dll` 两种混用，
/// 所以"必须等于 1"是不能写的规则 —— 写成了就会把内核组件推进可疑档。
/// Flags 高位域的位义（`um/winnt.h` 的 UNW_FLAG_*，与 dumpbin 的解码一致）。
const UNW_FLAG_EHANDLER: u8 = 0x1;
const UNW_FLAG_UHANDLER: u8 = 0x2;
const UNW_FLAG_CHAININFO: u8 = 0x4;

/// 目录 3：x64 的 `.pdata`。逐条只校验 unwind **头**（4 字节）与区间的自洽性，
/// 不解完整展开码 —— 启发层要问的是"这张表健不健康"，不是"能不能回栈"。
/// 回栈能力属于 L4 仿真层，不在这层承诺。
fn parse_exceptions(pe: &PeView<'_>) -> Option<Exceptions> {
    let d = pe.dir(dir::EXCEPTION);
    let shape = match pe.info.machine {
        machine::AMD64 => ExcShape::RuntimeFunctions,
        machine::ARM64 => ExcShape::DynamicValueTable,
        machine::I386 => ExcShape::NotUsed,
        _ => ExcShape::Unknown,
    };
    // 分母与表本身无关：可执行节声明了多少字节。
    let mut code_bytes: u64 = 0;
    let mut exec: Vec<(u32, u32)> = Vec::new();
    for s in pe.sections.iter() {
        if !s.is_executable() || s.virtual_size == 0 {
            continue;
        }
        code_bytes = code_bytes.saturating_add(u64::from(s.virtual_size));
        let end = s.virtual_address.saturating_add(s.virtual_size);
        exec.push((s.virtual_address, end));
    }
    let mut base = Exceptions {
        shape,
        declared: 0,
        entries: 0,
        truncated: false,
        bad_version: 0,
        version1: 0,
        version2: 0,
        unmappable: 0,
        unsorted: 0,
        overlapping: 0,
        ehandler: 0,
        uhandler: 0,
        chaininfo: 0,
        max_prolog: 0,
        max_codes: 0,
        code_bytes,
        covered_bytes: 0,
    };
    if d.is_empty() {
        return (shape == ExcShape::RuntimeFunctions).then_some(base);
    }
    // ARM64 的动态值表项是 8 字节；x86 与该机器类型未知时**不猜**条目尺寸，
    // declared 记 0 —— 把不认识的表按 12 字节切，切出来的"条目数"是幻觉而不是事实。
    let item = match shape {
        ExcShape::RuntimeFunctions => Some(12usize),
        ExcShape::DynamicValueTable => Some(8usize),
        _ => None,
    };
    base.declared = item.map_or(0, |sz| (d.size as usize).saturating_div(sz));
    if item.is_none() || shape != ExcShape::RuntimeFunctions {
        base.truncated = shape == ExcShape::DynamicValueTable;
        return Some(base);
    }
    let r = Reader::new(pe.bytes());
    let Some(off) = pe.rva_to_offset(d.rva) else {
        base.unmappable = base.declared;
        base.truncated = true;
        return Some(base);
    };
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut prev: Option<(u32, u32)> = None;

    for i in 0..base.declared.min(MAX_EXCEPTION_ENTRIES) {
        let Some(e) = r.slice(off.saturating_add(i * 12), 12) else {
            base.truncated = true;
            break;
        };
        let begin = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let end = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let unwind = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
        base.entries += 1;

        if let Some((pb, pend)) = prev {
            if begin <= pb {
                base.unsorted += 1;
            }
            if begin < pend {
                base.overlapping += 1;
            }
        }
        prev = Some((begin, end));
        if end > begin {
            ranges.push((begin, end));
        }

        // unwind 头：不可映射 / 越界都算异常，但继续走完整张表 —— 部分读到的事实
        // 比"整表放弃"有用（fail-soft）。
        let Some(uoff) = pe.rva_to_offset(unwind) else {
            base.unmappable += 1;
            continue;
        };
        let Some(hdr) = r.slice(uoff, 4) else {
            base.unmappable += 1;
            continue;
        };
        let ver = hdr[0] & 7;
        if ver == 1 {
            base.version1 += 1;
        } else if ver == 2 {
            base.version2 += 1;
        } else {
            base.bad_version += 1;
        }
        let flags = hdr[0] >> 3;
        if flags & UNW_FLAG_EHANDLER != 0 {
            base.ehandler += 1;
        }
        if flags & UNW_FLAG_UHANDLER != 0 {
            base.uhandler += 1;
        }
        if flags & UNW_FLAG_CHAININFO != 0 {
            base.chaininfo += 1;
        }
        base.max_prolog = base.max_prolog.max(hdr[1]);
        base.max_codes = base.max_codes.max(hdr[2]);
    }
    if base.declared > base.entries {
        base.truncated = true;
    }
    base.covered_bytes = union_over(&ranges, &exec);
    Some(base)
}

/// 区间并集与可执行区间交集的总长。真实表本就升序，排序只是给敌意输入兜底。
fn union_over(ranges: &[(u32, u32)], exec: &[(u32, u32)]) -> u64 {
    let mut v = ranges.to_vec();
    v.sort_unstable();
    let mut out: u64 = 0;
    let mut cur: Option<(u32, u32)> = None;
    for (s, e) in v {
        match cur {
            Some((cs, ce)) if s <= ce => cur = Some((cs, ce.max(e))),
            Some((cs, ce)) => {
                out += overlap_len((cs, ce), exec);
                cur = Some((s, e));
            }
            None => cur = Some((s, e)),
        }
    }
    if let Some((cs, ce)) = cur {
        out += overlap_len((cs, ce), exec);
    }
    out
}

fn overlap_len(range: (u32, u32), exec: &[(u32, u32)]) -> u64 {
    exec.iter()
        .map(|(es, ee)| {
            let lo = range.0.max(*es);
            let hi = range.1.min(*ee);
            if hi > lo {
                (hi - lo) as u64
            } else {
                0
            }
        })
        .sum()
}

// ————————————————————————————— 导出表 —————————————————————————————

/// IMAGE_EXPORT_DIRECTORY: Characteristics@0 TimeDateStamp@4 Major@8 Minor@10 Name@12
/// Base@16 NumberOfFunctions@20 NumberOfNames@24 AddressOfFunctions@28
/// AddressOfNames@32 AddressOfNameOrdinals@36
fn parse_exports<'a>(pe: &PeView<'a>) -> Option<Exports<'a>> {
    let d = pe.dir(dir::EXPORT);
    if d.is_empty() {
        return None;
    }
    let r = Reader::new(pe.bytes());
    let base = pe.rva_to_offset(d.rva)?;
    let name_rva = r.u32(base + 12)?;
    let ordinal_base = r.u32(base + 16)?;
    let number_of_functions = r.u32(base + 20)?;
    let number_of_names = r.u32(base + 24)?;
    let addr_functions = r.u32(base + 28)?;
    let addr_names = r.u32(base + 32)?;
    let addr_ordinals = r.u32(base + 36)?;
    let name = pe
        .rva_to_offset(name_rva)
        .and_then(|o| r.cstr(o, MAX_DLL_NAME));

    let (Some(f_off), Some(n_off), Some(ord_off)) = (
        pe.rva_to_offset(addr_functions),
        pe.rva_to_offset(addr_names),
        pe.rva_to_offset(addr_ordinals),
    ) else {
        return Some(Exports {
            name,
            names: Vec::new(),
            ordinal_base,
            number_of_functions,
            number_of_names,
            forwarded: 0,
            partial: true,
        });
    };

    // 转发判定：函数 RVA 落在导出目录自身范围内
    let exp_lo = d.rva;
    let exp_hi = d.rva.wrapping_add(d.size);
    let mut forwarded = 0u32;
    let mut partial = false;
    let names = (number_of_names as usize).min(MAX_EXPORT_NAMES);
    let mut collected: Vec<&'a [u8]> = Vec::with_capacity(names.min(1024));
    for i in 0..names {
        let (Some(name_rva), Some(ord_idx)) = (r.u32(n_off + i * 4), r.u16(ord_off + i * 2)) else {
            partial = true;
            break;
        };
        if let Some(nm) = pe
            .rva_to_offset(name_rva)
            .and_then(|o| r.cstr(o, MAX_FUNC_NAME))
        {
            if !nm.is_empty() {
                collected.push(nm);
            }
        }
        if ord_idx as usize >= number_of_functions as usize {
            partial = true;
            continue;
        }
        let Some(f_rva) = r.u32(f_off + ord_idx as usize * 4) else {
            partial = true;
            break;
        };
        if f_rva >= exp_lo && f_rva < exp_hi {
            forwarded += 1;
        }
    }
    Some(Exports {
        name,
        names: collected,
        ordinal_base,
        number_of_functions,
        number_of_names,
        forwarded,
        partial,
    })
}

// ————————————————————————————— 调试目录 —————————————————————————————

/// IMAGE_DEBUG_DIRECTORY: Characteristics@0 TimeDateStamp@4 Major@8 Minor@10 Type@12
/// SizeOfData@16 AddressOfRawData@20 PointerToRawData@24（28 字节/项）
fn parse_debug<'a>(pe: &PeView<'a>) -> Vec<DebugEntry<'a>> {
    let d = pe.dir(dir::DEBUG);
    if d.is_empty() {
        return Vec::new();
    }
    let r = Reader::new(pe.bytes());
    let Some(base) = pe.rva_to_offset(d.rva) else {
        return Vec::new();
    };
    // d.size 是目录字节总数（微软惯例），也见过按项数填的；两种都夹到上限
    let by_bytes = (d.size as usize) / 28;
    let count = if by_bytes == 0 { 1 } else { by_bytes }.min(MAX_DEBUG_ENTRIES);
    let mut out = Vec::new();
    for i in 0..count {
        let Some(at) = i.checked_mul(28).and_then(|k| base.checked_add(k)) else {
            break;
        };
        let Some(entry) = r.slice(at, 28) else { break };
        let kind = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let size_of_data = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
        let raw_rva = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
        let raw_ptr = u32::from_le_bytes([entry[24], entry[25], entry[26], entry[27]]);
        // SizeOfData 为 0 时按可读窗口兜底（现实里存在 SizeOfData=0 但数据完好的镜像）
        let want = if size_of_data == 0 {
            64
        } else {
            (size_of_data as usize).clamp(4, MAX_DEBUG_DATA)
        };

        let (data, located_by_rva) = match pe.rva_to_offset(raw_rva).and_then(|o| r.slice(o, want))
        {
            Some(d) => (Some(d), true),
            None => (
                if raw_ptr != 0 {
                    r.slice(raw_ptr as usize, want)
                } else {
                    None
                },
                false,
            ),
        };
        let Some(data) = data else { continue };

        let (guid, age, path) = match data.get(..4) {
            Some(sig) if sig == b"RSDS" && data.len() >= 24 => {
                let mut g = [0u8; 16];
                g.copy_from_slice(&data[4..20]);
                let age = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
                (Some(g), Some(age), cstr_at(&data[24..]))
            }
            // NB10（PDB20）：offset@4 + signature@8..24，其后是路径
            Some(sig) if sig == b"NB10" && data.len() >= 24 => {
                let mut g = [0u8; 16];
                let src = &data[8..24];
                g.copy_from_slice(src);
                (Some(g), None, cstr_at(&data[24..]))
            }
            _ => (None, None, None),
        };
        out.push(DebugEntry {
            kind,
            timestamp: u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
            major: u16::from_le_bytes([entry[8], entry[9]]),
            minor: u16::from_le_bytes([entry[10], entry[11]]),
            size_of_data,
            located_by_rva,
            pdb_path: path,
            guid,
            age,
        });
    }
    out
}

fn cstr_at(data: &[u8]) -> Option<&[u8]> {
    let end = data
        .iter()
        .position(|b| *b == 0)
        .unwrap_or_else(|| data.len().min(MAX_PDB_PATH));
    if end == 0 {
        None
    } else {
        Some(&data[..end])
    }
}

// ————————————————————————————— TLS —————————————————————————————

/// IMAGE_TLS_DIRECTORY64: Start@0 End@8 Index@16 Callbacks@24 ZeroFill@32 Char@36
/// IMAGE_TLS_DIRECTORY32: 同序但全部 DWORD
fn parse_tls<'a>(pe: &PeView<'a>) -> Option<TlsInfo> {
    let d = pe.dir(dir::TLS);
    if d.is_empty() {
        return None;
    }
    let base = pe.rva_to_offset(d.rva)?;
    let r = Reader::new(pe.bytes());
    let wide = pe.info.pe32plus;
    let stride = if wide { 8 } else { 4 };
    let read_ptr = |off: usize| -> Option<u64> {
        if wide {
            r.u64(off)
        } else {
            r.u32(off).map(u64::from)
        }
    };
    let start = read_ptr(base)?;
    let end = read_ptr(base + stride)?;
    let index_va = read_ptr(base + stride * 2)?;
    let callbacks_va = read_ptr(base + stride * 3)?;
    let zero_fill = r.u32(base + stride * 4)?;
    let to_rva = |va: u64| va.wrapping_sub(pe.info.image_base);

    let mut callback_count = 0u32;
    let mut truncated = false;
    let mut unmapped = false;
    if callbacks_va != 0 {
        let cb_rva = to_rva(callbacks_va) as u32;
        match pe.rva_to_offset(cb_rva) {
            Some(mut o) => {
                for _ in 0..MAX_TLS_CALLBACKS {
                    match read_ptr(o) {
                        None => {
                            truncated = true;
                            break;
                        }
                        Some(0) => break,
                        Some(_) => callback_count += 1,
                    }
                    o += stride;
                }
                if callback_count == MAX_TLS_CALLBACKS as u32 {
                    truncated = true;
                }
            }
            None => unmapped = true,
        }
    }
    Some(TlsInfo {
        callback_count,
        callbacks_truncated: truncated,
        index_rva: to_rva(index_va),
        start_rva: to_rva(start),
        end_rva: to_rva(end),
        zero_fill,
        callbacks_unmapped: unmapped,
    })
}

// ————————————————————————————— 加载配置 —————————————————————————————

struct LcOffsets {
    process_heap_flags: usize,
    security_cookie: usize,
    seh_handler_table: usize,
    seh_handler_count: usize,
    guard_cf_function_count: usize,
    guard_flags: usize,
    code_integrity: usize,
    ptr_size: usize,
}

// 由 winnt.h 的 IMAGE_LOAD_CONFIG_DIRECTORY32 / 64 逐字段算出
const LC32: LcOffsets = LcOffsets {
    process_heap_flags: 44,
    security_cookie: 60,
    seh_handler_table: 64,
    seh_handler_count: 68,
    guard_cf_function_count: 84,
    guard_flags: 88,
    code_integrity: 92,
    ptr_size: 4,
};

const LC64: LcOffsets = LcOffsets {
    process_heap_flags: 72,
    security_cookie: 88,
    seh_handler_table: 96,
    seh_handler_count: 104,
    guard_cf_function_count: 136,
    guard_flags: 144,
    code_integrity: 148,
    ptr_size: 8,
};

fn parse_load_config<'a>(pe: &PeView<'a>) -> Option<LoadConfig> {
    let d = pe.dir(dir::LOAD_CONFIG);
    if d.is_empty() {
        return None;
    }
    let base = pe.rva_to_offset(d.rva)?;
    let r = Reader::new(pe.bytes());
    let o = if pe.info.pe32plus { &LC64 } else { &LC32 };
    let size = r.u32(base)?;
    let readable = base.checked_add(size as usize)? <= pe.bytes().len();
    let declared = size as usize;
    // 字段可用 = 声明的 Size 覆盖到它 **且** 文件里真读得到
    let avail = |off: usize, width: usize| declared >= off + width && readable;
    let ptr = |off: usize| -> u64 {
        if !avail(off, o.ptr_size) {
            return 0;
        }
        if o.ptr_size == 8 {
            r.u64(base + off).unwrap_or(0)
        } else {
            u64::from(r.u32(base + off).unwrap_or(0))
        }
    };
    let guard_flags = if avail(o.guard_flags, 4) {
        r.u32(base + o.guard_flags).unwrap_or(0)
    } else {
        0
    };
    let (ci_flags, ci_catalog) = if avail(o.code_integrity, 4) {
        (
            r.u16(base + o.code_integrity).unwrap_or(0),
            r.u16(base + o.code_integrity + 2).unwrap_or(0),
        )
    } else {
        (0, 0)
    };
    let seh_table = ptr(o.seh_handler_table);
    let seh_count = ptr(o.seh_handler_count);
    Some(LoadConfig {
        size,
        major_version: r.u16(base + 8).unwrap_or(0),
        global_flags_clear: r.u32(base + 12).unwrap_or(0),
        global_flags_set: r.u32(base + 16).unwrap_or(0),
        process_heap_flags: if avail(o.process_heap_flags, 4) {
            r.u32(base + o.process_heap_flags).unwrap_or(0)
        } else {
            0
        },
        security_cookie: ptr(o.security_cookie),
        seh_handler_table: seh_table,
        seh_handler_count: seh_count,
        uses_seh: seh_table != 0 && seh_count != 0,
        guard_flags,
        guard_cf_function_count: ptr(o.guard_cf_function_count),
        // IMAGE_GUARD_CF_INSTRUMENTED(0x100) 与 CF_FUNCTION_TABLE_PRESENT(0x400) 同时置位才算启用
        guard_cf_enabled: guard_flags & 0x100 != 0 && guard_flags & 0x400 != 0,
        guard_cfw_enabled: guard_flags & 0x200 != 0,
        retpoline: guard_flags & 0x100_0000 != 0,
        code_integrity_flags: ci_flags,
        code_integrity_catalog: ci_catalog,
        partial: !readable,
    })
}

// ————————————————————————————— .NET —————————————————————————————

/// IMAGE_COR20_HEADER: cb@0 Major@4 Minor@6 MetaData.rva@8 MetaData.size@12 Flags@16
fn parse_dotnet<'a>(pe: &PeView<'a>) -> Option<DotNetInfo> {
    let d = pe.dir(dir::CLR);
    if d.is_empty() {
        return None;
    }
    let base = pe.rva_to_offset(d.rva)?;
    let r = Reader::new(pe.bytes());
    let header_size = r.u32(base)?;
    let runtime_major = r.u16(base + 4)?;
    let runtime_minor = r.u16(base + 6)?;
    let metadata_rva = r.u32(base + 8)?;
    let metadata_size = r.u32(base + 12)?;
    let flags = r.u32(base + 16)?;
    let metadata_signature_ok = match pe.rva_to_offset(metadata_rva).and_then(|o| r.slice(o, 4)) {
        Some(s) => s == b"BSJB",
        None => false,
    };
    Some(DotNetInfo {
        header_size,
        runtime_major,
        runtime_minor,
        metadata_rva,
        metadata_size,
        flags,
        metadata_signature_ok,
    })
}

// ————————————————————————————— 数字证书 —————————————————————————————

/// 目录 4 的 `rva` 字段是**文件偏移**；记录可链式排列且 8 字节对齐。
fn parse_certs<'a>(pe: &PeView<'a>, mismatch: &mut bool) -> Vec<CertRecord> {
    let d = pe.dir(dir::CERTIFICATE);
    if d.is_empty() {
        return Vec::new();
    }
    let r = Reader::new(pe.bytes());
    let file_len = pe.bytes().len();
    let mut out = Vec::new();
    let mut off = d.rva as usize;
    let mut consumed = 0u32;
    for _ in 0..MAX_CERT_RECORDS {
        let Some(hdr) = r.slice(off, 8) else {
            *mismatch = true;
            break;
        };
        let length = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if length < 8 {
            *mismatch = true;
            break;
        }
        let end = match off.checked_add(length as usize) {
            Some(e) if e <= file_len => e,
            _ => {
                *mismatch = true;
                break;
            }
        };
        out.push(CertRecord {
            length,
            revision: u16::from_le_bytes([hdr[4], hdr[5]]),
            kind: u16::from_le_bytes([hdr[6], hdr[7]]),
            offset: off,
        });
        consumed = consumed.saturating_add(length);
        if consumed >= d.size {
            break;
        }
        // 链式下一条按 8 字节对齐从本条末尾开始
        off = (end + 7) & !7usize;
    }
    if consumed != d.size && !out.is_empty() {
        *mismatch = true;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{add_section, synthetic_pe};
    use crate::{dir, section_flags, PeView};

    const PAYLOAD: usize = 0x800;
    /// 一个可读节：RVA 0x1000 ↔ 文件偏移 0x800，用来承载手工构造的目录数据。
    fn pe_with_dirs(dirs: &[(usize, u32, u32)]) -> Vec<u8> {
        let mut v = synthetic_pe(true, 1, 0x4000);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v,
            table,
            0,
            b".rdata\0\0",
            0x1000,
            0x2000,
            PAYLOAD as u32,
            0x2000,
            section_flags::MEM_READ | section_flags::CNT_INITIALIZED_DATA,
        );
        for (idx, rva, size) in dirs {
            let at = 0x80 + 4 + 20 + 112 + idx * 8;
            v[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            v[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        v
    }

    fn put(v: &mut [u8], off: usize, bytes: &[u8]) {
        v[off..off + bytes.len()].copy_from_slice(bytes);
    }
    fn w32(v: &mut [u8], off: usize, val: u32) {
        v[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
    fn w64(v: &mut [u8], off: usize, val: u64) {
        v[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }
    fn w16(v: &mut [u8], off: usize, val: u16) {
        v[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }
    /// rva → 文件偏移（本 fixture 的映射关系）
    const fn f(rva: u32) -> usize {
        rva as usize - 0x1000 + PAYLOAD
    }

    /// grAttrs 的 RvaBased 位决定描述符自己的字段是 RVA 还是原始文件偏移。
    /// 这里把两条路径都钉住：只测 RVA 那条，等于允许"永远按 RVA 读"的实现过关。
    #[test]
    fn delay_descriptors_honour_the_rva_based_bit() {
        // attrs=1：字段是 RVA（现代链接器写法）。
        let mut v = pe_with_dirs(&[(dir::DELAY_IMPORT, 0x1000, 64)]);
        let d = f(0x1000);
        put(&mut v, f(0x1400), b"RPCRT4.dll\0");
        w16(&mut v, f(0x1500), 0);
        put(&mut v, f(0x1502), b"RpcAsyncCompleteCall\0");
        w32(&mut v, d, 1);
        w32(&mut v, d + 4, 0x1400);
        w32(&mut v, d + 16, 0x1100);
        w64(&mut v, f(0x1100), 0x1500);
        w64(&mut v, f(0x1108), 0);
        let pe = PeView::parse(&v).unwrap();
        assert_eq!(pe.tables.delay_rva_based, Some(true));
        assert_eq!(pe.tables.delay_imports.len(), 1);
        assert_eq!(pe.tables.delay_imports[0].dll, b"RPCRT4.dll");
        assert_eq!(pe.tables.delay_imports[0].functions.len(), 1);

        // attrs=0：同一组值按原始文件偏移读。名字放在 0x900 —— 那个数落在任何节的
        // RVA 范围之外，按 RVA 一定映射失败，所以它同时是上一条的对照：
        // 如果实现忽略这一位，这里就解析不出 DLL。
        let mut v = pe_with_dirs(&[(dir::DELAY_IMPORT, 0x1000, 64)]);
        let d = f(0x1000);
        put(&mut v, 0x900, b"MPR.dll\0");
        w16(&mut v, f(0x1500), 0);
        put(&mut v, f(0x1502), b"WNetAddConnection2W\0");
        w64(&mut v, 0x980, 0x1500); // thunk 项仍是 RVA：那一位只管描述符自己的字段
        w64(&mut v, 0x988, 0);
        w32(&mut v, d, 0);
        w32(&mut v, d + 4, 0x900);
        w32(&mut v, d + 16, 0x980);
        let pe = PeView::parse(&v).unwrap();
        assert_eq!(pe.tables.delay_rva_based, Some(false));
        assert_eq!(pe.tables.delay_imports.len(), 1);
        assert_eq!(pe.tables.delay_imports[0].dll, b"MPR.dll");
        assert_eq!(pe.tables.delay_imports[0].functions.len(), 1);
    }

    /// 只翻一位 attrs，不改成别的字节： attrs=1 时 0x900 是不可映射的 RVA，
    /// 解析必须在第一条就停下（读成"没有延迟导入"），而不是把代码字节当 DLL 名 ——
    /// 后者会造出一个漂移的 impash 键，比漏读更糟：规则命不中看起来像"没见过这个家族"。
    #[test]
    fn unresolvable_delay_name_stops_instead_of_reading_garbage() {
        let mut v = pe_with_dirs(&[(dir::DELAY_IMPORT, 0x1000, 64)]);
        let d = f(0x1000);
        put(&mut v, 0x900, b"MPR.dll\0");
        w32(&mut v, d, 1);
        w32(&mut v, d + 4, 0x900);
        w32(&mut v, d + 16, 0x980);
        let pe = PeView::parse(&v).unwrap();
        assert_eq!(pe.tables.delay_rva_based, Some(true));
        assert!(pe.tables.delay_imports.is_empty());
    }

    /// 把 API 挪进延迟表不该改变导入特征 —— 否则"全部走 delay load"是免费的锚点逃逸。
    #[test]
    fn impash_counts_delay_imports_and_is_none_without_any() {
        let mut v = pe_with_dirs(&[(dir::DELAY_IMPORT, 0x1000, 64)]);
        let d = f(0x1000);
        put(&mut v, f(0x1400), b"RPCRT4.dll\0");
        w16(&mut v, f(0x1500), 0);
        put(&mut v, f(0x1502), b"RpcAsyncCompleteCall\0");
        w32(&mut v, d, 1);
        w32(&mut v, d + 4, 0x1400);
        w32(&mut v, d + 16, 0x1100);
        w64(&mut v, f(0x1100), 0x1500);
        w64(&mut v, f(0x1108), 0);
        let delayed = PeView::parse(&v).unwrap();
        let dlls = delayed.tables.impash_dlls().unwrap();
        let full = delayed.tables.impash_full().unwrap();
        assert_eq!(dlls, r6_hash::md5(b"rpcrt4").hex());
        assert_eq!(full, r6_hash::md5(b"rpcrt4\\rpcasynccompletecall").hex());

        // 同一个 API 走常规导入表：两级哈希必须一模一样。
        let mut v = pe_with_dirs(&[(dir::IMPORT, 0x1000, 40), (dir::IAT, 0x1800, 8)]);
        let d = f(0x1000);
        put(&mut v, f(0x1400), b"RPCRT4.dll\0");
        w16(&mut v, f(0x1500), 0);
        put(&mut v, f(0x1502), b"RpcAsyncCompleteCall\0");
        w32(&mut v, d, 0x1100);
        w32(&mut v, d + 12, 0x1400);
        w32(&mut v, d + 16, 0x1800);
        w64(&mut v, f(0x1100), 0x1500);
        w64(&mut v, f(0x1108), 0);
        let normal = PeView::parse(&v).unwrap();
        assert_eq!(normal.tables.impash_dlls().as_deref(), Some(dlls.as_str()));
        assert_eq!(normal.tables.impash_full().as_deref(), Some(full.as_str()));

        // 无导入 = None，不是"空串的 MD5"。
        let bare_bytes = synthetic_pe(true, 1, 0x4000);
        let bare = PeView::parse(&bare_bytes).unwrap();
        assert!(bare.tables.impash_dlls().is_none());
        assert!(bare.tables.impash_full().is_none());
    }

    #[test]
    fn parses_imports_with_names_ordinals_and_ilt_fallback() {
        let mut v = pe_with_dirs(&[(dir::IMPORT, 0x1000, 60), (dir::IAT, 0x1800, 0x40)]);
        let d = f(0x1000);
        put(&mut v, f(0x1400), b"kernel32.dll\0");
        put(&mut v, f(0x1420), b"msvcrt.dll\0");
        // hint(2)+name 结构
        w16(&mut v, f(0x1500), 0);
        put(&mut v, f(0x1502), b"VirtualAllocEx\0");
        w16(&mut v, f(0x1520), 7);
        put(&mut v, f(0x1522), b"WriteProcessMemory\0");
        // descriptor1：ILT 0x1100, Name 0x1400, IAT 0x1800
        w32(&mut v, d, 0x1100);
        w32(&mut v, d + 12, 0x1400);
        w32(&mut v, d + 16, 0x1800);
        // descriptor2：ILT 0x1120（序号 + 名字）, Name 0x1420, IAT 0x1820
        w32(&mut v, d + 20, 0x1120);
        w32(&mut v, d + 32, 0x1420);
        w32(&mut v, d + 36, 0x1820);
        // descriptor3：终止符（保持 0）
        // thunk 数组
        w64(&mut v, f(0x1100), 0x0000_0000_0000_1500);
        w64(&mut v, f(0x1108), 0);
        w64(&mut v, f(0x1120), 0x8000_0000_0000_002A); // 序号 42
        w64(&mut v, f(0x1128), 0x0000_0000_0000_1520);
        w64(&mut v, f(0x1130), 0);

        let pe = PeView::parse(&v).unwrap();
        let t = build(&pe);
        assert_eq!(t.imports.len(), 2, "{:?}", t.imports);
        assert_eq!(t.imports[0].dll_str(), "kernel32.dll");
        assert_eq!(t.imports[1].dll_str(), "msvcrt.dll");
        assert_eq!(t.imports[0].functions[0].display(), "VirtualAllocEx");
        assert_eq!(t.imports[0].functions[0].iat_rva, 0x1800);
        assert_eq!(t.imports[1].functions[0].display(), "#42");
        assert_eq!(t.imports[1].functions[1].display(), "WriteProcessMemory");
        assert!(!t.imports[0].bound);
        assert!(t.has_api("virtualallocex"));
        assert!(t.has_all_apis(&["VirtualAllocEx", "WriteProcessMemory"]));
        assert!(!t.has_all_apis(&["VirtualAllocEx", "NoSuchApi"]));
        assert!(t.has_dll("KERNEL32.DLL"));
        assert_eq!(t.api_count(), 3);
        assert_eq!(t.dll_count(), 2);
        assert!(!t.imports_truncated);
    }

    #[test]
    fn truncated_import_chain_is_reported_not_paniced() {
        let mut v = pe_with_dirs(&[(dir::IMPORT, 0x1000, 20)]);
        let d = f(0x1000);
        w32(&mut v, d, 0x1100);
        w32(&mut v, d + 12, 0x0FFF_FFF0); // name 指向镜像外
        w32(&mut v, d + 16, 0x1800);
        let pe = PeView::parse(&v).unwrap();
        let t = build(&pe);
        assert!(t.imports.is_empty());
        assert!(t.imports_truncated);
    }

    #[test]
    fn parses_codeview_debug_entry_guid_and_path() {
        let mut v = pe_with_dirs(&[(dir::DEBUG, 0x1000, 28)]);
        let d = f(0x1000);
        w32(&mut v, d + 12, 2); // CODEVIEW
        w32(&mut v, d + 16, 64); // SizeOfData
        w32(&mut v, d + 20, 0x1200); // AddressOfRawData
        let data = f(0x1200);
        put(&mut v, data, b"RSDS");
        for (i, b) in (1u8..=16).enumerate() {
            v[data + 4 + i] = b;
        }
        w32(&mut v, data + 20, 3);
        put(&mut v, data + 24, b"C:\\build\\kernel32.pdb\0");
        let pe = PeView::parse(&v).unwrap();
        let t = build(&pe);
        assert_eq!(t.debug.len(), 1, "{:?}", t.debug);
        assert!(t.debug[0].is_codeview());
        assert_eq!(
            t.debug[0].guid,
            Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
        );
        assert_eq!(t.debug[0].age, Some(3));
        assert!(t.debug[0].located_by_rva);
        assert_eq!(
            t.first_pdb_path().as_deref(),
            Some("C:\\build\\kernel32.pdb")
        );
    }

    #[test]
    fn debug_falls_back_to_file_pointer_when_rva_is_dead() {
        let mut v = pe_with_dirs(&[(dir::DEBUG, 0x1000, 28)]);
        let d = f(0x1000);
        w32(&mut v, d + 12, 2);
        w32(&mut v, d + 16, 64);
        w32(&mut v, d + 20, 0x9FFF_FFFF); // RVA 不可映射
        w32(&mut v, d + 24, 0x3000); // 文件指针可用
        put(&mut v, 0x3000, b"RSDS");
        v[0x3004..0x3014].copy_from_slice(&[9u8; 16]);
        w32(&mut v, 0x3014, 1);
        put(&mut v, 0x3018, b"x.pdb\0");
        let pe = PeView::parse(&v).unwrap();
        let t = build(&pe);
        assert_eq!(t.debug.len(), 1);
        assert!(!t.debug[0].located_by_rva);
        assert_eq!(t.first_pdb_path().as_deref(), Some("x.pdb"));
    }

    #[test]
    fn tls_converts_va_to_rva_and_counts_callbacks() {
        let base: u64 = 0x1400_0000;
        let mut v = pe_with_dirs(&[(dir::TLS, 0x1000, 40)]);
        let d = f(0x1000);
        w64(&mut v, d, base + 0x1400); // Start
        w64(&mut v, d + 8, base + 0x1500); // End
        w64(&mut v, d + 16, base + 0x1600); // Index
        w64(&mut v, d + 24, base + 0x1100); // Callbacks(VA) → RVA 0x1100
        w32(&mut v, d + 32, 7); // SizeOfZeroFill
        w64(&mut v, f(0x1100), 0x1800);
        w64(&mut v, f(0x1108), 0x1810);
        w64(&mut v, f(0x1110), 0);
        // 把 ImageBase 设成 base（PE32+ 的 ImageBase 在可选头偏移 24）
        let opt = 0x80 + 4 + 20;
        w64(&mut v, opt + 24, base);
        let pe = PeView::parse(&v).unwrap();
        let tls = build(&pe).tls.expect("TLS 应被解析");
        assert_eq!(tls.callback_count, 2);
        assert_eq!(tls.start_rva, 0x1400);
        assert_eq!(tls.index_rva, 0x1600);
        assert_eq!(tls.zero_fill, 7);
        assert!(!tls.callbacks_unmapped);
        assert!(!tls.callbacks_truncated);
    }

    #[test]
    fn tls_unmappable_callbacks_are_flagged_not_paniced() {
        let mut v = pe_with_dirs(&[(dir::TLS, 0x1000, 40)]);
        let d = f(0x1000);
        w64(&mut v, d + 24, 0x9FFF_FFF0); // 回调数组在镜像外
        let pe = PeView::parse(&v).unwrap();
        let tls = build(&pe).tls.unwrap();
        assert!(tls.callbacks_unmapped);
        assert_eq!(tls.callback_count, 0);
    }

    #[test]
    fn load_config_guard_flags_pe32plus() {
        let mut v = pe_with_dirs(&[(dir::LOAD_CONFIG, 0x1000, 0xC8)]);
        let d = f(0x1000);
        w32(&mut v, d, 0xC8);
        w64(&mut v, d + 136, 1234); // GuardCFFunctionCount
        w32(&mut v, d + 144, 0x0000_0500); // CF_INSTRUMENTED | FUNCTION_TABLE_PRESENT
        let pe = PeView::parse(&v).unwrap();
        let lc = build(&pe).load_config.unwrap();
        assert_eq!(lc.size, 0xC8);
        assert!(lc.guard_cf_enabled);
        assert!(!lc.guard_cfw_enabled);
        assert_eq!(lc.guard_cf_function_count, 1234);
        assert!(!lc.partial);
    }

    #[test]
    fn load_config_pe32_offsets_differ_from_pe32plus() {
        let mut v = synthetic_pe(false, 1, 0x4000);
        let table = 0x80 + 4 + 20 + 224;
        add_section(
            &mut v,
            table,
            0,
            b".rdata\0\0",
            0x1000,
            0x2000,
            PAYLOAD as u32,
            0x2000,
            section_flags::MEM_READ | section_flags::CNT_INITIALIZED_DATA,
        );
        // 目录写在可选头偏移 96（PE32）
        let at = 0x80 + 4 + 20 + 96 + dir::LOAD_CONFIG * 8;
        w32(&mut v, at, 0x1000);
        w32(&mut v, at + 4, 0x48);
        let d = PAYLOAD;
        w32(&mut v, d, 0x48); // Size（旧版加载配置）
        w32(&mut v, d + 44, 0xdead_beef); // ProcessHeapFlags @44
        w32(&mut v, d + 64, 0x1234); // SEHandlerTable @64（PE32）
        w32(&mut v, d + 68, 9); // SEHandlerCount @68
        let pe = PeView::parse(&v).unwrap();
        let lc = build(&pe).load_config.unwrap();
        assert_eq!(lc.process_heap_flags, 0xdead_beef);
        assert!(lc.uses_seh);
        // Size=0x48 时 GuardFlags 不可用 → 必须为 0，绝不能越界读
        assert_eq!(lc.guard_flags, 0);
        assert!(!lc.guard_cf_enabled);
    }

    #[test]
    fn dotnet_requires_bsjb_signature() {
        let mut v = pe_with_dirs(&[(dir::CLR, 0x1000, 72)]);
        let d = f(0x1000);
        w32(&mut v, d, 72);
        w16(&mut v, d + 4, 4);
        w16(&mut v, d + 6, 0);
        w32(&mut v, d + 8, 0x1400);
        w32(&mut v, d + 12, 0x200);
        w32(&mut v, d + 16, 0x0000_0003);
        put(&mut v, f(0x1400), b"BSJB");
        let pe = PeView::parse(&v).unwrap();
        let dn = build(&pe).dotnet.unwrap();
        assert!(dn.metadata_signature_ok);
        assert!(dn.is_il_only() && dn.is_32bit_required() && !dn.has_strong_name());

        let mut v2 = v.clone();
        put(&mut v2, f(0x1400), b"XXXX");
        let pe2 = PeView::parse(&v2).unwrap();
        assert!(!build(&pe2).dotnet.unwrap().metadata_signature_ok);
    }

    #[test]
    fn certificates_use_file_offset_and_detect_length_mismatch() {
        let mut v = pe_with_dirs(&[(dir::CERTIFICATE, 0x3000, 0x20)]);
        // 注意：证书目录的字段是文件偏移，不做 RVA 映射
        w32(&mut v, 0x3000, 0x20);
        w16(&mut v, 0x3004, 0x0200);
        w16(&mut v, 0x3006, 0x0002); // PKCS 签名数据
        let pe = PeView::parse(&v).unwrap();
        let t = build(&pe);
        assert_eq!(t.certs.len(), 1);
        assert!(t.certs[0].is_pkcs_signed_data());
        assert!(t.has_signer());
        assert!(!t.cert_dir_mismatch);

        // 声明长度超过文件 → mismatch，而不是 panic
        let mut v2 = pe_with_dirs(&[(dir::CERTIFICATE, 0x3000, 0x20)]);
        w32(&mut v2, 0x3000, 0x8000);
        let pe2 = PeView::parse(&v2).unwrap();
        let t2 = build(&pe2);
        assert!(t2.cert_dir_mismatch);
        assert!(t2.certs.is_empty());
    }

    #[test]
    fn exports_count_forwarded_entries() {
        let mut v = pe_with_dirs(&[(dir::EXPORT, 0x1000, 0x100)]);
        let d = f(0x1000);
        w32(&mut v, d + 12, 0x1320); // Name
        w32(&mut v, d + 16, 1); // Base（序号基）
        w32(&mut v, d + 20, 2); // NumberOfFunctions
        w32(&mut v, d + 24, 2); // NumberOfNames
        w32(&mut v, d + 28, 0x1240); // AddressOfFunctions
        w32(&mut v, d + 32, 0x1200); // AddressOfNames
        w32(&mut v, d + 36, 0x1220); // AddressOfNameOrdinals
        put(&mut v, f(0x1320), b"Target.dll\0");
        w32(&mut v, f(0x1200), 0x1300);
        w32(&mut v, f(0x1204), 0x1310);
        v[f(0x1220)] = 0;
        v[f(0x1222)] = 1;
        // 第 0 个函数 RVA 落在导出目录范围内 → 转发
        w32(&mut v, f(0x1240), 0x1050);
        w32(&mut v, f(0x1244), 0x1FF0);
        put(&mut v, f(0x1300), b"Foo\0");
        put(&mut v, f(0x1310), b"Bar\0");
        let pe = PeView::parse(&v).unwrap();
        let e = build(&pe).exports.expect("导出表应被解析");
        assert_eq!((e.number_of_names, e.number_of_functions), (2, 2));
        assert_eq!(e.forwarded, 1);
        assert_eq!(e.ordinal_base, 1);
        assert_eq!(
            e.name.map(|n| std::str::from_utf8(n).unwrap()),
            Some("Target.dll")
        );
        assert!(!e.partial);
    }

    #[test]
    fn hostile_counts_are_bounded_and_fast() {
        let mut v = pe_with_dirs(&[(dir::EXPORT, 0x1000, 40)]);
        let d = f(0x1000);
        w32(&mut v, d + 20, 0xFFFF_FFFF);
        w32(&mut v, d + 24, 0xFFFF_FFFF);
        w32(&mut v, d + 28, 0x1200);
        w32(&mut v, d + 32, 0x1200);
        w32(&mut v, d + 36, 0x1200);
        let pe = PeView::parse(&v).unwrap();
        let started = std::time::Instant::now();
        let t = build(&pe);
        assert_eq!(t.exports.unwrap().number_of_names, 0xFFFF_FFFF);
        assert!(started.elapsed().as_millis() < 400, "疑似无界循环");

        // 导入表 descriptor 计数字段无法预告 → 靠终止符与上限收住
        let mut v2 = pe_with_dirs(&[(dir::IMPORT, 0x1000, 0xFFFF_FFFF)]);
        for i in 0..(MAX_IMPORT_DESCRIPTORS + 2) {
            w32(&mut v2, f(0x1000) + i * 20 + 12, 0x1400);
            w32(&mut v2, f(0x1000) + i * 20 + 16, 0x1800);
        }
        put(&mut v2, f(0x1400), b"a.dll\0");
        let pe2 = PeView::parse(&v2).unwrap();
        let started = std::time::Instant::now();
        let t2 = build(&pe2);
        assert!(t2.imports.len() <= MAX_IMPORT_DESCRIPTORS);
        assert!(started.elapsed().as_millis() < 800, "descriptor 上限未生效");
    }

    // ————————————————— x64 异常目录 —————————————————

    /// 造一个 x64 镜像：`.text` RVA 0x1000 / 8KB / 可执行，`.pdata` RVA 0x3000 / 1KB。
    /// 目录 3 由调用方填，unwind 头从 RVA 0x3200（文件 0x2A00）开始放。
    fn pe_x64_pdata(n_entries: usize, machine: u16) -> Vec<u8> {
        let mut v = synthetic_pe(true, 2, 0x4000);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v,
            table,
            0,
            b".text\0\0\0",
            0x1000,
            0x2000,
            0x800,
            0x2000,
            crate::section_flags::CNT_CODE
                | crate::section_flags::MEM_EXECUTE
                | crate::section_flags::MEM_READ,
        );
        add_section(
            &mut v,
            table,
            1,
            b".pdata\0\0",
            0x3000,
            0x400,
            0x2800,
            0x400,
            crate::section_flags::CNT_INITIALIZED_DATA | crate::section_flags::MEM_READ,
        );
        // 目录 3 的地址与长度
        let dirs = 0x80 + 4 + 20 + 112;
        w32(
            &mut v,
            dirs + 3 * 8,
            if n_entries == 0 { 0 } else { 0x3000 },
        );
        w32(&mut v, dirs + 3 * 8 + 4, (n_entries * 12) as u32);
        // 机器类型可换：ARM64 / x86 走的是另外的口径
        v[0x80 + 4..0x80 + 6].copy_from_slice(&machine.to_le_bytes());
        v
    }

    /// .pdata 内 RVA → 文件偏移
    const fn g(rva: u32) -> usize {
        rva as usize - 0x3000 + 0x2800
    }

    #[test]
    fn parses_clean_x64_exception_table() {
        let mut v = pe_x64_pdata(2, crate::machine::AMD64);
        // 两条函数：覆盖整个 .text（0x1000..0x3000）
        w32(&mut v, g(0x3000), 0x1000);
        w32(&mut v, g(0x3000) + 4, 0x2000);
        w32(&mut v, g(0x3000) + 8, 0x3200);
        w32(&mut v, g(0x300C), 0x2000);
        w32(&mut v, g(0x300C) + 4, 0x3000);
        w32(&mut v, g(0x300C) + 8, 0x3204);
        // UNWIND_INFO 头：byte0 = version(低 3 位) | flags(高 5 位)
        v[g(0x3200)..g(0x3200) + 4].copy_from_slice(&[0x01, 0x10, 0x04, 0x00]);
        // flags = 3 → EHANDLER|UHANDLER（口径由 dumpbin 认定，见 tests/pdata_oracle.rs）
        v[g(0x3204)..g(0x3204) + 4].copy_from_slice(&[0x19, 0x20, 0x02, 0x00]);

        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.expect("x64 该有异常目录汇总");
        assert_eq!(x.shape, ExcShape::RuntimeFunctions);
        assert_eq!((x.declared, x.entries, x.truncated), (2, 2, false));
        assert_eq!((x.version1, x.version2, x.bad_version), (2, 0, 0));
        assert_eq!((x.ehandler, x.uhandler, x.chaininfo), (1, 1, 0));
        assert_eq!((x.max_prolog, x.max_codes), (0x20, 0x04));
        assert_eq!((x.unsorted, x.overlapping, x.unmappable), (0, 0, 0));
        assert_eq!(x.code_bytes, 0x2000);
        assert_eq!(x.covered_bytes, 0x2000, "两条函数就该覆盖全部可执行字节");
        assert_eq!(x.coverage_permille(), 1000);
        // 真实工具链的正常镜像不该出任何异常信号
        for code in [
            crate::SignalCode::ExceptionAbsentOnX64,
            crate::SignalCode::ExceptionUnsorted,
            crate::SignalCode::ExceptionUnmappable,
            crate::SignalCode::ExceptionBadVersion,
        ] {
            assert!(
                !pe.signals.iter().any(|s| s.code == code),
                "干净镜像出了异常信号 {}",
                code.as_str()
            );
        }
    }

    /// 条目数**只按目录声明的大小数**。
    ///
    /// 2026-10-22 由一件 2026 年的活体样本（MB `RemusStealer`，`.pdata` 声明 19968 字节 = 1664 条，
    /// 表尾后面紧跟的不是零）抓到：`tools/pe_oracle.py`（= 训练矩阵用的那份抽取器）当时是
    /// "从表起点一路走到全零条目或文件尾"，于是同一件文件训练侧数到 1679 条、产品侧数到 1664 条
    /// ⇒ **训练与服务口径分裂**。第三方读者 `pefile` 给的也是 1664。
    /// 这条测试把这个口径钉在产品侧：声明之外、表之后的字节不是这张表的条目，加载器不看它们。
    #[test]
    fn exception_count_stops_at_the_declared_size() {
        let mut v = pe_x64_pdata(2, crate::machine::AMD64);
        w32(&mut v, g(0x3000), 0x1000);
        w32(&mut v, g(0x3000) + 4, 0x2000);
        w32(&mut v, g(0x3000) + 8, 0x3200);
        w32(&mut v, g(0x300C), 0x2000);
        w32(&mut v, g(0x300C) + 4, 0x3000);
        w32(&mut v, g(0x300C) + 8, 0x3200);
        v[g(0x3200)..g(0x3200) + 4].copy_from_slice(&[0x01, 0x10, 0x04, 0x00]);
        // 声明之外的字节：**长得像**三条合法条目（升序、end>begin），而且不是零。
        // 旧的那份抽取器会把它们一并数进去。
        for i in 0..3usize {
            let o = g(0x3018) + i * 12;
            w32(&mut v, o, 0x3000 + i as u32 * 0x100);
            w32(&mut v, o + 4, 0x3080 + i as u32 * 0x100);
            w32(&mut v, o + 8, 0x3200);
        }
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.expect("x64 该有异常目录汇总");
        assert_eq!(
            (x.declared, x.entries, x.truncated),
            (2, 2, false),
            "目录声明 2 条，盘上后面还有能读的字节 ⇒ 读数必须是 2，不是\"读到哪儿算哪儿\""
        );
    }

    /// 表**中间**出现全零条目仍是一条：加载器按 size/12 走，不会在零条目处停下。
    /// 与上一条合起来，两个方向的"走到零就停"都被钉住。
    #[test]
    fn zero_entry_inside_the_table_is_still_an_entry() {
        let mut v = pe_x64_pdata(3, crate::machine::AMD64);
        w32(&mut v, g(0x3000), 0x1000);
        w32(&mut v, g(0x3000) + 4, 0x2000);
        w32(&mut v, g(0x3000) + 8, 0x3200);
        v[g(0x3200)..g(0x3200) + 4].copy_from_slice(&[0x01, 0x00, 0x04, 0x00]);
        // 第 2 条留全零（就是旧抽取器当作终止符的那种字节），第 3 条正常。
        w32(&mut v, g(0x3018), 0x2000);
        w32(&mut v, g(0x3018) + 4, 0x3000);
        w32(&mut v, g(0x3018) + 8, 0x3200);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.expect("x64 该有异常目录汇总");
        assert_eq!(
            (x.declared, x.entries, x.truncated),
            (3, 3, false),
            "零点不是终止符：声明 3 条就得数 3 条"
        );
    }

    /// 敌意表：非升序、互相覆盖、unwind 不可映射、版本号不在 {1,2}。
    /// 每条都要单独数出来，因为启发层是**分条**给信号的（合并成一条就没法写规则）。
    #[test]
    fn hostile_exception_table_is_counted_field_by_field() {
        let mut v = pe_x64_pdata(3, crate::machine::AMD64);
        let e = |i: usize| g(0x3000) + i * 12;
        w32(&mut v, e(0), 0x2000);
        w32(&mut v, e(0) + 4, 0x2400);
        w32(&mut v, e(0) + 8, 0x0009_9999); // 不可映射
        w32(&mut v, e(1), 0x1000);
        w32(&mut v, e(1) + 4, 0x3000);
        w32(&mut v, e(1) + 8, 0x3208);
        w32(&mut v, e(2), 0x1800);
        w32(&mut v, e(2) + 4, 0x1900);
        w32(&mut v, e(2) + 8, 0x320C);
        v[g(0x3208)..g(0x3208) + 4].copy_from_slice(&[0x03, 0x08, 0x01, 0x00]); // version 3
        v[g(0x320C)..g(0x320C) + 4].copy_from_slice(&[0x21, 0x04, 0x02, 0x00]); // v1 + CHAININFO

        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.unwrap();
        assert_eq!(
            (x.entries, x.version1, x.version2, x.bad_version),
            (3, 1, 0, 1)
        );
        assert_eq!(x.unmappable, 1);
        assert_eq!(x.chaininfo, 1);
        // 0x1000 ≤ 前一条 0x2000 → 1 次非升序；后两条都落进前一条的区间 → 2 次重叠
        assert_eq!((x.unsorted, x.overlapping), (1, 2));
        // 不可映射的那条仍然继续读表（fail-soft：部分事实比整表放弃有用）
        assert!(!x.truncated);
        for code in [
            crate::SignalCode::ExceptionUnsorted,
            crate::SignalCode::ExceptionUnmappable,
            crate::SignalCode::ExceptionBadVersion,
        ] {
            assert!(
                pe.signals.iter().any(|s| s.code == code),
                "敌意表没出信号 {}",
                code.as_str()
            );
        }
    }

    /// 有可执行代码却没有函数表：x64 上这是脱壳器/手工构造的形态。
    /// 但**纯资源 DLL 没有代码节也没有表，那是正常形态** —— 本机真实语料里 19 例如此，
    /// 所以这一条必须带"确有足量可执行字节"的前提，否则一上线就给系统组件发一片误报。
    #[test]
    fn missing_exception_directory_is_signalled_only_when_there_is_code() {
        let v = pe_x64_pdata(0, crate::machine::AMD64);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.expect("x64 即使没有表也要给出汇总");
        assert_eq!((x.entries, x.code_bytes), (0, 0x2000));
        assert!(pe
            .signals
            .iter()
            .any(|s| s.code == crate::SignalCode::ExceptionAbsentOnX64));

        // 同一张镜像把可执行属性去掉（等价于纯资源 DLL）→ 不出信号
        let mut v2 = pe_x64_pdata(0, crate::machine::AMD64);
        let table = 0x80 + 4 + 20 + 240;
        add_section(
            &mut v2,
            table,
            0,
            b".rsrc\0\0\0",
            0x1000,
            0x2000,
            0x800,
            0x2000,
            crate::section_flags::CNT_INITIALIZED_DATA | crate::section_flags::MEM_READ,
        );
        let pe2 = PeView::parse(&v2).unwrap();
        assert_eq!(pe2.tables.exceptions.unwrap().code_bytes, 0);
        assert!(!pe2
            .signals
            .iter()
            .any(|s| s.code == crate::SignalCode::ExceptionAbsentOnX64));
    }

    /// 同一目录索引在不同架构下是不同的东西：ARM64 是动态值表，x86 根本不使用它。
    /// 按 x64 切会把 kind 字段当 RVA —— 那正是"两侧各自自洽、合起来全错"的形态。
    #[test]
    fn exception_directory_shape_depends_on_machine() {
        let v = pe_x64_pdata(4, crate::machine::ARM64);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.unwrap();
        assert_eq!(x.shape, ExcShape::DynamicValueTable);
        assert_eq!(x.declared, 48 / 8);
        assert_eq!(x.entries, 0, "ARM64 的动态值表不展开成函数表");
        assert!(x.truncated, "没展开就要如实记账");
        assert!(
            !pe.signals
                .iter()
                .any(|s| s.code == crate::SignalCode::ExceptionAbsentOnX64),
            "ARM64 不该按 x64 的口径出信号"
        );

        let v = pe_x64_pdata(4, crate::machine::I386);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.unwrap();
        assert_eq!(x.shape, ExcShape::NotUsed);
        assert_eq!(x.declared, 0, "不认识的表不猜条目数");
    }

    /// 覆盖率作为**事实**必须算得准（进 CLI、将来进 L3 特征向量）。
    /// 但它现在不出信号：本机 x64 真实语料里 `actxprxy/acledit/acproxy` 这些合法件
    /// 低到 385–463/1000，与"补一张假表"的形态落在同一区间 —— 没有带标注的恶意样本
    /// （§19-Q8）时写阈值就是猜，所以这里只钉算法，不钉判决。
    #[test]
    fn coverage_is_computed_but_does_not_signal() {
        let mut v = pe_x64_pdata(1, crate::machine::AMD64);
        w32(&mut v, g(0x3000), 0x1000);
        w32(&mut v, g(0x3000) + 4, 0x1010);
        w32(&mut v, g(0x3000) + 8, 0x3200);
        v[g(0x3200)..g(0x3200) + 4].copy_from_slice(&[0x01, 0x04, 0x01, 0x00]);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.unwrap();
        assert_eq!(x.covered_bytes, 0x10);
        assert_eq!(x.code_bytes, 0x2000);
        // 16 / 8192 字节 → 1‰（整除，1.953 截成 1）
        assert_eq!(x.coverage_permille(), 1);
        // 表结构本身合法，所以一条信号都不该出
        assert!(!pe.signals.iter().any(|s| {
            matches!(
                s.code,
                crate::SignalCode::ExceptionUnsorted
                    | crate::SignalCode::ExceptionUnmappable
                    | crate::SignalCode::ExceptionBadVersion
                    | crate::SignalCode::ExceptionAbsentOnX64
            )
        }));
    }

    /// 覆盖率并集的算法：区间重叠、跨节、以及"表覆盖到非可执行字节"都不该进分子。
    #[test]
    fn coverage_union_ignores_non_executable_and_merged_ranges() {
        let mut v = pe_x64_pdata(3, crate::machine::AMD64);
        let e = |i: usize| g(0x3000) + i * 12;
        // 第一条覆盖 0x1000..0x1800，第二条完全被第一条包住，第三条在 .pdata 里（不可执行）
        let spans = [(0x1000u32, 0x1800u32), (0x1100, 0x1400), (0x3000, 0x3400)];
        for (i, (b, en)) in spans.iter().enumerate() {
            w32(&mut v, e(i), *b);
            w32(&mut v, e(i) + 4, *en);
            w32(&mut v, e(i) + 8, 0x3200);
        }
        v[g(0x3200)..g(0x3200) + 4].copy_from_slice(&[0x01, 0x08, 0x01, 0x00]);
        let pe = PeView::parse(&v).unwrap();
        let x = pe.tables.exceptions.unwrap();
        // 并集只有 0x800 字节，且第三条落在 .pdata（非可执行）不计入
        assert_eq!(x.covered_bytes, 0x800);
        // 只与"前一条的末尾"比：真实表本就升序，被包住的那条才算重叠，
        // 第三条起点在窗口之外不计。
        assert_eq!(x.overlapping, 1);
        assert_eq!(x.unsorted, 0);
    }
}
