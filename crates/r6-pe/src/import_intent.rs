//! **导入表意图特征（旁路结构化输出，不进判决链）**。
//!
//! 借鉴来源（逐机制，见 `docs/调研-导入表意图特征-开源实践-2026-11-16.md`）：
//! - Mandiant capa：能力 namespace、`import:`/`api:` 特征、规则 `examples` 回归语料；
//!   它把结果定位为 triage 摘要（"what it thinks the program can do"），不是 verdict。
//! - revtriage：去重 + **每能力上限** + 致命组合；「一个行为被 20 种写法命中，不该比
//!   做了 3 件不同的事更危险」。
//! - MalAPI / ATT&CK：按攻击者用途给 WinAPI 分族（Injection / Anti-Debugging / Internet …）。
//! - mraptor：`autoexec && (write || execute)` 的组合判据 —— **单个能力绝不置 suspicious**。
//! - EMBER / LIEF：feature versioning 把「序号导入归一写法」「delay 是否计入」钉进 schema。
//! - 本仓 `r6-cli::capability` §12.3.1 的翻车教训：通用宿主词（`winhttp` / `powershell` /
//!   `createobject` / `ws2_32`）必须 0 分，否则 22 个 System32 管理脚本会误报 4 个。
//!
//! ## 三条硬边界
//! 1. **本模块不写判决**。词表只是旁路分诊词表，与 `Cap::Context` 同纪律：
//!    不产生 `Strength`、不产生 `Contribution`、不进 `fuse()`、不改 `tier/score/verdict`。
//!    它回答「这件样本有哪些能力、值不值得人先看」，不回答「是不是恶意」。
//! 2. **I1 / §12.6 边界**：理想形态是内容通道下发可回滚的规则项。本轮把分族词表作为
//!    *带 schema 版本的纯数据* 内联在旁路模块里，等价于 `capability.rs` 的现状；
//!    它**没有**被接进 `collect_own`，因此不构成「二进制里埋判决关键字」。
//!    将来按 §12.6 下发时，替换 `RULES` 即可，判据层不动。
//! 3. **导入表缺席 ≠ 无能力**：`GetProcAddress` / API hashing / PEB walk 完全绕过静态导入。
//!    所以 `coverage.resolution_hidden` 与 `failure_is_not_clean` 是显式状态位，
//!    与 §4.1.1 的 `Coverage` 同构 —— 绝不把「看不见」写成「干净」。
//!
//! `triage_prior` 是分诊优先级（0..100），**不是恶意概率**。

use crate::tables::Tables;
use r6_types::json::JsonValue as J;

pub const SCHEMA: &str = "r6-import-intent/1";

/// 9 个计分族 + 2 个 0 分上下文族。顺序即输出顺序（BTreeMap 保证确定性）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    ProcInject,
    CredentialAccess,
    DownloadC2,
    DynamicExec,
    Persistence,
    AntiAnalysis,
    CryptoImpact,
    DiscoveryEnum,
    SpyingCapture,
    /// 0 分上下文：平台原生宿主词，不参与计分与组合。
    GenericHost,
    /// 0 分旁路状态：覆盖度/结构事实。
    Structure,
}

impl Family {
    pub fn tag(self) -> &'static str {
        match self {
            Family::ProcInject => "proc-inject",
            Family::CredentialAccess => "credential-access",
            Family::DownloadC2 => "download-c2",
            Family::DynamicExec => "dynamic-exec",
            Family::Persistence => "persistence",
            Family::AntiAnalysis => "anti-analysis",
            Family::CryptoImpact => "crypto-impact",
            Family::DiscoveryEnum => "discovery-enum",
            Family::SpyingCapture => "spying-capture",
            Family::GenericHost => "generic-host",
            Family::Structure => "structure",
        }
    }
    /// 每族上限：`min(distinct_rules × weight, ceiling)`。触顶要显式说明原始信号更强。
    pub fn ceiling(self) -> u16 {
        match self {
            Family::ProcInject => 18,
            Family::CredentialAccess => 18,
            Family::DownloadC2 => 14,
            Family::DynamicExec => 12,
            Family::Persistence => 14,
            Family::AntiAnalysis => 10,
            Family::CryptoImpact => 14,
            Family::DiscoveryEnum => 6,
            Family::SpyingCapture => 6,
            Family::GenericHost | Family::Structure => 0,
        }
    }
    pub fn weight(self) -> u16 {
        match self {
            Family::ProcInject => 9,
            Family::CredentialAccess => 9,
            Family::DownloadC2 => 7,
            Family::DynamicExec => 6,
            Family::Persistence => 7,
            Family::AntiAnalysis => 5,
            Family::CryptoImpact => 7,
            Family::DiscoveryEnum => 3,
            Family::SpyingCapture => 3,
            Family::GenericHost | Family::Structure => 0,
        }
    }
    fn scores(self) -> bool { self.ceiling() > 0 }
}

/// 一条可下发的能力规则项。`dll_hint` 只作解释，**不**作为匹配条件
/// （按 DLL 名精确匹配会把 API Set 契约名误判成未知 DLL，见调研 §1.6）。
pub struct Rule {
    pub id: &'static str,
    pub family: Family,
    pub api: &'static str,
    pub dll_hint: &'static str,
    /// Sigma 式 `falsepositives` 文字；每条规则都必须写明合法命中来源。
    pub falsepositives: &'static str,
}

/// 词表内联在旁路层；口径由 `SCHEMA` 钉死：函数名小写精确匹配，
/// **自动展开 `A`/`W` 变体**（`CreateServiceW` 与 `CreateService` 都算同一条规则）。
/// 按序号导入记为 `#N`，不参与名字匹配、也不因「反查不到名字」计分。
pub static RULES: &[Rule] = &[
    // proc-inject
    Rule { id: "inj.virtualallocex", family: Family::ProcInject, api: "virtualallocex", dll_hint: "kernel32", falsepositives: "调试器、EDR、游戏启动器会合法导入" },
    Rule { id: "inj.writeprocessmemory", family: Family::ProcInject, api: "writeprocessmemory", dll_hint: "kernel32", falsepositives: "调试器、MinGW CRT 启动代码、安全软件" },
    Rule { id: "inj.createremotethread", family: Family::ProcInject, api: "createremotethread", dll_hint: "kernel32", falsepositives: "合法进程管理工具" },
    Rule { id: "inj.ntallocatevirtualmemory", family: Family::ProcInject, api: "ntallocatevirtualmemory", dll_hint: "ntdll", falsepositives: "内存池/运行时" },
    Rule { id: "inj.ntwritevirtualmemory", family: Family::ProcInject, api: "ntwritevirtualmemory", dll_hint: "ntdll", falsepositives: "内存池/运行时" },
    Rule { id: "inj.queueuserapc", family: Family::ProcInject, api: "queueuserapc", dll_hint: "kernel32", falsepositives: "异步 I/O 框架" },
    Rule { id: "inj.setthreadcontext", family: Family::ProcInject, api: "setthreadcontext", dll_hint: "kernel32", falsepositives: "调试器" },
    // credential-access
    Rule { id: "cred.minidumpwritedump", family: Family::CredentialAccess, api: "minidumpwritedump", dll_hint: "dbghelp", falsepositives: "崩溃转储工具、遥测" },
    Rule { id: "cred.lsaenumeratelogonsessions", family: Family::CredentialAccess, api: "lsaenumeratelogonsessions", dll_hint: "secur32", falsepositives: "系统认证组件" },
    Rule { id: "cred.credenumerate", family: Family::CredentialAccess, api: "credenumerate", dll_hint: "advapi32", falsepositives: "凭据管理器 UI" },
    Rule { id: "cred.cryptunprotectdata", family: Family::CredentialAccess, api: "cryptunprotectdata", dll_hint: "crypt32", falsepositives: "浏览器/应用读取自身加密配置" },
    // download-c2（通用 winhttp/wininet/ws2_32 DLL 名一律不计分）
    Rule { id: "net.urldownloadtofile", family: Family::DownloadC2, api: "urldownloadtofile", dll_hint: "urlmon", falsepositives: "安装器/自动更新" },
    Rule { id: "net.internetopenurl", family: Family::DownloadC2, api: "internetopenurl", dll_hint: "wininet", falsepositives: "自动更新、遥测" },
    Rule { id: "net.httpsendrequest", family: Family::DownloadC2, api: "httpsendrequest", dll_hint: "wininet", falsepositives: "自动更新、遥测" },
    Rule { id: "net.winhttpsendrequest", family: Family::DownloadC2, api: "winhttpsendrequest", dll_hint: "winhttp", falsepositives: "自动更新、遥测" },
    Rule { id: "net.wsaconnect", family: Family::DownloadC2, api: "wsaconnect", dll_hint: "ws2_32", falsepositives: "任何网络客户端" },
    // dynamic-exec
    Rule { id: "exec.createprocess", family: Family::DynamicExec, api: "createprocess", dll_hint: "kernel32", falsepositives: "安装器、启动器、构建工具" },
    Rule { id: "exec.shellexecute", family: Family::DynamicExec, api: "shellexecute", dll_hint: "shell32", falsepositives: "安装器、帮助链接" },
    Rule { id: "exec.winexec", family: Family::DynamicExec, api: "winexec", dll_hint: "kernel32", falsepositives: "老旧安装器" },
    Rule { id: "exec.createprocessasuser", family: Family::DynamicExec, api: "createprocessasuser", dll_hint: "advapi32", falsepositives: "服务/会话管理" },
    // persistence
    Rule { id: "pers.regsetvalueex", family: Family::Persistence, api: "regsetvalueex", dll_hint: "advapi32", falsepositives: "几乎所有安装器与配置工具" },
    Rule { id: "pers.createservice", family: Family::Persistence, api: "createservice", dll_hint: "advapi32", falsepositives: "服务安装程序" },
    Rule { id: "pers.startservice", family: Family::Persistence, api: "startservice", dll_hint: "advapi32", falsepositives: "服务管理控制台" },
    Rule { id: "pers.changeserviceconfig", family: Family::Persistence, api: "changeserviceconfig", dll_hint: "advapi32", falsepositives: "服务管理控制台" },
    // anti-analysis
    Rule { id: "anti.isdebuggerpresent", family: Family::AntiAnalysis, api: "isdebuggerpresent", dll_hint: "kernel32", falsepositives: "带调试分支的合法程序" },
    Rule { id: "anti.checkremotedebuggerpresent", family: Family::AntiAnalysis, api: "checkremotedebuggerpresent", dll_hint: "kernel32", falsepositives: "许可/完整性自检" },
    Rule { id: "anti.ntqueryinformationprocess", family: Family::AntiAnalysis, api: "ntqueryinformationprocess", dll_hint: "ntdll", falsepositives: "系统信息工具" },
    Rule { id: "anti.outputdebugstring", family: Family::AntiAnalysis, api: "outputdebugstring", dll_hint: "kernel32", falsepositives: "日志/诊断" },
    // crypto-impact
    Rule { id: "cry.cryptencrypt", family: Family::CryptoImpact, api: "cryptencrypt", dll_hint: "advapi32", falsepositives: "合法加密通信/文件保护" },
    Rule { id: "cry.cryptdecrypt", family: Family::CryptoImpact, api: "cryptdecrypt", dll_hint: "advapi32", falsepositives: "合法解密/自校验。勒索软件解密测试文件时也走这条" },
    Rule { id: "cry.cryptacquirecontext", family: Family::CryptoImpact, api: "cryptacquirecontext", dll_hint: "advapi32", falsepositives: "合法加密" },
    Rule { id: "cry.cryptgenkey", family: Family::CryptoImpact, api: "cryptgenkey", dll_hint: "advapi32", falsepositives: "合法密钥生成" },
    Rule { id: "cry.cryptprotectdata", family: Family::CryptoImpact, api: "cryptprotectdata", dll_hint: "crypt32", falsepositives: "DPAPI 保护用户数据" },
    // discovery-enum（合法系统 PE 高频命中，权重压低）
    Rule { id: "dis.createtoolhelp32snapshot", family: Family::DiscoveryEnum, api: "createtoolhelp32snapshot", dll_hint: "kernel32", falsepositives: "任务管理器、进程监控" },
    Rule { id: "dis.process32first", family: Family::DiscoveryEnum, api: "process32first", dll_hint: "kernel32", falsepositives: "任务管理器" },
    Rule { id: "dis.enumprocesses", family: Family::DiscoveryEnum, api: "enumprocesses", dll_hint: "psapi", falsepositives: "系统监控" },
    Rule { id: "dis.getsysteminfo", family: Family::DiscoveryEnum, api: "getsysteminfo", dll_hint: "kernel32", falsepositives: "几乎所有程序" },
    // 驱动器枚举 + 目录增删：勒索软件的"清扫盘符 → 遍历 → 删原文件"三连。
    // 良性软件里 `getlogicaldrives` 多见于资源管理器/备份工具，单独出现不算数（族内还需 ≥2 条才计分）。
    Rule { id: "dis.getlogicaldrives", family: Family::DiscoveryEnum, api: "getlogicaldrives", dll_hint: "kernel32", falsepositives: "资源管理器、磁盘工具、备份软件" },
    Rule { id: "dis.createdirectory", family: Family::DiscoveryEnum, api: "createdirectory", dll_hint: "kernel32", falsepositives: "安装器、解压工具" },
    Rule { id: "dis.removedirectory", family: Family::DiscoveryEnum, api: "removedirectory", dll_hint: "kernel32", falsepositives: "清理工具、卸载器" },
    // 文件枚举：勒索软件"遍历→加密→删原件"的第一步。此前规则表里**一条都没有**，
    // 导致 Round3 样本明明带着完整勒索链，prior 却只有 19（差 1 分没过阈值）。
    Rule { id: "dis.findfirstfile", family: Family::DiscoveryEnum, api: "findfirstfile", dll_hint: "kernel32", falsepositives: "任何文件浏览器/备份工具" },
    Rule { id: "dis.findnextfile", family: Family::DiscoveryEnum, api: "findnextfile", dll_hint: "kernel32", falsepositives: "任何文件浏览器/备份工具" },
    // spying-capture
    Rule { id: "spy.setwindowshookex", family: Family::SpyingCapture, api: "setwindowshookex", dll_hint: "user32", falsepositives: "输入法、无障碍、全局快捷键" },
    Rule { id: "spy.getasynckeystate", family: Family::SpyingCapture, api: "getasynckeystate", dll_hint: "user32", falsepositives: "游戏、热键工具" },
    Rule { id: "spy.bitblt", family: Family::SpyingCapture, api: "bitblt", dll_hint: "gdi32", falsepositives: "截图/图形软件" },
    Rule { id: "spy.printwindow", family: Family::SpyingCapture, api: "printwindow", dll_hint: "user32", falsepositives: "截图、远程协助" },
];

/// **只有这些规则参与计分与致命组合**（学朋友 `SevenEngine._SENSITIVE_APIS` 的
/// 「正规软件极少直接导入，命中即高价值信号」取舍）。
///
/// 2026-11-16 实机负控逼出来的收紧：现代 Windows 系统 PE 通过 `api-ms-win-core-*`
/// 契约 DLL 导入几乎所有 Win32 API（实测 kernel32.dll 的导入表里就有
/// `VirtualAllocEx` / `WriteProcessMemory` / `SetThreadContext` / `QueueUserAPC`），
/// notepad.exe 也导入 `CreateProcessW` / `IsDebuggerPresent` / `OutputDebugStringW`。
/// 第一版把这些平台原生能力计入计分族，结果 5 件系统 PE 里 3 件被分到
/// suspicious / likely-malicious（kernel32.dll prior=68）。
/// 因此：其余规则全部降级为**0 分可解释上下文**，与 `Cap::Context` 同纪律。
/// 诚实标注 trade-off：为 0 良性误报，分诊强度显著下降；不把通用 API 加回来刷分。
const HIGH_SIGNAL_RULES: &[&str] = &[
    "inj.createremotethread", "inj.queueuserapc", "inj.setthreadcontext",
    "cred.minidumpwritedump", "cred.credenumerate", "cred.lsaenumeratelogonsessions",
    "net.urldownloadtofile", "spy.setwindowshookex", "cry.cryptencrypt",
    // 2026-11-17 红队 Round2 补：`cryptdecrypt` 与 `removedirectory` 是"加密你自己
    // 的文件"这件事不可分割的另一半 —— 勒索软件先加密、再删原件，解密调用常用于
    // 自校验/解密测试文件。单独出现都无害，但和 `cryptencrypt` + 目录枚举同时出现，
    // 就是 `LETHAL_PAIRS` 里"先枚举再加密"那条组合真正能触发的前提。
    "cry.cryptdecrypt", "dis.removedirectory",
    "exec.winexec", "pers.changeserviceconfig",
];

/// 通用宿主词：0 分、不参与组合、不参与致命组合。
const GENERIC_DLLS: &[&str] = &[
    "kernel32", "user32", "advapi32", "msvcrt", "ntdll", "winhttp", "wininet",
    "ws2_32", "mscoree", "ole32", "oleaut32", "shell32", "gdi32", "ucrtbase",
    "vcruntime140", "msvcp140", "comctl32", "shlwapi", "crypt32", "psapi",
];

/// 6 组致命组合，全部要求**两个不同计分族**同时命中。
const LETHAL_PAIRS: &[(Family, Family, &str, u16)] = &[
    (Family::DownloadC2, Family::DynamicExec, "下载并运行", 10),
    (Family::ProcInject, Family::AntiAnalysis, "注入且抗检查", 10),
    (Family::Persistence, Family::DownloadC2, "落地并回连", 9),
    (Family::CredentialAccess, Family::DownloadC2, "读秘密且有外送通道", 12),
    (Family::CryptoImpact, Family::DiscoveryEnum, "先枚举再加密", 9),
    (Family::DynamicExec, Family::AntiAnalysis, "执行且抗检查", 8),
];

/// 归一化的导入条目（`analyze_names` 的输入，测试可直接构造）。
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    pub dll: &'a [u8],
    /// `None` 表示按序号导入（记为 `#N`，不参与名字匹配）。
    pub funcs: Vec<Option<&'a [u8]>>,
    pub delayed: bool,
    pub bound: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyHit {
    pub family: Family,
    /// 全部命中的规则数（可解释的能力清单，含 0 分上下文规则）。
    pub distinct_rules: u16,
    /// 其中参与计分的高信号规则数。0 ⇒ 该族只是上下文，不足以升级。
    pub scoring_rules: u16,
    pub capped: bool,
    pub combo: bool,
    pub rules: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentReport {
    pub schema: &'static str,
    pub families: Vec<FamilyHit>,
    /// 命中但为 0 分上下文的规则（平台原生能力 / API Set 转发），只作可解释清单。
    pub context_rules: Vec<&'static str>,
    pub lethal_pairs: Vec<(&'static str, u16)>,
    pub generic_hosts: Vec<String>,
    pub structure: Structure,
    pub coverage: Coverage,
    /// 0..100 分诊优先级，**不是概率，**不写回判决。
    pub triage_prior: u16,
    pub band: &'static str,
    pub reasons: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Structure {
    pub dll_count: usize,
    pub api_count: usize,
    pub ordinal_count: usize,
    pub delay_dll_count: usize,
    pub delay_func_count: usize,
    pub bound_count: usize,
    pub truncated_count: usize,
    pub api_set_contract_count: usize,
    pub ordinal_ratio_permille: u16,
    pub api_set_ratio_permille: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    /// 出现动态解析原语 ⇒ 静态导入表看不到运行时解析的 API。
    pub resolution_hidden: bool,
    pub imports_truncated: bool,
    /// 「失败 ≠ 清洁」永远为真，写进输出让下游不能把看不见当干净。
    pub failure_is_not_clean: bool,
    /// 无导入但有代码 ⇒ 加壳/动态解析形态，只作覆盖度，不计分。
    pub import_absent: bool,
}

fn norm_dll(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let base = s.rsplit(['\\', '/']).next().unwrap_or(&s);
    base.strip_suffix(".dll").unwrap_or(base).to_string()
}

fn norm_api(raw: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(raw);
    let t = s.trim();
    if t.is_empty() { return None; }
    Some(t.to_ascii_lowercase())
}

fn rule_matches(api: &str, needle: &str) -> bool {
    if api == needle { return true; }
    // 自动展开 A/W 变体（口径由 SCHEMA 钉住）
    api.len() == needle.len() + 1
        && (api.as_bytes()[api.len() - 1] == b'a' || api.as_bytes()[api.len() - 1] == b'w')
        && api.starts_with(needle)
}

/// 核心分析。输入是与 `Tables` 解耦的归一化条目，便于用合成 fixture 做良性负控。
pub fn analyze_names(entries: &[Entry<'_>], imports_truncated: bool, has_code_section: bool) -> IntentReport {
    let mut hits: std::collections::BTreeMap<Family, Vec<&'static str>> = std::collections::BTreeMap::new();
    // 只有高信号、且不是经 API Set 契约 DLL 转发的命中才参与计分。
    let mut scoring_hits: std::collections::BTreeMap<Family, Vec<&'static str>> = std::collections::BTreeMap::new();
    let mut generic: Vec<String> = Vec::new();
    let mut st = Structure::default();
    let mut cov = Coverage { failure_is_not_clean: true, imports_truncated, ..Default::default() };
    let mut resolution_primitives = false;

    for e in entries {
        let dll = norm_dll(e.dll);
        st.dll_count += 1;
        st.api_count += e.funcs.len();
        if e.delayed {
            st.delay_dll_count += 1;
            st.delay_func_count += e.funcs.len();
        }
        if e.bound { st.bound_count += 1; }
        if e.truncated { st.truncated_count += 1; }
        let is_api_set = dll.starts_with("api-ms-win") || dll.starts_with("ext-ms-win");
        if is_api_set { st.api_set_contract_count += 1; }
        if GENERIC_DLLS.contains(&dll.as_str()) || is_api_set {
            if !generic.contains(&dll) { generic.push(dll.clone()); }
        }
        for func in &e.funcs {
            let Some(api) = func.and_then(norm_api) else {
                st.ordinal_count += 1;
                continue;
            };
            if api.starts_with('#') { st.ordinal_count += 1; continue; }
            if api == "getprocaddress" || api == "loadlibrarya" || api == "loadlibraryw"
                || api == "loadlibraryexa" || api == "loadlibraryexw" || api == "ldrgetprocedureaddress" {
                resolution_primitives = true;
            }
            for r in RULES {
                if rule_matches(&api, r.api) {
                    let list = hits.entry(r.family).or_default();
                    // 去重：同一规则在 imports/delay_imports、重复 descriptor、
                    // A/W 变体里命中都只算一次。
                    if !list.contains(&r.id) { list.push(r.id); }
                    // 平台转发契约（api-ms-win-* / ext-ms-win-*）里的 API 是系统
                    // 实现细节，不代表本程序的意图；只记进能力清单，不计分。
                    if !is_api_set && HIGH_SIGNAL_RULES.contains(&r.id) {
                        let s = scoring_hits.entry(r.family).or_default();
                        if !s.contains(&r.id) { s.push(r.id); }
                    }
                }
            }
        }
    }
    let total_funcs = st.api_count.max(1);
    st.ordinal_ratio_permille = ((st.ordinal_count * 1000) / total_funcs).min(1000) as u16;
    st.api_set_ratio_permille = ((st.api_set_contract_count * 1000) / st.dll_count.max(1)).min(1000) as u16;
    cov.resolution_hidden = resolution_primitives;
    cov.import_absent = st.api_count == 0 && has_code_section;

    // 通用宿主族：0 分、只作可解释上下文。
    if !generic.is_empty() {
        hits.entry(Family::GenericHost).or_default();
    }
    // 结构族同理：0 分。
    hits.entry(Family::Structure).or_default();

    let mut total: u16 = 0;
    let mut families = Vec::new();
    let mut scoring_families = std::collections::BTreeSet::new();
    let mut reasons: Vec<&'static str> = Vec::new();

    let mut context_rules: Vec<&'static str> = Vec::new();
    for (fam, rules) in &hits {
        let scored: Vec<&'static str> = scoring_hits.get(fam).cloned().unwrap_or_default();
        for r in rules {
            if !scored.contains(r) && !context_rules.contains(r) { context_rules.push(*r); }
        }
        if !fam.scores() {
            families.push(FamilyHit {
                family: *fam, distinct_rules: rules.len() as u16,
                scoring_rules: 0, capped: false, combo: false, rules: Vec::new(),
            });
            continue;
        }
        let n_score = scored.len() as u16;
        if n_score > 0 { scoring_families.insert(*fam); }
        let raw = n_score.saturating_mul(fam.weight());
        let capped = raw > fam.ceiling();
        let sum = raw.min(fam.ceiling());
        total = total.saturating_add(sum);
        if capped { reasons.push("某族触顶：原始信号比输出更强，上限是刻意的"); }
        // 族内共现（has_all_apis 式）：注入三元组，仍按全部命中判定，只作可解释标记。
        let combo = *fam == Family::ProcInject
            && ["inj.virtualallocex", "inj.writeprocessmemory", "inj.createremotethread"]
                .iter().all(|r| rules.contains(r));
        families.push(FamilyHit {
            family: *fam, distinct_rules: rules.len() as u16,
            scoring_rules: n_score, capped, combo, rules: rules.clone(),
        });
    }

    let mut lethal: Vec<(&'static str, u16)> = Vec::new();
    for &(a, b, why, bonus) in LETHAL_PAIRS {
        if scoring_families.contains(&a) && scoring_families.contains(&b) {
            lethal.push((why, bonus));
            total = total.saturating_add(bonus);
        }
    }

    // 门槛：≥2 个不同计分族，或至少一组致命组合，才允许离开 benign 带。
    // 单个可疑 API（甚至单族三元组）绝不定罪 —— mraptor / §12.3.1。
    let may_escalate = scoring_families.len() >= 2 || !lethal.is_empty();
    if !may_escalate {
        if total > 9 { reasons.push("单族命中不足以升级：分诊上限压到 9"); }
        total = total.min(9);
    } else {
        reasons.push("≥2 个不同能力族或出现致命组合，建议人先看");
    }
    let prior = total.min(100);
    let band = if prior <= 9 { "benign-triage" }
        else if prior <= 29 { "notice-triage" }
        else if prior <= 59 { "suspicious-triage" }
        else { "likely-malicious-triage" };

    if !context_rules.is_empty() {
        reasons.push("平台原生/API-Set 转发的 API 已降级为 0 分上下文，不参与分诊升级");
    }
    IntentReport {
        schema: SCHEMA, families, context_rules, lethal_pairs: lethal,
        generic_hosts: generic, structure: st, coverage: cov,
        triage_prior: prior, band, reasons,
    }
}

/// 生产入口：从解析好的 `Tables` 构造条目。`delay_imports` 与 `imports` 完全等价计入，
/// 否则「全走 delay load」就是免费的锚点逃逸。
pub fn analyze(tables: &Tables<'_>, has_code_section: bool) -> IntentReport {
    let mut entries: Vec<Entry<'_>> = Vec::new();
    for i in tables.imports.iter().chain(tables.delay_imports.iter()) {
        entries.push(Entry {
            dll: i.dll,
            funcs: i.functions.iter().map(|f| f.name).collect(),
            delayed: i.delayed,
            bound: i.bound,
            truncated: i.truncated,
        });
    }
    analyze_names(&entries, tables.imports_truncated, has_code_section)
}

/// 旁路 JSON。字段顺序固定，同输入同输出（可复现契约）。
pub fn to_json(r: &IntentReport) -> J {
    let fam: Vec<J> = r.families.iter().map(|h| J::obj(vec![
        ("family", J::str(h.family.tag())),
        ("distinct_rules", J::int(i64::from(h.distinct_rules))),
        ("scoring_rules", J::int(i64::from(h.scoring_rules))),
        ("capped", J::Bool(h.capped)),
        ("combo", J::Bool(h.combo)),
        ("rules", J::Array(h.rules.iter().map(|s| J::str(*s)).collect())),
    ])).collect();
    let lethal: Vec<J> = r.lethal_pairs.iter().map(|(why, bonus)| J::obj(vec![
        ("why", J::str(*why)), ("bonus", J::int(i64::from(*bonus))),
    ])).collect();
    let st = &r.structure;
    J::obj(vec![
        ("schema", J::str(r.schema)),
        ("triage_prior", J::int(i64::from(r.triage_prior))),
        ("band", J::str(r.band)),
        ("boundary", J::str("旁路分诊：不写回 Fused，不改 tier/score/verdict，不调阈值")),
        ("families", J::Array(fam)),
        ("context_rules", J::Array(r.context_rules.iter().map(|s| J::str(*s)).collect())),
        ("lethal_pairs", J::Array(lethal)),
        ("generic_hosts", J::Array(r.generic_hosts.iter().map(|s| J::str(s.as_str())).collect())),
        ("structure", J::obj(vec![
            ("dll_count", J::int(st.dll_count as i64)),
            ("api_count", J::int(st.api_count as i64)),
            ("ordinal_count", J::int(st.ordinal_count as i64)),
            ("delay_dll_count", J::int(st.delay_dll_count as i64)),
            ("delay_func_count", J::int(st.delay_func_count as i64)),
            ("bound_count", J::int(st.bound_count as i64)),
            ("truncated_count", J::int(st.truncated_count as i64)),
            ("api_set_contract_count", J::int(st.api_set_contract_count as i64)),
            ("ordinal_ratio_permille", J::int(i64::from(st.ordinal_ratio_permille))),
            ("api_set_ratio_permille", J::int(i64::from(st.api_set_ratio_permille))),
        ])),
        ("coverage", J::obj(vec![
            ("resolution_hidden", J::Bool(r.coverage.resolution_hidden)),
            ("imports_truncated", J::Bool(r.coverage.imports_truncated)),
            ("failure_is_not_clean", J::Bool(r.coverage.failure_is_not_clean)),
            ("import_absent", J::Bool(r.coverage.import_absent)),
        ])),
        ("reasons", J::Array(r.reasons.iter().map(|s| J::str(*s)).collect())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e<'a>(dll: &'a [u8], funcs: &[&'a [u8]]) -> Entry<'a> {
        Entry { dll, funcs: funcs.iter().map(|x| Some(*x)).collect(),
                delayed: false, bound: false, truncated: false }
    }

    #[test]
    fn no_imports_is_benign_and_reports_coverage() {
        let r = analyze_names(&[], false, true);
        assert_eq!(r.triage_prior, 0);
        assert_eq!(r.band, "benign-triage");
        assert!(r.coverage.failure_is_not_clean);
        assert!(r.coverage.import_absent, "无导入但有代码节必须显式记为覆盖缺口");
    }

    #[test]
    fn a_single_family_never_leaves_benign_band() {
        // 注入三元组全命中（族内 combo=true），仍只有一个计分族 ⇒ 不得升级。
        let r = analyze_names(&[e(b"KERNEL32.DLL", &[
            b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"])], false, true);
        let inj = r.families.iter().find(|h| h.family == Family::ProcInject).unwrap();
        assert_eq!(inj.distinct_rules, 3);
        assert!(inj.combo);
        assert!(r.lethal_pairs.is_empty());
        assert_eq!(r.band, "benign-triage", "单族绝不能定罪");
        assert!(r.triage_prior <= 9);
    }

    #[test]
    fn two_high_signal_families_escalate() {
        // 两个不同族都命中「正规软件极少直接导入」的原语，才允许离开 benign 带。
        let r = analyze_names(&[e(b"kernel32.dll", &[
            b"CreateRemoteThread", b"MiniDumpWriteDump"])], false, true);
        let n = r.families.iter().filter(|h| h.scoring_rules > 0).count();
        assert!(n >= 2, "高信号计分族应有 2 个，实际 {n}");
        assert!(r.triage_prior > 9);
        assert_ne!(r.band, "benign-triage");
    }

    #[test]
    fn platform_native_apis_never_escalate() {
        // 实机负控（notepad.exe / kernel32.dll）命中的就是这些平台原生 API。
        // 它们只能进 0 分上下文，绝不能把分诊推离 benign 带。
        let r = analyze_names(&[e(b"kernel32.dll", &[
            b"VirtualAllocEx", b"WriteProcessMemory", b"CreateProcessW",
            b"IsDebuggerPresent", b"OutputDebugStringW", b"GetSystemInfo",
            b"RegSetValueExW"])], false, true);
        assert!(r.context_rules.len() >= 5, "应作为可解释上下文保留");
        assert_eq!(r.families.iter().filter(|h| h.scoring_rules > 0).count(), 0);
        assert_eq!(r.band, "benign-triage");
        assert!(r.triage_prior <= 9);
    }

    #[test]
    fn api_set_contract_imports_are_context_not_evidence() {
        // 现代系统 PE 通过 api-ms-win-* 转发契约导入几乎所有 Win32 API。
        // 实测 kernel32.dll 的 api-ms-win-core-memory-l1-1-0.dll 里就有
        // VirtualAllocEx / WriteProcessMemory；这些是系统实现细节，不是本程序意图。
        let r = analyze_names(&[e(b"api-ms-win-core-memory-l1-1-0.dll", &[
            b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
            b"QueueUserAPC"])], false, true);
        assert_eq!(r.families.iter().filter(|h| h.scoring_rules > 0).count(), 0);
        assert_eq!(r.band, "benign-triage");
        assert!(r.context_rules.len() >= 3);
        assert_eq!(r.structure.api_set_contract_count, 1);
    }

    #[test]
    fn generic_host_words_score_zero() {
        let r = analyze_names(&[e(b"winhttp.dll", &[b"WinHttpOpen"]),
                                e(b"api-ms-win-core-file-l1-1-0.dll", &[b"CreateFileW"])], false, true);
        assert_eq!(r.triage_prior, 0);
        assert_eq!(r.band, "benign-triage");
        assert!(r.generic_hosts.iter().any(|s| s == "winhttp"));
        assert_eq!(r.structure.api_set_contract_count, 1);
    }

    #[test]
    fn rules_are_deduplicated_across_dlls_and_delay_table() {
        let a = e(b"a.dll", &[b"VirtualAllocEx", b"virtualallocex"]);
        let b = e(b"b.dll", &[b"VirtualAllocEx"]);
        let mut d = e(b"a.dll", &[b"VirtualAllocEx"]);
        d.delayed = true;
        let r = analyze_names(&[a.clone(), b, d], false, true);
        let inj = r.families.iter().find(|h| h.family == Family::ProcInject).unwrap();
        assert_eq!(inj.distinct_rules, 1, "同一规则在多处命中只算一次");
        let r2 = analyze_names(&[a, e(b"b.dll", &[b"VirtualAllocEx"])], false, true);
        assert_eq!(r2.families.iter().find(|h| h.family == Family::ProcInject).unwrap().distinct_rules, 1);
    }

    #[test]
    fn aw_variants_and_ordinal_only() {
        let r = analyze_names(&[e(b"advapi32.dll", &[b"CreateServiceW", b"RegSetValueExA"])], false, true);
        let pers = r.families.iter().find(|h| h.family == Family::Persistence).unwrap();
        assert_eq!(pers.distinct_rules, 2, "A/W 变体应归到同一条规则");
        let mut ord = e(b"ws2_32.dll", &[]);
        ord.funcs.push(None);
        ord.funcs.push(None);
        let r2 = analyze_names(&[ord], false, true);
        assert_eq!(r2.triage_prior, 0, "按序号导入不得因反查不到名字而计分");
        assert_eq!(r2.structure.ordinal_count, 2);
    }

    #[test]
    fn dynamic_resolution_is_an_explicit_coverage_gap() {
        let r = analyze_names(&[e(b"kernel32.dll", &[b"LoadLibraryA", b"GetProcAddress"])], false, true);
        assert!(r.coverage.resolution_hidden, "动态解析存在 ⇒ 静态导入表看不到运行时 API");
        assert_eq!(r.triage_prior, 0, "解析原语本身不计分");
    }

    #[test]
    fn deterministic_and_schema_pinned() {
        let entries = vec![e(b"k.dll", &[b"VirtualAllocEx", b"IsDebuggerPresent", b"CreateProcessW"])];
        let a = analyze_names(&entries, false, true);
        let b = analyze_names(&entries, false, true);
        assert_eq!(a, b);
        assert_eq!(a.schema, SCHEMA);
        let ja = format!("{:?}", to_json(&a));
        let jb = format!("{:?}", to_json(&b));
        assert_eq!(ja, jb, "旁路 JSON 必须逐字可复现");
    }
}
