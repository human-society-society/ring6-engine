//! 行为轨迹的**原子事件契约**。
//!
//! # 为什么先定契约
//!
//! 三个生产者要说同一种话：普通 ETW（用户态采集）、minifilter 驱动事件（内核推上来的）、
//! 以及测试用的合成事件流。任何一方自带一套"事件形状"，规则就要写三遍；写三遍的规则
//! 迟早会分叉，而分叉的规则不能用来讨论"两台机器上算不算同一条行为链"。
//!
//! # 白名单是类型级的
//!
//! `V1.23 §6` 与九字段白名单要求：**路径、命令行、URL 原文永不入列**。
//! 这里不是"约定不写"，而是**没有字段能装下它们**：
//!
//! - 文件只报 [`PathClass`]（闭集）+ 扩展名 + 字节数；
//! - 进程只报 [`ProcClass`]（闭集）+ 映像 sha256；
//! - 注册表只报 [`RegClass`]（闭集）；
//! - 网络只报 [`HostClass`]（闭集）+ 端口；
//! - 脚本只报引擎类别 + 内容 sha256。
//!
//! 要加一个新类别必须改枚举 —— 那就必须过评审，而不是在生产者里悄悄多塞一个字段。
//! 这条与 `r6-telemetry::TelemetryRow` 的九字段同源，不是新纪律。

/// 事件的生产者。V1.23 §6：输出必须带标签，**同一条 TTP 规则不得在两处当两票**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// `r6-emu` 离线预执行看到的能力（回放用，不是运行时）。
    Emu,
    /// 普通 ETW 运行时采集。
    Etw,
    /// minifilter 驱动事件流。
    Driver,
    /// 合成事件流（测试夹具）。**不得**用于生产判决。
    Synthetic,
}

impl Source {
    pub const fn tag(self) -> &'static str {
        match self {
            Source::Emu => "emu-dynamic",
            Source::Etw => "etw-runtime",
            Source::Driver => "driver",
            Source::Synthetic => "synthetic",
        }
    }

    /// 能否作为判决证据。合成流永远不行 —— 那是把夹具当事实。
    pub const fn is_evidence_source(self) -> bool {
        !matches!(self, Source::Synthetic)
    }
}

/// 进程类别（闭集）。生产者负责把映像名映射到类别，**映射完只传类别**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProcClass {
    /// Word / Excel / PowerPoint / Outlook 等办公套件。
    Office,
    /// 浏览器与其渲染子进程。
    Browser,
    /// 邮件客户端（非 Office 系）。
    Mail,
    /// 脚本宿主：wscript / cscript / mshta / powershell / cmd。
    Script,
    /// 系统进程与服务宿主。
    System,
    /// 安装器 / 更新器（良性的常见源头：写 Startup、写 Temp 都正常）。
    Installer,
    Unknown,
}

/// 文件路径类别（闭集）。**没有字段能装路径原文**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathClass {
    /// 启动项目录（Startup 文件夹）。
    Startup,
    /// 临时目录。
    Temp,
    /// `System32` / `SysWOW64`。
    SystemDir,
    /// 程序安装目录。
    ProgramFiles,
    /// 用户文档/桌面/下载。
    UserData,
    /// 浏览器配置目录。
    BrowserProfile,
    /// 其它。
    Other,
}

/// 注册表类别（闭集）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegClass {
    /// `…\CurrentVersion\Run` 一类自启键。
    RunKey,
    /// 服务注册。
    Services,
    /// `Image File Execution Options` / `AppInit_DLLs` 一类劫持点。
    ImageHijack,
    /// Shell 扩展 / 右键菜单。
    ShellExt,
    /// 策略键。
    Policies,
    Other,
}

/// 网络目的地类别（闭集）。由生产者按本机路由表/保留地址判定，**不传 IP**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostClass {
    Loopback,
    /// 私有网段（10/8、172.16/12、192.168/16）。
    Lan,
    /// 公网。
    Public,
    Unknown,
}

/// 脚本引擎类别（闭集）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptEngine {
    PowerShell,
    WScript,
    Mshta,
    Cmd,
    Other,
}

/// 原子事件的**唯一**形状。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    /// 生产者内的单调序号。
    pub seq: u64,
    /// 生产者时钟（毫秒）。跨生产者不保证同源 —— 所以链匹配只在**同一生产者**内做。
    pub at_ms: i64,
    pub pid: u32,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    ProcStart {
        ppid: u32,
        class: ProcClass,
        /// 映像 sha256。拿不到就是 `None` —— 不拿文件名凑。
        image_sha256: Option<[u8; 32]>,
        session: u32,
    },
    ProcExit {
        status: u32,
    },
    ImageLoad {
        /// 模块类别（闭集）：`System` / `ThirdParty` / `Unsigned`。
        class: ModuleClass,
    },
    FileWrite {
        class: PathClass,
        /// 扩展名（小写、含点；无扩展名为空串）。这是**类别级信息**，不是路径。
        ext: Ext,
        bytes: u64,
    },
    FileRename {
        class: PathClass,
        from_ext: Ext,
        to_ext: Ext,
    },
    RegWrite {
        class: RegClass,
    },
    NetConnect {
        host: HostClass,
        port: u16,
    },
    ScriptBlock {
        engine: ScriptEngine,
        digest: [u8; 32],
    },
}

/// 模块类别。签名的第三方模块与无签名模块要分开：后者才是"落盘即执行"的一环。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleClass {
    /// 系统目录内、签名有效。
    System,
    /// 非系统目录但签名有效。
    ThirdPartySigned,
    /// 无签名 / 签名无效。
    Unsigned,
}

/// 扩展名闭集。只收行为链上有意义的几类。
///
/// 为什么是闭集：开放字符串会让生产者有机会把整条路径塞进来（"扩展名"字段是最容易被
/// 滥用的自由文本）。这里的多一个变体，都要在评审里说清"哪条规则需要它"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ext {
    Exe,
    Dll,
    Script,
    /// `.lnk` / `.url` 一类快捷方式。
    Shortcut,
    /// `.doc(x)` / `.xls(x)` / `.pdf` 一类文档。
    Document,
    /// `.zip` / `.7z` / `.rar` 一类归档。
    Archive,
    /// 无扩展名或不在闭集内。
    Other,
}

impl Ext {
    /// 从文件名映射到闭集。**只看最后一段的扩展名**，不保留任何其它成分。
    pub fn from_name(name: &str) -> Self {
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "exe" | "scr" | "com" | "pif" => Ext::Exe,
            "dll" | "ocx" | "cpl" => Ext::Dll,
            "js" | "jse" | "vbs" | "vbe" | "ps1" | "bat" | "cmd" | "hta" | "wsf" => Ext::Script,
            "lnk" | "url" => Ext::Shortcut,
            "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "rtf" | "txt" => {
                Ext::Document
            }
            "zip" | "7z" | "rar" | "tar" | "gz" => Ext::Archive,
            _ => Ext::Other,
        }
    }

    /// 落盘后**立刻具备执行能力**的类别。行为链里"写下去就能跑"的那一步只认这几类。
    pub const fn is_executable_payload(self) -> bool {
        matches!(self, Ext::Exe | Ext::Dll | Ext::Script | Ext::Shortcut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_mapping_is_closed_and_case_insensitive() {
        assert_eq!(Ext::from_name("a.EXE"), Ext::Exe);
        assert_eq!(Ext::from_name("a.dll"), Ext::Dll);
        assert_eq!(Ext::from_name("run.vbs"), Ext::Script);
        assert_eq!(Ext::from_name("x.lnk"), Ext::Shortcut);
        assert_eq!(Ext::from_name("report.docx"), Ext::Document);
        assert_eq!(Ext::from_name("noext"), Ext::Other);
        assert_eq!(Ext::from_name("a.unknownext"), Ext::Other);
    }

    #[test]
    fn only_payload_categories_count_as_executable() {
        assert!(Ext::Exe.is_executable_payload());
        assert!(Ext::Script.is_executable_payload());
        assert!(!Ext::Document.is_executable_payload());
        assert!(!Ext::Archive.is_executable_payload());
    }

    #[test]
    fn synthetic_events_are_never_evidence() {
        assert!(!Source::Synthetic.is_evidence_source());
        assert!(Source::Etw.is_evidence_source());
        assert!(Source::Driver.is_evidence_source());
        assert_eq!(Source::Etw.tag(), "etw-runtime");
    }

    /// 白名单的类型级证明：事件里没有任何字段能装下一条路径或一条命令行。
    /// 这条不是"我们说不会写" —— 它是编译期事实，改变它必须改枚举。
    #[test]
    fn no_event_kind_can_carry_a_path_or_a_command_line() {
        let ev = TraceEvent {
            seq: 1,
            at_ms: 0,
            pid: 4,
            kind: EventKind::FileWrite {
                class: PathClass::Startup,
                ext: Ext::Script,
                bytes: 120,
            },
        };
        // 序列化后的文本里只可能出现闭集标签，不可能出现路径分隔符或盘符原文。
        let dump = format!("{ev:?}");
        assert!(!dump.contains(":\\\\"), "事件里不许出现路径：{dump}");
        assert!(!dump.contains("C:"), "事件里不许出现盘符：{dump}");
    }
}
