//! 仿真核心：取指-解码-改状态循环、闭合 API 模拟集、dump 触发。
//!
//! # 这个文件里的每一条"宽容"都是负债
//!
//! 仿真的产物会被交给 S2/S4/S6 与 L3 复扫。一旦我们解出一条现实中不会执行的轨迹，复扫就可能
//! 命中一条**我们自己造的**特征 —— 那比漏检坏得多：它是可复现的误报，且只有拿真机器才能证伪。
//! 所以：
//!
//! - 认不出就停（`Stop::Decode`），不跳字节继续；
//! - API 不在闭合集合里就停（`Stop::Api`），不"假定返回 0 然后接着跑"；
//! - 权限不够就停（`Stop::Memory`），不假装写进去了；
//! - 每个 `Stop` 变体只对应**一种补救**：`NotEmulable`（架构不对，别扩）、`Load`（镜像声明不可信）、
//!   `Decode`（该扩解码器）、`Memory`（样本自己越界）、`Api`（该补模拟集，或转 L5）、
//!   `Budget`（该加预算，或转 L5）、`Halted`（自然结束）。"我们停在哪"直接决定下一步做什么，
//!   合并成一个"仿真失败"就丢掉这个信息。
//!
//! # 为什么不解析真模块（GetProcAddress 只认样本自己的导入表）
//!
//! 通用仿真的常见做法是给未解析的 API 返回一个假地址或 NULL 然后继续。两条都是**编轨迹**：
//! 返回 NULL 会让样本走"解析失败"分支，返回假地址会让它把后续控制流交给一个不存在的实现。
//! 我们选择停下来并记下要的名字 —— 于是"这个样本在动态解析导入表之外的 API"是一个**观察到的事实**
//! （`Trigger::DynamicResolve`，API hashing 的形态），而不是一次猜测的结果。这一条也让
//! 语料实测能回答"要扩哪几个 API 才有收益"，见 `Stop::Api` 的记账。
//!
//! # 确定性
//!
//! 没有墙钟、没有浮点参与判决、没有哈希表迭代序。`cpuid`/`rdtsc`/时间 API 的回答由**指令步数**
//! 推出，模块基址与句柄由固定表推出。于是同一输入永远同一 dump，回溯重放/灰度对比/取证复算才成立。
//! 反沙箱样本会去查这些值 —— 让它查到"一台正常机器"的样子，同时把"它查了"记成
//! `Trigger::AntiAnalysis`（线索，不是判决）。

use crate::decode::{
    decode, DecodeError, Insn, MemRef, Mode, MoffsDir, Op, Operand, Refusal, RepKind, Seg, ShiftKind,
    Width,
};
use crate::mem::{layout, Fault, Layout, Protect, RegionKind, EXEC, READ, WRITE};
use r6_hash::sha256;
use r6_pe::{analyze::shannon, machine, PeView, Tables};
use std::collections::BTreeMap;

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

/// 栈顶哨兵：控制流回到它 = "被仿真的那段代码正常返回到了我们之上"。
const HALT_MARK: u64 = 0x0BAD_F00D;

/// 伪造模块的名字表。**只放"任何进程里都已加载"的那几个**：`GetModuleHandle` 的语义是
/// "已加载则给基址、否则 NULL"，把任意 DLL 名都答成非空，等于替样本编"它已经在内存里"。
/// 这也是为什么 `LoadLibrary*` 仍然是边界（见 `emu_api` 的 `module-load`）——
/// 模块表不会因为我们没实现加载而变长。
pub(crate) const SYNTH_MODULES: [&str; 5] = [
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "user32.dll",
    "advapi32.dll",
];

/// 合成模块地址。值本身没有含义，含义在"同一个名字永远同一个地址"，外加两条硬约束：
///
/// 1. **必须能在目标位宽里表示**。`api_return` 按栈宽写 EAX，原来那张表全是
///    `0x77A0_0000_0000` 这一档，在 32 位样本上截断成 **0** —— 等于告诉样本
///    "kernel32 没加载"。量测里 `eb8ed71f…` 正是这样停在 `Unmapped { va: 0 }`。
/// 2. **不许落在我们自己的地址空间里**。池保留区是"`alloc` 可以长到那里"的范围，
///    把模块基址放进去，哪天池真长到那儿，样本读到的就是池里的零而不是缺页。
///
/// 所以取 `pool_end..stub_base` 那一格空洞（`layout` 留出的 0x10000 字节，`alloc`
/// 的上界是 `pool_end`、桩页从 `stub_base` 起，中间没有生产者）。它有 64 KiB、
/// 两个位宽都在范围内，而且不依赖硬编码的绝对值 —— 布局改了它跟着改。
pub(crate) fn synth_module_base(ly: &Layout, idx: usize) -> u64 {
    ly.pool_end + idx as u64 * 0x1000
}

/// 反查：这个基址是我们伪造的哪个模块。`GetProcAddress` 靠它把 hMod 还原成模块名。
pub(crate) fn synth_module_name(ly: &Layout, base: u64) -> Option<&'static str> {
    SYNTH_MODULES
        .iter()
        .enumerate()
        .find(|(i, _)| synth_module_base(ly, *i) == base)
        .map(|(_, n)| *n)
}

/// 样本"读自己"时服务的那份内容对应的合成路径。§7.7.4 允许自读脱壳（很多壳靠重读自身取载荷），
/// 而其他任何路径都拒绝 —— 拒绝是边界，不是失败。
const SYNTH_PATH: &[u8] = b"a.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    pub cf: bool,
    pub pf: bool,
    pub af: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
}

/// 仿真观察到的事实。**每条都是陈述，不带动作**：打分与处置属于融合层与 I13 的可学习量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// 控制流离开文件镜像、进入仿真分配的内存 —— 经典 OEP 转移，dump 的主触发条件
    ControlFlowLeftImage { from: u64, to: u64 },
    /// 执行权升级（不含执行 → 含执行）：§7.8.2 观测点"RW→RX 转换 = 脱壳信号"的静态对应物
    ProtectUpgraded { va: u64, from: Protect, to: Protect },
    /// 代码被自身写入（自解码），写入范围就是脱壳产物候选
    SelfDecodingWrite { va: u64, len: u64 },
    /// 一次经导入表解析的 API 调用（顺序与次数是家族特征原料，也是 S4 的候选输入）
    ApiCall { dll: String, name: String },
    /// 动态解析到**不在导入表里**的名字（API hashing 的落点）
    DynamicResolve { name: String },
    /// 反分析查询。`kind` 是闭合标签，不是自由文本 —— 否则统计会被拼写漂移打散
    AntiAnalysis { kind: AntiKind, at: u64 },
    /// 仿真代码里直接发起 syscall：Hell's Gate 形态（§7.1 L8 的来源判定线索）
    DirectSyscall { at: u64, via: &'static str },
    /// 取回的内存里有 PE 头：脱壳后的内层镜像
    InnerImage { va: u64, taken: u64 },
    /// 样本要求真实 I/O，被拒绝
    IoRefused { api: String, at: u64 },
    /// API **按 Windows 的失败语义返回 FALSE**（不是我们不会模拟它）。
    /// 目前只有一个来源：`VirtualProtect` 的 `lpflOldProtect` 指向无效内存 ——
    /// 真实系统在这里是 `ERROR_INVALID_PARAMETER` 且**不改保护**，进程继续跑。
    /// 把这种样本自己造成的失败记账成"仿真停在访存越界"，会把样本的事实说成我们的能力边界，
    /// 还会丢掉此前已经解出来的字节；所以这里让它失败并留下具名触发器。
    ApiFailed {
        api: String,
        at: u64,
        why: &'static str,
    },
    /// 样本请求打开另一个进程句柄。只记录目标 PID 与访问权，不创建/打开真实进程。
    ProcessHandleOpened {
        handle: u64,
        pid: u32,
        access: u32,
    },
    /// 在进程名比较类 API 里观察到杀软产品标识候选。
    /// `source` 是闭合标签；`name` 已过长串闸，但"候选"不等于"确认这就是进程名"。
    ProcessNameCandidate {
        name: String,
        source: &'static str,
        at: u64,
    },
    /// `TerminateProcess` 的目标信息。`pid=None` 表示句柄不是本层 `OpenProcess` 发出的
    /// （含 `GetCurrentProcess()` 的 -1）；不把它猜成"杀了某个具体进程"。
    ProcessTerminateRequested {
        handle: u64,
        pid: Option<u32>,
        exit_code: u32,
        at: u64,
    },
    /// 进程枚举 API 写出的"PID ↔ 进程名"身份事实。只来自 synthetic 进程表：
    /// 不读真实进程、不猜样本是否检查了该字段。供动态分诊与终止目标按 PID 对齐。
    ProcessIdentityObserved {
        pid: u32,
        name: String,
        source: &'static str,
        at: u64,
    },
    /// 结构上合法但被策略拒绝执行（远转移、x87/SSE 之外的特权指令）
    Refused { at: u64, what: Refusal },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntiKind {
    CpuidVendor,
    TimingProbe,
    PebRead,
    SysInfoApi,
    DebuggerProbe,
    GlobalStateProbe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// `ret` 回到哨兵：被仿真的一段正常返回
    ReturnedToSentinel,
    /// 显式 ExitProcess/TerminateProcess
    Exited { code: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    NotEmulable {
        machine: u16,
        name: &'static str,
        why: &'static str,
    },
    Load {
        why: &'static str,
        detail: String,
    },
    Decode {
        at: u64,
        err: DecodeError,
    },
    Memory {
        at: u64,
        fault: Fault,
    },
    Api {
        at: u64,
        dll: String,
        name: String,
        why: &'static str,
    },
    Budget {
        kind: &'static str,
        used: u64,
        limit: u64,
        at: u64,
    },
    Halted {
        halt: Halt,
        at: u64,
    },
}

impl Stop {
    /// 这一支意味着"L4 结构上不够，需要 L5 真执行"。§7.1 表里"超时 → 标记需动态复核"的落点。
    /// 报告必须把"我们解不出来"和"这个文件不危险"分开说 —— 前者是我们的能力边界。
    pub fn needs_dynamic_review(&self) -> bool {
        match self {
            Stop::Budget { .. } => true,
            // `Fault::Budget` 是**我们自己的簿记**用尽（写日志 span 数、区域数上限），
            // 真机上同一次写会成功。它藏在 `Stop::Memory` 里，但性质与访存越界相反：
            // 那不是样本踩空，是我们记不下。所以要和 `Stop::Budget` 同样对待。
            Stop::Memory {
                fault: Fault::Budget { .. },
                ..
            } => true,
            Stop::Api { why, .. } => {
                matches!(*why, "module-load" | "remote-write" | "foreign-path")
            }
            Stop::NotEmulable { why, .. } => {
                *why == "托管代码不是本机指令，需 L5 或专项层"
                    || *why == "VB6 入口在运行库，样本逻辑不在本机指令里，需运行库专项层或 L5"
                    || *why == "encoded-pointer-zero"
            }
            _ => false,
        }
    }
    /// "我们的能力还差"（该扩）——与"样本在做坏事"必须分开记账。
    pub fn is_capability_gap(&self) -> bool {
        match self {
            Stop::Decode { .. } | Stop::Api { .. } | Stop::Budget { .. } => true,
            // 同上：簿记预算用尽是我们的事，不能记成样本的事。
            Stop::Memory {
                fault: Fault::Budget { .. },
                ..
            } => true,
            _ => false,
        }
    }
    /// 给账本与 CLI 用的一行原因。注意：**不承诺任何不存在的机制**（不提"已送沙箱"）。
    pub fn describe(&self) -> String {
        match self {
            Stop::NotEmulable { name, why, .. } => format!("不可仿真：{name} —— {why}"),
            Stop::Load { why, detail } => format!("装载失败：{why}（{detail}）"),
            Stop::Decode { at, err } => format!("停在子集之外 @{at:#x}：{err}"),
            // 簿记预算用尽长得像"访存被拒"，但成因完全不同 —— 说清楚，否则读数的人会
            // 以为是样本踩空，跑去改访存模型（这正是 P0-4 要避免的猜）。
            Stop::Memory {
                at,
                fault: Fault::Budget { kind, used, limit },
            } => format!("簿记预算 {kind} 用尽（{used}>{limit}）@{at:#x}，需动态复核"),
            Stop::Memory { at, fault } => format!("访存被拒 @{at:#x}：{fault:?}"),
            Stop::Api { dll, name, why, .. } => format!("API 边界 {dll}!{name}：{why}"),
            Stop::Budget {
                kind,
                used,
                limit,
                at,
            } => {
                format!("预算 {kind} 用尽（{used}>{limit}）@{at:#x}，需动态复核")
            }
            Stop::Halted { halt, .. } => format!("自然结束：{halt:?}"),
        }
    }
}

/// 一块被取回的内存。`rva` 只在镜像内有意义（池中块不属于文件视图，记 0）。
#[derive(Debug, Clone)]
pub struct Dump {
    pub va: u64,
    pub rva: u64,
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// 千分制熵。用 `r6-pe` 那份**已测过**的香农实现，不在这里再造第二个公式
    /// （两个公式会漂，而漂了没人报警）。
    pub entropy_permille: u16,
    pub in_image: bool,
    pub executed: bool,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub stop: Stop,
    pub mode: Mode,
    pub steps: u64,
    pub triggers: Vec<Trigger>,
    pub dumps: Vec<Dump>,
    pub api_calls: BTreeMap<String, u32>,
    pub bytes_written: u64,
    pub pools: usize,
    pub instructions_decoded: u64,
    pub image_base: u64,
    pub entry_rva: u64,
    /// 停机时正在执行的**指令地址**。`Stop::Memory` 只带故障地址（缺页的那个 VA），
    /// 而"哪条指令踩的"才是归因依据：同一个 `Unmapped{va:0}`，若前一条是样本自己 `xor eax,eax`
    /// 后解引用，那是样本的事；若是刚从一个我们返回 NULL 的 API 回来，那是我们的产物。
    /// 两者必须能分开，否则又会把我们的能力边界记成样本的事实（反向同理）。
    pub rip_at_stop: u64,
    /// 在**不可执行页**上成功取指的指令数。非 0 说明本件跑在"DEP 未启用"的假定下
    /// （32 位 + 未声明 NX_COMPAT，见 `mem::Mem::exec_relaxed`）。
    /// 报告必须能说这一句，否则读的人会把我们的放宽当成样本的行为。
    pub exec_on_nonexec: u64,
}

impl Outcome {
    /// 给判决层的锚点：`EvidenceKind::EmulatedAnchor` 的唯一构造来源。
    pub fn anchors(&self) -> Vec<(u64, u32)> {
        self.dumps
            .iter()
            .map(|d| (d.va, d.bytes.len().min(u32::MAX as usize) as u32))
            .collect()
    }
    pub fn direct_syscall(&self) -> bool {
        self.triggers
            .iter()
            .any(|t| matches!(t, Trigger::DirectSyscall { .. }))
    }
    pub fn count_trigger(&self, want: fn(&Trigger) -> bool) -> usize {
        self.triggers.iter().filter(|t| want(t)).count()
    }
    pub fn unpacked(&self) -> bool {
        !self.dumps.is_empty()
    }

    /// `emu.evasion_probe` 的**唯一**判据：反分析探测本身是能力/环境探测（系统 DLL 在 CRT
    /// 初始化里就会连调 `GetSystemInfo`/`GetTickCount`/`CPUID`），不算"我在躲检测"的意图。
    /// 必须与两类**已各自独立出证据**的更强信号之一共现才升级：
    /// 动态解析 API（`DynamicResolve`）或直接发 syscall（`DirectSyscall`）。
    ///
    /// 真实数据（2026-11-23，见 docs/仿真层共现闸-AntiAnalysis误报抑制）：任意 AntiAnalysis
    /// 命中恶意 43/112、良性 208/1200（纯噪声）；加共现闸后良性 0、恶意 9（这 9 件本就出
    /// `emu.api_hashing`）。"多类 AntiAnalysis 共现"已被否证（良性仅降 10），故采用本口径。
    ///
    /// 本地判决路径（`r6-engine::scan`）与外部证据生产路径（`r6-cli::ext_behavior`）都调用
    /// 本函数，消灭"同一件事两个判据"的漂移（与 `executed_crypto_execution_chain` 同构）。
    pub fn evasion_probe_confirmed(&self) -> bool {
        let anti = self
            .triggers
            .iter()
            .any(|t| matches!(t, Trigger::AntiAnalysis { .. }));
        anti && (self.direct_syscall()
            || self
                .triggers
                .iter()
                .any(|t| matches!(t, Trigger::DynamicResolve { .. })))
    }

    /// 仿真是否确证了"向已可执行页写入指令字节"（写后执行的自修改代码形态）。
    /// 与"解开一个包"区分：正常加壳写 RW 页后再切 RX，这里写的时候页**已经可执行**。
    /// 只报事实，不打分；消费方按证据码 `emu.self_decode` 计 Indicative 分。
    pub fn has_self_decoding(&self) -> bool {
        self.triggers
            .iter()
            .any(|t| matches!(t, Trigger::SelfDecodingWrite { .. }))
    }
}

/// 动态谓词的核心：给定一组实际调用过的 API 名，判断是否构成完整加密执行链。
/// 只认 API 调用名，不看导入表 —— 良性库导入了却不调用，这里返回 false。
/// 大小写与 `A`/`W` 后缀都不敏感（mingw/MSVC 两种命名都能认）。
///
/// **为什么住在这里**（2026-11-21）：这个谓词判断的是「仿真里真的执行了没有」，
/// 是纯粹的 emu 层事实。原先它在 `r6-engine::scan` 里，而 `r6-ml` 的融合布局
/// （`r6-vecdyn`）需要它 —— `r6-engine` 在 `r6-ml` 上游，反向依赖会成环。
/// 下沉到这里后两处共用**同一份实现**，不复制第二份判据。
pub fn crypto_chain_from_calls(calls: &[&str]) -> bool {
    let lower: Vec<String> = calls.iter().map(|s| s.to_ascii_lowercase()).collect();
    let has = |s: &str| lower.iter().any(|k| k.contains(s));
    has("cryptacquirecontext")
        && (has("cryptgenkey") || has("cryptsetkeyparam"))
        && (has("cryptencrypt") || has("cryptdecrypt"))
}

/// 动态谓词：仿真里是否**实际执行**了完整加密链（与静态闸门配套的动态确证）。
pub fn executed_crypto_execution_chain(o: &Outcome) -> bool {
    let calls: Vec<&str> = o.api_calls.keys().map(|s| s.as_str()).collect();
    crypto_chain_from_calls(&calls)
}

enum Flow {
    Next,
    To(u64),
}

/// 从 PE 视图搭出初始地址空间。失败一律翻译成 `Stop`，不 panic。
struct Prepared {
    mem: crate::mem::Mem,
    mode: Mode,
    entry: u64,
    image_base: u64,
    sp_init: u64,
    iat: BTreeMap<u64, (String, String)>,
    /// IAT 槽里存的原始值（未绑定时是 Hint/Name RVA）→ API。mingw 的导入 thunk
    /// 是 `mov rax,[__imp_F]; call rax`，寄存器间接调用，光靠槽位地址认不出来。
    iat_raw: BTreeMap<u64, (String, String)>,
    /// 动态解析桩：桩地址 → (模块, 函数)。`GetProcAddress` 给导入表外的名字分配，
    /// 同名字恒同地址。与 `iat_raw` 分开存，是因为两者的**含义**不同：
    /// 一个是"文件里写了什么"，一个是"我们这一轮承诺了什么"。混在一起以后就没法
    /// 判断某个地址是样本自己算的还是我们给的。
    stub_slots: BTreeMap<u64, (String, String)>,
}

/// 基址重定位的记账。越界/非法块只跳过并计数，绝不 panic 或越界写。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RelocStats {
    blocks: usize,
    applied: usize,
    skipped: usize,
}

/// 把 PE 基址重定位表应用到镜像。
///
/// `image` 按 **RVA** 索引（`prepare` 里节内容就是按 `virtual_address` 拷进来的），
/// `reloc` 是 BASERELOC 数据目录指向的原始字节，`delta` = 实际加载基址 − 声明基址。
/// 纯算术、按偏移顺序遍历，没有时钟/随机/哈希迭代序，确定性不变。
/// 块头/项越界、块长非法、类型不认识一律跳过记账；处理不了就少搬一项，而不是编一段内存。
fn apply_base_relocations(image: &mut [u8], reloc: &[u8], delta: i64) -> RelocStats {
    let mut st = RelocStats::default();
    if delta == 0 {
        return st;
    }
    let mut pos = 0usize;
    while pos + 8 <= reloc.len() {
        let page = u32::from_le_bytes(reloc[pos..pos + 4].try_into().unwrap()) as u64;
        let size = u32::from_le_bytes(reloc[pos + 4..pos + 8].try_into().unwrap()) as usize;
        // 块长至少含 8 字节头、必须偶数（每项 2 字节）、一页最多 64 KiB；
        // 且整块要落在目录范围内。坏块没法可靠重新同步，停在这里并记账。
        if size < 8 || size % 2 != 0 || size > 0x1_0000 || pos.saturating_add(size) > reloc.len() {
            st.skipped += 1;
            break;
        }
        st.blocks += 1;
        let n = (size - 8) / 2;
        for i in 0..n {
            let e = u16::from_le_bytes(reloc[pos + 8 + 2 * i..pos + 10 + 2 * i].try_into().unwrap());
            let typ = (e >> 12) as u8;
            let off = (e & 0x0fff) as u64;
            if typ == 0 {
                continue; // IMAGE_REL_BASED_ABSOLUTE：对齐填充项
            }
            let bytes = match typ {
                10 => 8usize, // IMAGE_REL_BASED_DIR64（x64 主力）
                3 => 4,       // HIGHLOW（x86）
                2 => 2,       // LOW（x86）
                _ => {
                    st.skipped += 1;
                    continue;
                }
            };
            let Some(rva) = page.checked_add(off).and_then(|r| usize::try_from(r).ok()) else {
                st.skipped += 1;
                continue;
            };
            if rva.checked_add(bytes).is_none_or(|end| end > image.len()) {
                st.skipped += 1;
                continue;
            }
            match bytes {
                8 => {
                    let v = u64::from_le_bytes(image[rva..rva + 8].try_into().unwrap());
                    image[rva..rva + 8]
                        .copy_from_slice(&v.wrapping_add(delta as u64).to_le_bytes());
                }
                4 => {
                    let v = u32::from_le_bytes(image[rva..rva + 4].try_into().unwrap());
                    image[rva..rva + 4]
                        .copy_from_slice(&v.wrapping_add(delta as u32).to_le_bytes());
                }
                2 => {
                    let v = u16::from_le_bytes(image[rva..rva + 2].try_into().unwrap());
                    image[rva..rva + 2]
                        .copy_from_slice(&v.wrapping_add(delta as u16).to_le_bytes());
                }
                _ => unreachable!(),
            }
            st.applied += 1;
        }
        pos += size;
    }
    st
}

fn prepare(view: &PeView<'_>, file: &[u8], budget: &crate::mem::Budget) -> Result<Prepared, Stop> {
    let mode = match view.info.machine {
        machine::I386 => Mode::I386,
        machine::AMD64 => Mode::X64,
        other => {
            return Err(Stop::NotEmulable {
                machine: other,
                name: machine::name(other),
                why: "L4 只仿真 x86 与 x64 的 GPR 语义",
            })
        }
    };
    // 托管程序集：**与位数无关**。CLR 头是可选头第 15 个数据目录（索引 14），按 ECMA-335
    // Part II §25 它的存在就是"这是 IL 而非本机指令"的事实。原来这里多写了一个
    // `pe32plus &&`，于是所有 PE32 的托管程序集（AnyCPU 编译出来的默认形态，也是绝大多数
    // .NET 样本）都掉进 x86 解释器 —— 量测 1877 件真实样本时，104 件恶意 + 959 件良性的
    // 停机原因全部落在 `mscoree.dll!_CorExeMain/_CorDllMain` 的 "API 缺口"上，
    // 看上去像"再加几个 API 就能跑"，实际是把 IL 当 x86 解码，永远跑不出东西。
    // 判据只认目录本身（rva 与 size 都非 0、size 容得下一个 CLR 头）；
    // 元数据解析失败不影响结论 —— 解析不了照样不是本机指令。
    let clr = view.dir(r6_pe::dir::CLR);
    if clr.rva != 0 && clr.size >= 0x48 {
        return Err(Stop::NotEmulable {
            machine: view.info.machine,
            name: "CLR/.NET IL",
            why: "托管代码不是本机指令，需 L5 或专项层",
        });
    }
    // 镜像尺寸：不信声明（加壳样本常写 0xFFFFFFFF），按节算上界
    let mut top: u64 = view.info.size_of_headers.max(0x200) as u64;
    for s in &view.sections {
        top = top.max(s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64);
    }
    let align = if view.info.section_alignment == 0 {
        0x1000
    } else {
        view.info.section_alignment as u64
    };
    let image_size = top.div_ceil(align) * align;
    let ly =
        layout(mode.x64(), view.info.image_base, image_size, budget).map_err(|f| Stop::Load {
            why: "地址空间算不出互不相交的布局",
            detail: format!("{f:?}"),
        })?;
    let mut image = vec![0u8; ly.image_size as usize];
    let hdr = (view.info.size_of_headers as usize)
        .min(file.len())
        .min(image.len());
    image[..hdr].copy_from_slice(&file[..hdr]);
    for s in &view.sections {
        let off = s.raw_pointer as usize;
        let Some(avail) = file.len().checked_sub(off) else {
            continue;
        };
        let len = (s.raw_size as usize).min(avail);
        let dst = s.virtual_address as usize;
        if len == 0 || dst >= image.len() {
            continue;
        }
        let take = len.min(image.len() - dst);
        image[dst..dst + take].copy_from_slice(&file[off..off + take]);
    }
    // 应用 PE 基址重定位表。镜像里的全局指针存的是链接期 VA（默认 image_base 下的地址），
    // layout() 只有在声明基址不可用时才挪到规范基址，所以多数样本 delta=0（这里是纯 no-op）；
    // 一旦基址真被挪过，不把 delta 加回去，CRT 全局指针就会指向链接期地址而在仿真里越界。
    let delta = (ly.image_base as i64).wrapping_sub(view.info.image_base as i64);
        let rd = view.dir(r6_pe::dir::BASERELOC);
        if !rd.is_empty() && rd.size >= 8 && delta != 0 {
        if let Some(off) = view.rva_to_offset(rd.rva) {
            let avail = file.len().saturating_sub(off);
            let take = (rd.size as usize).min(avail);
            if take >= 8 {
                let _ = apply_base_relocations(&mut image, &file[off..off + take], delta);
            }
        }
    }
    let mut mem = crate::mem::Mem::new(ly, image);
    // DEP 是 OptIn：只有显式声明 NX_COMPAT 的 **32 位**进程才启用，64 位强制启用。
    // 「32 位 + 未声明 NX_COMPAT」的样本在真机上可以在 RW 页取指，我们若一律要求 EXEC 位，
    // 会把 ASPack 这类（EP 落在只有 RW 的 `.aspack` 节）全部记成 `ExecDenied` ——
    // 2026-11-26 量测：16 件恶意样本 100% 落在这一格，而同批 64 位无 NX_COMPAT 的 3 件一件都没停。
    // 放宽的每一次都在 `Outcome::exec_on_nonexec` 计数，不许静默。
    let nx_compat = view.info.dll_characteristics & r6_pe::dll_characteristics::NX_COMPAT != 0;
    mem.exec_relaxed = !view.info.pe32plus && !nx_compat;
    // 先把整张镜像设成只读，再逐节 carve 出自己的保护。顺序不能反：
    // 反过来最后一节的权限会盖住整张镜像（`.data` 是 RW，于是 `.text` 变得不可执行，
    // 第一条取指就停在 ExecDenied —— 而那条红看着像样本的问题）。
    mem.set_protect(ly.image_base, ly.image_size, Protect(READ))
        .map_err(|f| Stop::Load {
            why: "镜像基址/尺寸算出的范围不自洽",
            detail: format!("{f:?}"),
        })?;
    // 节的原始保护由 characteristics 映射而来；**这些位是攻击者可写的**，
    // 所以"某节既可写又可执行"不是我们的宽容，而是样本自己的声明 —— 我们照它建，
    // 并在自解码触发器里把这件事说出来。
    for s in &view.sections {
        let mut p = Protect::none();
        if s.is_readable() {
            p.0 |= READ;
        }
        if s.is_writable() {
            p.0 |= WRITE;
        }
        if s.is_executable() {
            p.0 |= EXEC;
        }
        mem.set_protect(
            ly.image_base + s.virtual_address as u64,
            s.virtual_size.max(s.raw_size) as u64,
            p,
        )
        .map_err(|f| Stop::Load {
            why: "节范围越出镜像",
            detail: format!("{f:?}"),
        })?;
    }
    let (iat, iat_raw) = build_iat(&view.tables, ly.image_base, view);
    Ok(Prepared {
        entry: ly.image_base + view.info.address_of_entry_point as u64,
        image_base: ly.image_base,
        sp_init: ly.sp_init,
        mode,
        mem,
        iat,
        iat_raw,
        // 桩位表按需增长：一个样本不动态解析，就一个槽也不占。
        // 它必须活到仿真结束（不是每次 GetProcAddress 重建），否则同一个名字
        // 两次解析会得到不同地址 —— 那是真机上不会发生的事。
        stub_slots: BTreeMap::new(),
    })
}

/// IAT 槽位地址 → (模块, 函数)，以及槽里原始值 → (模块, 函数)。
/// 前者服务 `call [slot]`，后者服务 mingw 的 `mov rax,[slot]; call rax`。
fn build_iat(
    t: &Tables<'_>,
    image_base: u64,
    view: &PeView<'_>,
) -> (
    BTreeMap<u64, (String, String)>,
    BTreeMap<u64, (String, String)>,
) {
    let mut by_slot = BTreeMap::new();
    let mut by_raw = BTreeMap::new();
    let width = if view.info.pe32plus { 8 } else { 4 };
    for imp in t.imports.iter().chain(t.delay_imports.iter()) {
        let dll = lower(imp.dll);
        for f in imp.functions.iter() {
            let name = match f.name {
                Some(n) => ascii(n),
                None => format!("#{}", f.ordinal.unwrap_or(0)),
            };
            by_slot.insert(image_base + f.iat_rva as u64, (dll.clone(), name.clone()));
            if let Some(bytes) = view.read_rva(f.iat_rva, width) {
                let raw = if width == 8 {
                    u64::from_le_bytes(bytes[..8].try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
                };
                if raw != 0 {
                    by_raw.insert(raw, (dll.clone(), name.clone()));
                }
            }
        }
    }
    (by_slot, by_raw)
}

fn ascii(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
fn lower(b: &[u8]) -> String {
    ascii(b).to_ascii_lowercase()
}

pub struct Session<'a> {
    mem: crate::mem::Mem,
    regs: [u64; 16],
    f: Flags,
    rip: u64,
    mode: Mode,
    /// DF（方向标志）。false = DF 清零 = 字符串指令**递增**，这是进程启动时的默认状态。
    df: bool,
    steps: u64,
    decoded: u64,
    triggers: Vec<Trigger>,
    api_calls: BTreeMap<String, u32>,
    iat: BTreeMap<u64, (String, String)>,
    iat_raw: BTreeMap<u64, (String, String)>,
    /// 动态解析桩：桩地址 → (模块, 函数)。见 `Prepared::stub_slots`。
    stub_slots: BTreeMap<u64, (String, String)>,
    /// 下一个桩槽下标。槽用尽时不再分配（`stub_gap` 计数），不静默复用地址。
    next_stub: u32,
    /// 因桩槽用尽而**退回**旧行为（停在 GetProcAddress）的次数。必须可观测：
    /// 否则"256 个槽够用"会变成一个没人验证过的假设。
    stub_gap: u32,
    /// `SetLastError` 写下的值。真机的 last-error 是**每线程**的，我们是单线程，
    /// 所以一个字段就够。注意：我们自己的 API 实现不会主动设它（除了显式失败），
    /// 所以 `GetLastError` 在"上一次调用成功"之后返回的是样本自己写过的旧值 ——
    /// 这正是真机行为（成功调用不保证清 last-error）。
    last_error: u32,
    /// OpenProcess 的合成句柄 → 目标 PID。只做句柄到整数的映射，不碰真实进程。
    process_handles: BTreeMap<u64, u32>,
    /// 下一个进程句柄。与文件句柄 `next_subject_handle()` 分开，避免把"读自己"认成"杀别人"。
    next_process_handle: u64,
    /// 进程枚举 API 写出的 PID → 进程名。只用于同 PID 对齐，不触发任何真实进程操作。
    process_identities: BTreeMap<u32, String>,
    /// Toolhelp 快照的确定性合成句柄与游标。句柄不是真实 HANDLE，游标只前进不回退。
    toolhelp_handle: u64,
    toolhelp_index: usize,
    file: &'a [u8],
    budget: &'a crate::mem::Budget,
    image_base: u64,
    entry_rva: u64,
    /// 自读游标（ReadFile 服务"样本自己这份文件"时的位置）
    cursor: u64,
    /// 控制流是否已经进过池中（避免同一个事实刷屏）
    oep_seen: bool,
    /// 下一个待分配的 TLS 下标（只增，与 Windows 的行为一致）。
    /// 槽位本身不在这里 —— 它存在 TEB 的 TlsSlots 里（见 `emu_api.rs`），
    /// 因为编译器为 `__declspec(thread)` 发的是直接内存访问，不走 API。
    next_tls: u32,
    /// FLS（纤程局部存储）槽位。放在仿真自己的表里而不是 TEB 里 —— FLS **没有**
    /// 编译器内建的内存访问形态，只能经 FlsAlloc/FlsSetValue/FlsGetValue 读写，
    /// 所以不存在"两份存储不一致"的风险（TLS 有，见上）。
    fls: [Option<u64>; 128],
    next_fls: u32,
    /// xmm0-xmm15 的 16 字节寄存器。**只用于位逻辑面**（andps/andnps/orps/xorps）；
    /// 数据移动与浮点算术仍未建模，遇到会具名拒绝。不建模它就等于让
    /// `xorps xmm15,xmm15`（编译器清零惯用法）把整条轨迹打断在入口。
    xmm: [[u8; 16]; 16],
    /// x87 控制字（复位值 0x037F：异常全屏蔽、64 位精度、就近舍入）。
    /// 只建模这一个字：`fnstcw`/`fldcw` 成对出现时能自洽；
    /// ST(i)/状态字/tag word 一概没有，所以其余 x87 编码仍然是"子集外"。
    x87_cw: u16,
}

/// 一次仿真的入口。
pub fn emulate(view: &PeView<'_>, file: &[u8], budget: &crate::mem::Budget) -> Outcome {
    let p = match prepare(view, file, budget) {
        Ok(p) => p,
        Err(stop) => {
            return Outcome {
                stop,
                mode: Mode::I386,
                steps: 0,
                triggers: Vec::new(),
                dumps: Vec::new(),
                api_calls: BTreeMap::new(),
                bytes_written: 0,
                pools: 0,
                instructions_decoded: 0,
                image_base: 0,
                entry_rva: 0,
                rip_at_stop: 0,
                exec_on_nonexec: 0,
            }
        }
    };
    let entry_rva = view.info.address_of_entry_point as u64;
    let mode = p.mode;
    let mut s = Session {
        mode: p.mode,
        rip: p.entry,
        df: false,
        f: Flags::default(),
        steps: 0,
        decoded: 0,
        triggers: Vec::new(),
        api_calls: BTreeMap::new(),
        cursor: 0,
        oep_seen: false,
        mem: p.mem,
        regs: [0; 16],
        iat: p.iat,
        iat_raw: p.iat_raw,
        stub_slots: p.stub_slots,
        next_stub: 0,
        stub_gap: 0,
        last_error: 0,
        process_handles: BTreeMap::new(),
        next_process_handle: 0x0000_1000,
        process_identities: BTreeMap::new(),
        toolhelp_handle: 0,
        toolhelp_index: 0,
        file,
        budget,
        image_base: p.image_base,
        entry_rva,
        next_tls: 0,
        fls: [None; 128],
        next_fls: 0,
        xmm: [[0u8; 16]; 16],
        x87_cw: 0x037F,
    };
    s.regs[RSP as usize] = p.sp_init;
    let sw = s.stack_width();
    if let Err(e) = s.push_val(HALT_MARK, sw) {
        return s.finish(Stop::Memory {
            at: p.entry,
            fault: e,
        });
    }
    loop {
        if s.steps >= budget.max_steps {
            let (used, at) = (s.steps, s.rip);
            return s.finish(Stop::Budget {
                kind: "steps",
                used,
                limit: budget.max_steps,
                at,
            });
        }
        s.steps += 1;
        // @@DBG-START@@
        if std::env::var_os("R6_DBG").is_some() {
            let b = s.fetch(s.rip).unwrap_or_default();
            let mn = decode(&b, mode).map(|i| format!("{:?}", i)).unwrap_or("?".into());
            eprintln!("DBG step={} rip={:#x} {}", s.steps, s.rip, mn);
        }
        // @@DBG-END@@
        if s.rip == HALT_MARK {
            return s.finish(Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                at: HALT_MARK,
            });
        }
        let bytes = match s.fetch(s.rip) {
            Ok(b) => b,
            Err(stop) => return s.finish(stop),
        };
        let insn = match decode(&bytes, mode) {
            Ok(i) => i,
            Err(e) => {
                let at = s.rip;
                return s.finish(Stop::Decode { at, err: e });
            }
        };
        s.decoded += 1;
        let next = s.rip + insn.len as u64;
        s.rip = match s.exec(&insn, next) {
            Ok(Flow::Next) => next,
            Ok(Flow::To(va)) => va,
            Err(stop) => return s.finish(stop),
        };
    }
}

impl Session<'_> {
    fn stack_width(&self) -> Width {
        if self.mode.x64() {
            Width::W64
        } else {
            Width::W32
        }
    }

    fn trigger(&mut self, t: Trigger) {
        // 触发器是"观察到的事实"清单，不是日志：上限防刷屏，也防一条自解码循环把内存吃掉
        if self.triggers.len() < 4096 {
            self.triggers.push(t);
        }
    }

    /// 取指。窗口从 16 往下退，直到落在同一块可执行区域内 —— 退到 1 还失败就是真故障。
    fn fetch(&mut self, at: u64) -> Result<Vec<u8>, Stop> {
        let mut last: Option<Fault> = None;
        for len in (1..=self.budget.insn_window).rev() {
            match self.mem.fetch(at, len) {
                Ok(b) => return Ok(b),
                Err(f) => {
                    if !matches!(f, Fault::Unmapped { .. } | Fault::Straddle { .. }) {
                        return Err(Stop::Memory { at, fault: f });
                    }
                    last = Some(f);
                }
            }
        }
        Err(Stop::Memory {
            at,
            fault: last.unwrap_or(Fault::Unmapped { va: at, len: 1 }),
        })
    }

    fn finish(mut self, stop: Stop) -> Outcome {
        let base = self.image_base;
        let mut dumps = Vec::new();
        for cand in self.mem.dump_candidates(self.budget) {
            if cand.bytes.starts_with(b"MZ") {
                self.trigger(Trigger::InnerImage {
                    va: cand.va,
                    taken: cand.bytes.len() as u64,
                });
            }
            dumps.push(Dump {
                rva: if cand.in_image && cand.va >= base {
                    cand.va - base
                } else {
                    0
                },
                va: cand.va,
                sha256: sha256(&cand.bytes).hex(),
                entropy_permille: (shannon(&cand.bytes) * 1000.0).round().clamp(0.0, 1000.0) as u16,
                in_image: cand.in_image,
                executed: cand.executed,
                bytes: cand.bytes,
            });
        }
        let pools = self
            .mem
            .regions()
            .filter(|r| r.kind == RegionKind::Pool)
            .count();
        Outcome {
            stop,
            mode: self.mode,
            steps: self.steps,
            triggers: self.triggers,
            dumps,
            api_calls: self.api_calls,
            bytes_written: self.mem.bytes_written,
            pools,
            instructions_decoded: self.decoded,
            image_base: self.image_base,
            entry_rva: self.entry_rva,
            rip_at_stop: self.rip,
            exec_on_nonexec: self.mem.exec_on_nonexec,
        }
    }

    // ---- 寄存器 / 操作数 ----
    fn gpr(&self, idx: u8, w: Width) -> u64 {
        w.wrap(self.regs[idx as usize & 15])
    }

    fn set_gpr(&mut self, idx: u8, w: Width, v: u64) {
        let i = idx as usize & 15;
        match w {
            Width::W32 => self.regs[i] = v & 0xFFFF_FFFF,
            Width::W64 => self.regs[i] = v,
            Width::W16 => self.regs[i] = (self.regs[i] & !0xFFFF) | (v & 0xFFFF),
            Width::W8 => self.regs[i] = (self.regs[i] & !0xFF) | (v & 0xFF),
        }
    }

    fn set_gpr8(&mut self, idx: u8, high: bool, v: u64) {
        let i = (idx & 7) as usize;
        self.regs[i] = if high {
            (self.regs[i] & !0xFF00) | ((v & 0xFF) << 8)
        } else {
            (self.regs[i] & !0xFF) | (v & 0xFF)
        };
    }

    fn addr_of(&self, m: &MemRef, next: u64) -> u64 {
        let aw = if m.a32 { Width::W32 } else { Width::W64 };
        let mut a: i64 = m.disp;
        if m.rip {
            a = a.wrapping_add(next as i64);
        }
        if let Some(b) = m.base {
            a = a.wrapping_add(self.gpr(b, aw) as i64);
        }
        if let Some(ix) = m.index {
            let scale = if m.scale == 0 { 1 } else { m.scale as i64 };
            // 不可信样本的 index 寄存器可是任意 64 位值；×scale(1/2/4/8) 必须用
            // wrapping_mul，否则 debug panic / release(panic=abort) 杀进程（DoS）。
            a = a.wrapping_add((self.gpr(ix, aw) as i64).wrapping_mul(scale));
        }
        let u = a as u64;
        let u = if m.a32 { u & 0xFFFF_FFFF } else { u };
        // 段基址只有一个事实：**TEB 挂在本位数的那个段上**。32 位进程是 fs，64 位是 gs
        // （WOW64 例外，我们不做 32-on-64）。原来的写法只认 gs，于是所有 32 位样本的
        // `push dword ptr fs:[0]`（安装 SEH 链，MSVC 每个带 __try 的函数入口都有）
        // 都被算成线性地址 0 —— 量测 277 件真实恶意样本时，`memory_fault@low` 的 37 件
        // 全部倒在 `fs:[0]` / `fs:[edx]`（edx=0）这一类指令上，故障地址精确是 0、12、32
        // 这些小偏移。这不是"访存模型撑不住"，是把一个已存在的 TEB 块忘了接上。
        match m.seg {
            Some(Seg::Fs) | Some(Seg::Gs) => u.wrapping_add(self.mem.layout.teb),
            None => u,
        }
    }

    /// `call rax` / `jmp rax` 形式的 mingw 导入 thunk：寄存器里是从 IAT 槽读出的原始
    /// Hint/Name RVA，真机由加载器改写成函数地址。按原始值反查回 API，避免把 RVA
    /// 当 VA 跳过去（那会 Unmapped，且把"没模拟这个 API"错记成访存故障）。
    fn register_iat_target(&self, src: Option<&Operand>, next: u64) -> Option<(String, String)> {
        let v = self.read_op(src?, next).ok()?;
        self.iat_raw.get(&v).cloned()
    }

    fn read(&self, op: &Operand, next: u64) -> Result<u64, Fault> {
        match op {
            Operand::Rn { idx, w } => Ok(self.gpr(*idx, *w)),
            Operand::R8 { idx, high } => {
                let v = self.regs[(*idx & 7) as usize];
                Ok(if *high { (v >> 8) & 0xFF } else { v & 0xFF })
            }
            Operand::M { w, m } => {
                let va = self.addr_of(m, next);
                let b = self.mem.read_n(va, w.bytes())?;
                Ok(le64(&b))
            }
            Operand::Imm { v, w } => Ok(w.wrap(*v as u64)),
        }
    }

    fn write(&mut self, op: &Operand, v: u64, next: u64) -> Result<(), Stop> {
        match op {
            Operand::Rn { idx, w } => {
                self.set_gpr(*idx, *w, v);
                Ok(())
            }
            Operand::R8 { idx, high } => {
                self.set_gpr8(*idx, *high, v);
                Ok(())
            }
            Operand::M { w, m } => {
                let va = self.addr_of(m, next);
                let exec = self.mem.region_executable(va);
                let n = w.bytes();
                if let Err(f) = self.mem.write(va, &v.to_le_bytes()[..n], self.budget) {
                    return Err(Stop::Memory {
                        at: self.rip,
                        fault: f,
                    });
                }
                if exec {
                    self.trigger(Trigger::SelfDecodingWrite { va, len: n as u64 });
                }
                Ok(())
            }
            Operand::Imm { .. } => Err(Stop::Decode {
                at: self.rip,
                err: DecodeError::Unsupported {
                    two_byte: false,
                    opcode: 0,
                    reg_field: 0,
                    has_modrm: false,
                    why: "内部错误：把立即数当成了目的操作数",
                },
            }),
        }
    }

    fn push_val(&mut self, v: u64, w: Width) -> Result<(), Fault> {
        let n = w.bytes() as u64;
        let sp = self.gpr(RSP, w).wrapping_sub(n);
        self.set_gpr(RSP, w, sp);
        self.mem
            .write(sp, &v.to_le_bytes()[..w.bytes()], self.budget)
    }

    fn pop_val(&mut self, w: Width) -> Result<u64, Fault> {
        let n = w.bytes() as u64;
        let sp = self.gpr(RSP, w);
        let b = self.mem.read_n(sp, w.bytes())?;
        self.set_gpr(RSP, w, sp.wrapping_add(n));
        Ok(le64(&b))
    }

    fn read_cstr(&self, va: u64, max: usize) -> Result<Vec<u8>, Fault> {
        let mut out = Vec::new();
        let mut at = va;
        while out.len() < max {
            let b = self.mem.read_u8(at)?;
            if b == 0 {
                break;
            }
            out.push(b);
            at = at.wrapping_add(1);
        }
        Ok(out)
    }

    fn wide_str(&self, va: u64, max: usize) -> Result<Vec<u8>, Fault> {
        let mut out = Vec::new();
        let mut at = va;
        while out.len() < max {
            let b = self.mem.read_n(at, 2)?;
            let u = u16::from_le_bytes([b[0], b[1]]);
            if u == 0 {
                break;
            }
            // 只保留能写成 ASCII 的部分：模块名本来就是窄字符，宽字符里非 ASCII 的字节丢弃后
            // 仍能与导入表比对（比对失败会停在 Stop::Api，那是诚实的结果）
            if u < 0x80 {
                out.push(u as u8);
            }
            at = at.wrapping_add(2);
        }
        Ok(out)
    }

    /// 给 (模块, 名字) 分配一个稳定桩地址。
    ///
    /// **同一名字必须恒得同一地址**：样本可能解析两次再比较（`if f1 != f2 { 换条路 }`），
    /// 每次给新地址会让它走进真机上不会走的分支。
    fn stub_for(&mut self, dll: &str, name: &str) -> Result<u64, Stop> {
        let key = (dll.to_string(), name.to_string());
        let mut found = None;
        for (va, v) in self.stub_slots.iter() {
            if v == &key {
                found = Some(*va);
                break;
            }
        }
        if let Some(va) = found {
            return Ok(va);
        }
        if self.next_stub >= crate::mem::STUB_SLOTS {
            // 槽用尽：退回旧行为，但**必须可观测**。"256 个槽够用"是个假设，
            // 假设要有反例记录，否则下一轮会把静默降级当成"没有样本需要更多"。
            self.stub_gap = self.stub_gap.saturating_add(1);
            return Err(Stop::Api {
                at: self.rip,
                dll: dll.to_string(),
                name: name.to_string(),
                why: "stub-slots-exhausted",
            });
        }
        let va = self.mem.layout.stub_base + u64::from(self.next_stub) * crate::mem::STUB_STRIDE;
        self.next_stub += 1;
        self.stub_slots.insert(va, key.clone());
        // 让 `call rax` / `jmp rax` 走既有的 IAT 反查通道：那两个分支读的是操作数的**值**，
        // 与这里登记的键同构（`iat_raw` 的键同样是"槽里存的那个数"）。
        self.iat_raw.insert(va, key);
        Ok(va)
    }

    fn synth_string(&mut self, text: &[u8]) -> Result<u64, Stop> {
        let va = self
            .mem
            .alloc(text.len() as u64 + 1, Protect(READ | WRITE), self.budget)
            .map_err(|f| Stop::Memory {
                at: self.rip,
                fault: f,
            })?;
        self.mem
            .write(va, text, self.budget)
            .map_err(|f| Stop::Memory {
                at: self.rip,
                fault: f,
            })?;
        Ok(va)
    }

    fn cond_true(&self, cond: u8) -> bool {
        let (cf, zf, sf, of, pf) = (self.f.cf, self.f.zf, self.f.sf, self.f.of, self.f.pf);
        match cond & 15 {
            0 => of,
            1 => !of,
            2 => cf,
            3 => !cf,
            4 => zf,
            5 => !zf,
            6 => cf || zf,
            7 => !cf && !zf,
            8 => sf,
            9 => !sf,
            10 => pf,
            11 => !pf,
            12 => sf != of,
            13 => sf == of,
            14 => zf || (sf != of),
            _ => !zf && (sf == of),
        }
    }
}

fn le64(b: &[u8]) -> u64 {
    let mut b8 = [0u8; 8];
    b8[..b.len().min(8)].copy_from_slice(&b[..b.len().min(8)]);
    u64::from_le_bytes(b8)
}

fn parity8(v: u8) -> bool {
    (v.count_ones() & 1) == 0
}

// 指令语义与 API 模拟在 emu_exec.rs 里，与本文件同属一个模块（用 include 是为了让
// 类型定义与实现读起来在同一处，同时不把单文件写到一千五百行）。
include!("emu_exec.rs");

#[cfg(test)]
mod reloc_tests {
    use super::*;

    #[test]
    fn dir64_entries_are_patched_by_delta_and_absolute_entries_ignored() {
        let mut image = vec![0u8; 0x2000];
        let slot = |img: &mut Vec<u8>, rva: usize, v: u64| {
            img[rva..rva + 8].copy_from_slice(&v.to_le_bytes());
        };
        slot(&mut image, 0x1000, 0x1_4000_0500);
        slot(&mut image, 0x1010, 0x1_4000_1234);
        // 一个块：page=0x1000，两个 DIR64 项 + 一个 ABSOLUTE 填充项
        let mut reloc = Vec::new();
        reloc.extend_from_slice(&0x1000u32.to_le_bytes());
        reloc.extend_from_slice(&0x0Eu32.to_le_bytes()); // 8 + 3*2
        reloc.extend_from_slice(&((10u16) << 12 | 0x000).to_le_bytes());
        reloc.extend_from_slice(&((10u16) << 12 | 0x010).to_le_bytes());
        reloc.extend_from_slice(&((0u16) << 12 | 0x020).to_le_bytes());

        let delta = 0x1_0000i64 - 0x1_4000_0000i64;
        let st = apply_base_relocations(&mut image, &reloc, delta);
        assert_eq!(st, RelocStats { blocks: 1, applied: 2, skipped: 0 });
        assert_eq!(u64::from_le_bytes(image[0x1000..0x1008].try_into().unwrap()), 0x1_0500);
        assert_eq!(u64::from_le_bytes(image[0x1010..0x1018].try_into().unwrap()), 0x1_1234);
        // 填充项没动
        assert_eq!(u64::from_le_bytes(image[0x1020..0x1028].try_into().unwrap()), 0);
    }

    #[test]
    fn zero_delta_is_a_noop_and_bad_blocks_are_skipped_without_panic() {
        let mut image = vec![0u8; 0x2000];
        image[0x1000..0x1008].copy_from_slice(&0x1400_0500u64.to_le_bytes());
        let before = image.clone();

        // delta=0：连目录都不该碰
        let reloc_good = {
            let mut r = Vec::new();
            r.extend_from_slice(&0x1000u32.to_le_bytes());
            r.extend_from_slice(&0x0Cu32.to_le_bytes());
            r.extend_from_slice(&((10u16) << 12 | 0x000).to_le_bytes());
            r.extend_from_slice(&0u16.to_le_bytes());
            r
        };
        assert_eq!(apply_base_relocations(&mut image, &reloc_good, 0), RelocStats::default());
        assert_eq!(image, before);

        // 块长非法（奇数）：跳过且不 panic
        let mut bad = Vec::new();
        bad.extend_from_slice(&0x1000u32.to_le_bytes());
        bad.extend_from_slice(&0x0Bu32.to_le_bytes());
        bad.extend_from_slice(&0u16.to_le_bytes());
        let st = apply_base_relocations(&mut image, &bad, -1);
        assert_eq!(st, RelocStats { blocks: 0, applied: 0, skipped: 1 });
        assert_eq!(image, before);

        // 项越界（page=0x1fff + off=0xfff，8 字节写不进 0x2000 的镜像）：跳过
        let mut oob = Vec::new();
        oob.extend_from_slice(&0x1FFFu32.to_le_bytes());
        oob.extend_from_slice(&0x0Cu32.to_le_bytes());
        oob.extend_from_slice(&((10u16) << 12 | 0xFFF).to_le_bytes());
        oob.extend_from_slice(&0u16.to_le_bytes());
        let st = apply_base_relocations(&mut image, &oob, -1);
        assert_eq!(st, RelocStats { blocks: 1, applied: 0, skipped: 1 });
        assert_eq!(image, before);
    }

    /// 造一个最小 PE32+：声明基址 0x1_0000（layout 会原样采用），但镜像里的 DIR64 指针
    /// 存的是默认基址 0x1_4000_0000 下的 VA。没有重定位就是个悬空指针，有重定位才会变成
    /// 实际基址 + RVA。整个夹具在内存里生成，不依赖任何外部路径。
    fn minimal_pe(declared_base: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x800];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        b[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        b[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // size of opt
        let opt = coff + 20; // 0x98
        b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry rva
        b[opt + 24..opt + 32].copy_from_slice(&declared_base.to_le_bytes());
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // sect align
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        b[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // size of image
        b[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // size of headers
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // dir count
        let basereloc = opt + 112 + 5 * 8;
        b[basereloc..basereloc + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        b[basereloc + 4..basereloc + 8].copy_from_slice(&0x0Cu32.to_le_bytes());
        // 节表
        let sec = opt + 0xF0;
        b[sec..sec + 6].copy_from_slice(b".data\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // vs
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // va
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes()); // raw ptr
        b[sec + 36..sec + 40].copy_from_slice(&0xC0000040u32.to_le_bytes()); // RW
        let sec2 = sec + 40;
        b[sec2..sec2 + 7].copy_from_slice(b".reloc\0");
        b[sec2 + 8..sec2 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec2 + 12..sec2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        b[sec2 + 16..sec2 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec2 + 20..sec2 + 24].copy_from_slice(&0x600u32.to_le_bytes());
        b[sec2 + 36..sec2 + 40].copy_from_slice(&0x42000040u32.to_le_bytes()); // R, discardable
        // .data 的 RVA 0x1100 处放一个链接期 VA（declared_base + 0x1100）
        b[0x500..0x508].copy_from_slice(&(declared_base + 0x1100).to_le_bytes());
        // .reloc：page=0x1000，一个 DIR64 项 off=0x100 + ABSOLUTE 填充
        b[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
        b[0x604..0x608].copy_from_slice(&0x0Cu32.to_le_bytes());
        b[0x608..0x60A].copy_from_slice(&((10u16) << 12 | 0x100).to_le_bytes());
        b
    }

    /// 最小 **PE32**：入口点落在一个只有 RW、**没有 MEM_EXECUTE** 的节里，
    /// 页内一条 `ret`。用来钉 DEP OptIn 的判据（见 `Mem::exec_relaxed`）：
    ///
    /// - 32 位 + 未声明 NX_COMPAT ⇒ 真机 DEP 未启用 ⇒ 必须能取指；
    /// - 32 位 + 声明 NX_COMPAT   ⇒ 真机 DEP 启用 ⇒ 必须停 `ExecDenied`；
    /// - 64 位（用 `minimal_pe`，同样 RW 节 + 同一位入口）⇒ DEP 强制启用 ⇒ 必须停。
    ///
    /// 三条互为反例：任何一条放宽到别的格子上，测试就会红。
    fn minimal_pe32_rw_entry(nx_compat: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes()); // I386
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        b[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // size of opt
        b[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE
        let opt = coff + 20; // 0x98
        b[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes()); // PE32
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry rva
        b[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // image base
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // sect align
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // size of headers
        b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem = CUI
        b[opt + 70..opt + 72].copy_from_slice(&if nx_compat { 0x0100u16 } else { 0 }.to_le_bytes());
        b[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // dir count
        let sec = opt + 0xE0;
        b[sec..sec + 6].copy_from_slice(b".data\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // vsize
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // va
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        // 0xC0000040 = CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE，**无 MEM_EXECUTE**
        b[sec + 36..sec + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());
        b[0x200] = 0xC3; // ret
        b
    }

    /// DEP 是 OptIn：32 位 + 未声明 NX_COMPAT 的进程在真机上可以在 RW 页取指。
    /// 放行必须计数，否则下一步会把"我们的宽松"读成"样本的行为"。
    #[test]
    fn dep_off_lets_a_pe32_run_from_a_read_write_entry() {
        let file = minimal_pe32_rw_entry(false);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let out = emulate(&view, &file, &crate::mem::Budget::default());
        assert!(
            !matches!(out.stop, Stop::Memory { fault: Fault::ExecDenied { .. }, .. }),
            "32 位 + 无 NX_COMPAT 不该停在 ExecDenied，实际 {:?}",
            out.stop
        );
        assert!(
            out.exec_on_nonexec >= 1,
            "放宽过就必须计数，实际 {}",
            out.exec_on_nonexec
        );
    }

    /// 同一样本只要声明 NX_COMPAT，真机就启用 DEP —— 必须停回 `ExecDenied`。
    #[test]
    fn dep_on_stops_a_pe32_at_the_same_read_write_entry() {
        let file = minimal_pe32_rw_entry(true);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let out = emulate(&view, &file, &crate::mem::Budget::default());
        match out.stop {
            Stop::Memory { fault: Fault::ExecDenied { .. }, .. } => {}
            other => panic!("声明 NX_COMPAT 后必须停 ExecDenied，实际 {other:?}"),
        }
        assert_eq!(out.exec_on_nonexec, 0, "DEP 启用时不许有放宽计数");
    }

    /// 64 位进程 DEP 强制启用，即使未声明 NX_COMPAT 也不许放宽。
    /// `minimal_pe` 的 `.data` 同样是 RW 且入口在 0x1000 —— 形态与上一条完全相同，只差位数。
    #[test]
    fn dep_is_always_on_for_pe32plus_even_without_nx_compat() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        assert_eq!(view.info.dll_characteristics & 0x0100, 0, "fixture 必须无 NX_COMPAT");
        let out = emulate(&view, &file, &crate::mem::Budget::default());
        match out.stop {
            Stop::Memory { fault: Fault::ExecDenied { .. }, .. } => {}
            other => panic!("64 位必须停 ExecDenied，实际 {other:?}"),
        }
        assert_eq!(out.exec_on_nonexec, 0);
    }

    /// 最小 PE32，单节 `.text`（RWX），入口 RVA 0x1000，数据区从 RVA 0x2000 起。
    /// 专供 Moffs（A0-A3）两只方向的判据：代码与初值都可由调用方给定。
    fn pe32_code(code: &[u8], data: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x2200];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes()); // I386
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        b[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // size of opt
        b[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes()); // PE32
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry rva
        b[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // sect align
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        b[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // size of image
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // size of headers
        b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem = CUI
        b[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // dir count
        let sec = opt + 0xE0;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 8..sec + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // vsize
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // va
        b[sec + 16..sec + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // raw size
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        // 0xE0000020 = CNT_CODE | MEM_EXECUTE | MEM_READ | MEM_WRITE
        b[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes());
        b[0x200..0x200 + code.len()].copy_from_slice(code);
        b[0x1200..0x1200 + data.len()].copy_from_slice(data);
        b
    }

    /// A1（`mov eax, [绝对地址]`）读到的值必须真的进 EAX。
    ///
    /// 修复前 `Op::Moffs(ToAcc)` 把内存操作数取成 `insn.dst`——而 ToAcc 的 dst 正是
    /// 累加器，于是这一条退化为"读 EAX 再写回 EAX"的空操作：不报错、不触发 stop，
    /// EAX 保留上一条指令的残留值。夹具把读到的值直接当跳转目标，
    /// 读被吞掉就会跳到 0（`Unmapped { va: 0 }`），读对了会落到 0x1020 的 `ret`。
    #[test]
    fn a1_moffs_read_reaches_eax() {
        // 0x1000: A1 00 20 40 00   mov eax, [0x00402000]
        // 0x1005: FF E0            jmp eax        → 0x00401020: C3 ret
        let mut code = vec![0xA1, 0x00, 0x20, 0x40, 0x00, 0xFF, 0xE0];
        code.resize(0x21, 0x90);
        code[0x20] = 0xC3;
        let mut data = vec![0u8; 4];
        data[0..4].copy_from_slice(&0x0040_1020u32.to_le_bytes());
        let file = pe32_code(&code, &data);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let out = emulate(&view, &file, &crate::mem::Budget::default());
        assert!(
            !matches!(out.stop, Stop::Memory { fault: Fault::Unmapped { va: 0, .. }, .. }),
            "A1 读被吞掉了：EAX 没拿到 [0x402000]，跳到了 0（实际 {:?}）",
            out.stop
        );
        assert!(
            matches!(out.stop, Stop::Halted { halt: Halt::ReturnedToSentinel, .. }),
            "应当正常返回到哨兵（实际 {:?}）",
            out.stop
        );
    }

    /// A3（`mov [绝对地址], eax`）写下的值必须真的落进镜像。
    /// 数据区初值故意是 0：写没生效时 A1 读回 0，随后 `jmp eax` 落到 0。
    #[test]
    fn a3_moffs_write_lands_in_the_image() {
        // 0x1000: B8 20 10 40 00   mov eax, 0x00401020
        // 0x1005: A3 00 20 40 00   mov [0x00402000], eax
        // 0x100A: A1 00 20 40 00   mov eax, [0x00402000]
        // 0x100F: FF E0            jmp eax
        let mut code = vec![
            0xB8, 0x20, 0x10, 0x40, 0x00, 0xA3, 0x00, 0x20, 0x40, 0x00, 0xA1, 0x00, 0x20, 0x40,
            0x00, 0xFF, 0xE0,
        ];
        code.resize(0x21, 0x90);
        code[0x20] = 0xC3;
        let file = pe32_code(&code, &[0u8; 4]);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let out = emulate(&view, &file, &crate::mem::Budget::default());
        assert!(
            !matches!(out.stop, Stop::Memory { fault: Fault::Unmapped { va: 0, .. }, .. }),
            "A3 写没落进镜像：读回 0，跳到了 0（实际 {:?}）",
            out.stop
        );
        assert!(
            matches!(out.stop, Stop::Halted { halt: Halt::ReturnedToSentinel, .. }),
            "应当正常返回到哨兵（实际 {:?}）",
            out.stop
        );
    }

    /// 桩地址的两条契约：**同名恒同址**、**异名不同址**。
    ///
    /// 前者防止样本"解析两次再比较地址"走进真机上不存在的分支；后者防止两个不同
    /// API 共用一个地址。第三条更隐蔽：桩必须登记进 `iat_raw` —— `call rax` 靠那张表
    /// 认人，漏登记会让样本的间接调用落到桩页的 `int3` 上。
    #[test]
    fn stub_addresses_are_stable_and_distinct() {
        let file = pe32_code(&[0xC3], &[0u8; 4]);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let budget = crate::mem::Budget::default();
        let p = prepare(&view, &file, &budget).expect("prepare");
        let mut s = bare_session(p, file.as_slice(), &budget, 0x1000);
        let a1 = s.stub_for("kernel32.dll", "VirtualAlloc").expect("slot");
        let a2 = s.stub_for("kernel32.dll", "VirtualAlloc").expect("slot");
        let b = s.stub_for("kernel32.dll", "VirtualFree").expect("slot");
        assert_eq!(a1, a2, "同一个名字两次解析必须得到同一地址");
        assert_ne!(a1, b, "不同名字不能共用一个地址");
        let base = s.mem.layout.stub_base;
        let end = base + crate::mem::STUB_PAGE_BYTES as u64;
        assert!(
            (base..end).contains(&a1) && (base..end).contains(&b),
            "桩地址必须落在桩页 [{base:#x}, {end:#x}) 内，实际 {a1:#x} / {b:#x}"
        );
        assert_eq!(
            s.iat_raw.get(&a1).map(|(d, n)| (d.as_str(), n.as_str())),
            Some(("kernel32.dll", "VirtualAlloc")),
            "桩必须登记进 iat_raw，否则 `call rax` 认不到它"
        );
    }

    #[test]
    fn prepare_relocates_a_moved_image_base() {
        // 声明基址不对齐 0x10000，layout 会拒绝它并退回规范基址 0x1_4000_0000。
        // 镜像里的指针是链接期 VA（0x14_0000_0001 + RVA），必须靠 .reloc 减去 1 才自洽。
        let file = minimal_pe(0x14_0000_0001);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let p = prepare(&view, &file, &crate::mem::Budget::default()).expect("prepare");
        assert_eq!(p.image_base, 0x1_4000_0000); // 被 layout 挪到规范基址
        let v = p.mem.read_u64(p.image_base + 0x1100).expect("relocated slot");
        assert_eq!(v, p.image_base + 0x1100);
    }

    #[test]
    fn prepare_without_a_moved_base_leaves_the_pointer_alone() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let p = prepare(&view, &file, &crate::mem::Budget::default()).expect("prepare");
        let v = p.mem.read_u64(p.image_base + 0x1100).expect("slot");
        // delta=0：链接期 VA 原样保留（正是真实 mingw 样本的情况）
        assert_eq!(v, 0x1_4000_1100);
    }

    /// 用最小 PE 造一个可调用的 Session，字段与 emulate() 里的构造逐项相同。
    /// 注意这里不压入口哨兵、不跑循环 —— 只调单条 exec/addr_of，栈自洽用不上。
    fn bare_session<'a>(
        p: Prepared,
        file: &'a [u8],
        budget: &'a crate::mem::Budget,
        entry_rva: u64,
    ) -> Session<'a> {
        Session {
            mode: p.mode,
            rip: p.entry,
            df: false,
            f: Flags::default(),
            steps: 0,
            decoded: 0,
            triggers: Vec::new(),
            api_calls: BTreeMap::new(),
            cursor: 0,
            oep_seen: false,
            mem: p.mem,
            regs: [0; 16],
            iat: p.iat,
            iat_raw: p.iat_raw,
            stub_slots: p.stub_slots,
            next_stub: 0,
            stub_gap: 0,
            last_error: 0,
            process_handles: BTreeMap::new(),
            next_process_handle: 0x0000_1000,
            process_identities: BTreeMap::new(),
            toolhelp_handle: 0,
            toolhelp_index: 0,
            file,
            budget,
            image_base: p.image_base,
            entry_rva,
            next_tls: 0,
            fls: [None; 128],
            next_fls: 0,
            xmm: [[0u8; 16]; 16],
            x87_cw: 0x037F,
        }
    }

    fn blank_insn(op: crate::decode::Op, w: Width) -> Insn {
        Insn {
            op,
            len: 1,
            w,
            dst: None,
            src: None,
            src2: None,
            cond: 0,
            rel: 0,
            rep: None,
            lock: false,
            str_w: Width::W8,
        }
    }

    #[test]
    fn hostile_arithmetic_never_panics_the_scanner() {
        // 这三处曾在 debug panic / release(panic=abort) 杀进程 —— 扫描不可信文件时
        // 就是 DoS。逐条构造恶意能控制的极值，断言"跑完不 panic"而不是断言结果值：
        // count>operand_size 属 SDM 未定义区，能证的就是不崩 + n<=bits 的语义不变。
        use crate::decode::{MemRef, Operand, ShiftKind};
        let budget = crate::mem::Budget::default();
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let entry_rva = view.info.address_of_entry_point as u64;

        // (1) 16 位 SHLD，count=31（>16）：曾触发 `bits - n` u32 下溢。
        {
            let p = prepare(&view, &file, &budget).expect("prepare");
            let mut s = bare_session(p, &file, &budget, entry_rva);
            s.regs[RAX as usize] = 0xABCD;
            let mut i = blank_insn(Op::Shift(ShiftKind::Shld), Width::W16);
            i.dst = Some(Operand::Rn { idx: RAX, w: Width::W16 });
            i.src = Some(Operand::Rn { idx: RBX, w: Width::W16 });
            i.src2 = Some(Operand::Imm { v: 31, w: Width::W8 });
            let _ = s.exec(&i, s.rip + 1); // 不 panic 即过；结果值在未定义区
        }
        // (2) 16 位 SHL，count=31：`bits - n` 下溢的第二条路径（CF 计算）。
        {
            let p = prepare(&view, &file, &budget).expect("prepare");
            let mut s = bare_session(p, &file, &budget, entry_rva);
            s.regs[RAX as usize] = 0xABCD;
            let mut i = blank_insn(Op::Shift(ShiftKind::Shl), Width::W16);
            i.dst = Some(Operand::Rn { idx: RAX, w: Width::W16 });
            i.src2 = Some(Operand::Imm { v: 31, w: Width::W8 });
            let _ = s.exec(&i, s.rip + 1);
        }
        // (3a) IMUL r64：两个接近 i64::MAX 的值相乘，曾 i64 乘法溢出。
        {
            let p = prepare(&view, &file, &budget).expect("prepare");
            let mut s = bare_session(p, &file, &budget, entry_rva);
            s.regs[RAX as usize] = i64::MAX as u64;
            s.regs[RBX as usize] = i64::MAX as u64;
            let mut i = blank_insn(Op::ImulRm, Width::W64);
            i.dst = Some(Operand::Rn { idx: RAX, w: Width::W64 });
            i.src = Some(Operand::Rn { idx: RBX, w: Width::W64 });
            let _ = s.exec(&i, s.rip + 1);
        }
        // (3b) 大 index × scale 寻址：曾 `gpr as i64 * scale` 溢出。
        {
            let p = prepare(&view, &file, &budget).expect("prepare");
            let s = bare_session(p, &file, &budget, entry_rva);
            let mut m = MemRef {
                base: None,
                index: Some(RCX),
                scale: 8,
                disp: 0,
                rip: false,
                a32: false,
                seg: None,
            };
            let _ = s.addr_of(&m, s.rip); // 全 0 寄存器时不溢出，下面塞极值
            m.index = Some(RBX);
            // 用 exec 塞寄存器值更直接：另造一个 session
            let p2 = prepare(&view, &file, &budget).expect("prepare");
            let mut s2 = bare_session(p2, &file, &budget, entry_rva);
            s2.regs[RBX as usize] = i64::MAX as u64;
            let va = s2.addr_of(&m, s2.rip);
            let _ = va; // 关键：addr_of 不 panic
        }
    }

    #[test]
    fn openprocess_handle_is_bound_to_the_target_pid_for_terminate() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let budget = crate::mem::Budget::default();
        let p = prepare(&view, &file, &budget).expect("prepare");
        let mut s = bare_session(p, &file, &budget, 0x1000);

        let h = s.note_process_handle_open(4242, 0x0001);
        assert_ne!(h, s.next_subject_handle(), "进程句柄不能与自读文件句柄撞车");
        assert_eq!(s.resolve_process_target(h), Some(4242));
        assert_eq!(s.resolve_process_target(0xFFFF_FFFF), None);
        assert!(s.triggers.iter().any(|t| matches!(
            t,
            Trigger::ProcessHandleOpened { pid: 4242, .. }
        )));
    }

    #[test]
    fn process32_entry_uses_the_documented_abi_layout() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let budget = crate::mem::Budget::default();
        let p = prepare(&view, &file, &budget).expect("prepare");
        let sp = p.sp_init;
        let mut s = bare_session(p, &file, &budget, 0x1000);

        // index 4 = avp.exe：短名只在动态身份绑定里出现，不做静态字节搜索。
        let a = sp - 0x400;
        s.write_toolhelp_entry(a, 4, false).expect("write PROCESSENTRY32A");
        let b = s.mem.read_n(a, 304).expect("read back");
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 304);
        assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 2336);
        assert_eq!(&b[44..52], b"avp.exe\0");

        let w = sp - 0x800;
        s.write_toolhelp_entry(w, 4, true).expect("write PROCESSENTRY32W");
        let b = s.mem.read_n(w, 568).expect("read back");
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 568);
        assert_eq!(&b[44..60], b"a\0v\0p\0.\0e\0x\0e\0\0\0");
        assert_eq!(s.process_identities.get(&2336).map(String::as_str), Some("avp.exe"));
        assert!(s.triggers.iter().any(|t| matches!(
            t,
            Trigger::ProcessIdentityObserved { pid: 2336, name, .. } if name == "avp.exe"
        )));
    }

    fn call_with_args(s: &mut Session<'_>, dll: &str, name: &str, sp: u64, args: [u64; 4]) {
        s.regs[RSP as usize] = sp;
        s.push_val(HALT_MARK, Width::W64).expect("push sentinel");
        s.regs[RCX as usize] = args[0];
        s.regs[RDX as usize] = args[1];
        s.regs[8] = args[2];
        s.regs[9] = args[3];
        let _ = s.call_api(dll, name);
    }

    #[test]
    fn toolhelp_enumeration_to_terminate_closes_the_identity_chain() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let budget = crate::mem::Budget::default();
        let p = prepare(&view, &file, &budget).expect("prepare");
        let sp = p.sp_init;
        let mut s = bare_session(p, &file, &budget, 0x1000);
        let out = sp - 0x1000;

        call_with_args(&mut s, "kernel32.dll", "CreateToolhelp32Snapshot", sp, [2, 0, 0, 0]);
        let snap = s.gpr(RAX, Width::W64);
        assert_eq!(snap, s.toolhelp_handle);
        call_with_args(&mut s, "kernel32.dll", "Process32FirstW", sp, [snap, out, 0, 0]);
        for _ in 0..4 {
            call_with_args(&mut s, "kernel32.dll", "Process32NextW", sp, [snap, out, 0, 0]);
        }
        assert_eq!(s.process_identities.get(&2336).map(String::as_str), Some("avp.exe"));

        // 样本完全不比较字符串：直接对枚举到的 PID 开句柄并终止。
        call_with_args(&mut s, "kernel32.dll", "OpenProcess", sp, [1, 0, 2336, 0]);
        let proc_handle = s.gpr(RAX, Width::W64);
        call_with_args(&mut s, "kernel32.dll", "TerminateProcess", sp, [proc_handle, 1, 0, 0]);
        assert!(s.triggers.iter().any(|t| matches!(
            t,
            Trigger::ProcessTerminateRequested { pid: Some(2336), .. }
        )));
    }

    #[test]
    fn process_name_candidate_uses_the_same_long_string_gate() {
        let file = minimal_pe(0x1_4000_0000);
        let view = r6_pe::PeView::parse(&file).expect("fixture must parse");
        let budget = crate::mem::Budget::default();
        let p = prepare(&view, &file, &budget).expect("prepare");
        let mut s = bare_session(p, &file, &budget, 0x1000);

        s.note_process_name_candidate(b"avp\0", "strncmp");
        assert!(s.triggers.is_empty(), "3 字母短名是随机碰撞，不进候选");

        s.note_process_name_candidate(b"Kaspersky Antivirus\0", "strncmp");
        assert!(s.triggers.iter().any(|t| matches!(
            t,
            Trigger::ProcessNameCandidate { name, source: "strncmp", .. }
                if name == "Kaspersky Antivirus"
        )));
    }
}
