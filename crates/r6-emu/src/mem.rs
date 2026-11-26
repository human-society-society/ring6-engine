//! 仿真内存模型（§7.7.4）。
//!
//! # 为什么这里要"忠实于故障"，而不是"宽容于样本"
//!
//! 仿真器最容易犯的错不是崩，而是**编出一条现实中根本不存在的执行轨迹**：写入只读节就当没事发生、
//! 跳到不可执行页就当能执行、REP 计次当成 0 —— 每一种"宽容"都会让后面 S2 复扫看到一份真机上取不到
//! 的内存，于是命中变成"我们的仿真器造的"，而不是"样本自己解出来的"。所以本模块的规则是：
//!
//! 1. **权限按页判**，越界/无写权/无执行权一律 `Fault`，由上层翻译成 `Stop` 的一个具名变体；
//!    真实 CPU 在这里会 #PF，我们就在这里停，并记下停在哪。
//! 2. **地址空间由我们分配**，不是"样本说多少就多少"：镜像基址在合理时用声明值（加壳 stub 里
//!    大量 `mov eax, 0x401xxx` 这类**硬编码自身地址**，换了基址就等于改了它的程序），不合理时退回
//!    规范基址并留痕；栈/池/PEB 的位置由 `layout` 算出且**必须互不相交**，相交就拒仿真。
//! 3. **一切计数都有上限**。写日志、区域数、池字节、dump 长度全是预算项；超了就 `Fault::Budget`。
//!    没有上限的仿真器等于给扫描线程开了一个 DoS 入口，而全盘扫描正在跑。
//! 4. **没有 `unsafe`**（crate 级 `forbid`）。这一层承诺的是"不创建进程、不分配真内存执行、
//!    不调用真 syscall"，那条承诺可以由"整个 crate 一个 unsafe 都没有"机器检查，
//!    不需要读者相信注释。

use std::collections::BTreeMap;

/// 页保护位。用位而不是枚举：`RW -> RX` 这类升级正是脱壳信号本身，需要能组合比较。
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const EXEC: u8 = 4;

/// 动态解析桩页的大小，与每个桩地址占用的步长。
///
/// 一页 4096 / 16 = 256 个槽。为什么不是"每个名字一页"：真机上相邻导出地址也不同，
/// 但样本对两个解析结果做**差值**或**相等**比较的极罕见；16 字节足以让任意两个名字
/// 不共地址，又不需要为一次仿真映射几百页。槽用尽时退回旧行为（停机 + 计数），
/// 不静默复用地址。
pub const STUB_PAGE_BYTES: usize = 0x1000;
pub const STUB_STRIDE: u64 = 0x10;
pub const STUB_SLOTS: u32 = (STUB_PAGE_BYTES as u32) / (STUB_STRIDE as u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protect(pub u8);

impl Protect {
    pub const fn none() -> Self {
        Protect(0)
    }
    pub const fn read(self) -> bool {
        self.0 & READ != 0
    }
    pub const fn write(self) -> bool {
        self.0 & WRITE != 0
    }
    pub const fn exec(self) -> bool {
        self.0 & EXEC != 0
    }
    /// `from -> to` 是不是一次"执行权升级"——§7.7.4 的 dump 触发条件之一，也是 §7.8.2
    /// 观测点里 "RW→RX 转换 = 脱壳信号" 的静态对应物。
    pub const fn upgrades_exec(from: Protect, to: Protect) -> bool {
        !from.exec() && to.exec()
    }
    pub const fn tag(self) -> &'static str {
        // 注意：这里不能用 `match self.0 { READ => … }` —— `READ` 出现在模式位置是**绑定**
        // 而不是常量比较（要比较得写 `Self::READ` 之类的全路径），写成绑定会让第一条臂吞掉
        // 所有值、后面的臂全部不可达，而编译器的"unreachable pattern"就是它自己发现的证据。
        let (r, w, x) = (self.read(), self.write(), self.exec());
        match (r, w, x) {
            (false, false, false) => "---",
            (true, false, false) => "R--",
            (false, true, false) => "-W-",
            (true, true, false) => "RW-",
            (false, false, true) => "--X",
            (true, false, true) => "R-X",
            (false, true, true) => "-WX",
            (true, true, true) => "RWX",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// 文件镜像（含头）：原始内容来自文件，差分就是"脱壳解出来的东西"
    Image,
    Stack,
    /// 仿真里 VirtualAlloc/HeapAlloc 出来的块
    Pool,
    /// 我们伪造的 PEB/TEB 块（反沙箱查询的落点，见 `api.rs`）
    Sys,
    /// 动态解析桩页：`GetProcAddress` 给导入表外名字的落点。只可执行、不可读写，
    /// 内容全是 `int3`。真的跑进去说明登记漏了，那时会停在一条明确的 decode/halt 上，
    /// 而不是被记成"样本跳到了野地址"。
    Stub,
}

#[derive(Debug)]
pub struct Region {
    pub va: u64,
    pub kind: RegionKind,
    pub protect: Protect,
    pub data: Vec<u8>,
    /// 被取指执行过（决定它是否成为 dump 候选）
    pub executed: bool,
    /// 被写过
    pub written: bool,
}

impl Region {
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    pub fn contains(&self, va: u64, len: u64) -> bool {
        // 减法和加法都判：只有 va 落在范围内不代表整段落在范围内
        va >= self.va && (va - self.va) + len <= self.len()
    }
    pub fn end(&self) -> u64 {
        self.va + self.len()
    }
}

/// 内存层能表达的故障。每个变体只对应**一种补救**（与 §6.6 的账本错误分类同一纪律）：
/// `Range`/`Denied` 说明样本自己越了界，`Budget` 说明是我们的上限到了，
/// `Exhausted` 说明池分配不出来。把三者合成一个"访问失败"，报告里就分不出
/// "这个样本在做坏事"和"我们的预算太小"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// 访问没有对应区域的地址（未映射）
    Unmapped { va: u64, len: u64 },
    /// 跨区访问：一段读/写横跨两个区域（真实 CPU 也会 #PF，但我们必须知道它跨了）
    Straddle { va: u64, len: u64 },
    /// 权限不足
    Denied {
        va: u64,
        len: u64,
        protect: Protect,
        need: &'static str,
    },
    /// 取指落到不可执行页
    ExecDenied { va: u64, protect: Protect },
    /// 预算用尽：`kind` 说要紧的那个数字
    Budget {
        kind: &'static str,
        used: u64,
        limit: u64,
    },
}

/// 写日志的一条：区域基址 + 区内偏移 + 长度。保留区域基址是为了 dump 时能定位回 VA。
/// 键必须是**当前**的区域基址：`carve` 拆区时会把它名下的日志一起重挂（见 `carve`），
/// 否则旧基址一消失，那些写记录就成孤儿，而"取回的字节"会跟着一起消失。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    base: u64,
    off: u64,
    len: u64,
}

pub const MAX_SPANS: usize = 8192;
pub const MAX_REGIONS: usize = 512;

/// 一次仿真的预算。全是**计数**，没有墙钟——墙钟会让"同一输入同一判决"失效（§7.9.1 的
/// 确定性前提），而回溯重放/灰度对比/取证复算全靠这条。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// 取指的字节数上限（解码一条指令最多看这么长）
    pub insn_window: usize,
    pub max_steps: u64,
    pub max_pool_bytes: u64,
    pub max_image_bytes: u64,
    pub max_write_ops: u64,
    pub max_rep_bytes: u64,
    pub max_api_calls: u64,
    pub max_dump_regions: usize,
    pub max_dump_bytes: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            insn_window: 16,
            max_steps: 400_000,
            max_pool_bytes: 32 << 20,
            max_image_bytes: 32 << 20,
            max_write_ops: 200_000,
            max_rep_bytes: 4 << 20,
            max_api_calls: 20_000,
            max_dump_regions: 64,
            max_dump_bytes: 8 << 20,
        }
    }
}

/// 地址空间布局。全部由 `layout` 计算，杜绝"样本的 ImageBase 撞上我们的栈"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub image_base: u64,
    pub image_size: u64,
    pub stack_base: u64,
    pub stack_size: u64,
    /// 栈顶初值（SP 从这里往下长）
    pub sp_init: u64,
    pub pool_base: u64,
    pub pool_end: u64,
    pub peb: u64,
    pub teb: u64,
    /// 动态解析桩页基址（一页，只可执行）。
    ///
    /// `GetProcAddress` 对合成模块里**不在导入表**的名字，返回这一页上的一个稳定槽位，
    /// 真机语义是"加载器给了你一个函数地址"。我们不给真实函数体，但必须给一个
    /// 可执行、同名字恒同地址的落点：样本会把解出来的地址存起来、比较、间接调用。
    /// 返回 NULL 等于替样本决定"解析失败"，而真机上这些名字（VirtualAlloc 等）是存在的 ——
    /// 量测里 16 件恶意样本就停在这一次调用上（`resolve_gap`）。
    pub stub_base: u64,
}

fn round_up(x: u64, align: u64) -> u64 {
    let a = if align == 0 { 1 } else { align };
    x.div_ceil(a) * a
}

/// 计算布局。`declared_base` 是文件声明的 ImageBase；只有它对齐、非 0、且与保留区不相交时才用。
/// 退回规范基址时必须让调用方知道（`Relocated` 留痕），否则"脱壳成功"与"地址被我们挪过"
/// 在两可重放的轨迹里看着一样。
pub fn layout(x64: bool, declared_base: u64, image_size: u64, b: &Budget) -> Result<Layout, Fault> {
    if image_size == 0 || image_size > b.max_image_bytes {
        return Err(Fault::Budget {
            kind: "image_bytes",
            used: image_size,
            limit: b.max_image_bytes,
        });
    }
    let canonical = if x64 { 0x0001_4000_0000 } else { 0x0040_0000 };
    // 保留区放在镜像之上：栈 1 MiB、池到 top-0x1000 为止
    let top: u64 = if x64 {
        0x0000_7fff_ffff_f000
    } else {
        0x7ff0_0000
    };
    let stack_size: u64 = 1 << 20;

    let attempt = |base: u64| -> Option<Layout> {
        let img_end = base.checked_add(image_size)?;
        let stack_base = round_up(
            img_end.max(if x64 { 0x1_0000_0000 } else { 0x0100_0000 }),
            0x1_0000,
        );
        let stack_end = stack_base.checked_add(stack_size)?;
        let pool_base = round_up(stack_end, 0x1_0000);
        let pool_end = top.checked_sub(0x2_0000)?;
        // 桩页紧贴 PEB 之下：`[pool_end, top)` 之间有 0x20000 空隙，取最后一页。
        // 放在池之**上**而非池内，是为了让 `alloc` 的边界检查天然挡住池块爬进桩页。
        let stub_base = top.checked_sub(0x1_0000)?;
        // 顺序检查：img < stack < pool < stub < sys，任何一段重叠都算这个 base 不可用
        if img_end > stack_base || stack_end > pool_base || pool_end <= pool_base || stub_base < pool_end
        {
            return None;
        }
        Some(Layout {
            image_base: base,
            image_size,
            stack_base,
            stack_size,
            sp_init: stack_end - 0x100,
            pool_base,
            pool_end,
            peb: top,
            teb: top + 0x1000,
            stub_base,
        })
    };

    let usable_declared = declared_base != 0
        && declared_base.is_multiple_of(0x1_0000)
        && declared_base < (if x64 { 1 << 47 } else { 1u64 << 32 });
    if usable_declared {
        if let Some(l) = attempt(declared_base) {
            return Ok(l);
        }
    }
    attempt(canonical).ok_or(Fault::Unmapped {
        va: canonical,
        len: image_size,
    })
}

/// 仿真地址空间。
#[derive(Debug)]
pub struct Mem {
    regions: BTreeMap<u64, Region>,
    pub layout: Layout,
    next_pool: u64,
    pub write_ops: u64,
    pub bytes_written: u64,
    spans: Vec<Span>,
    pub max_spans: usize,
    /// 写日志合并后仍溢出：之后只保留区域级 `written` 标志，不再记录精确区间。
    /// `dump_candidates` 会对这类区域按整块交候选（可能带噪声，但不会丢产物）。
    pub spans_overflow: bool,
    /// 每次 `alloc` 时样本**申请**的范围（申请基址 → 申请结束）。
    ///
    /// 不放进 `Region`：`carve` 会因为保护位改动把一块拆成三片，而"样本申请了多大"
    /// 是那次调用的事实，不随拆分改变。页对齐提交之后，只有靠它才能把池的 dump
    /// 收在"样本真正要的那一段"—— 否则每个池都要多交 4 KiB 零，取回块与原件
    /// 的哈希比对就再也对不上了（申请 0x48 的池，哈希覆盖的是 0x1000）。
    pool_requested: BTreeMap<u64, u64>,
    /// **DEP 未启用**时为 true：取指不再要求 EXEC 位。
    ///
    /// 真机语义（2026-11-26 量测驱动）：DEP 是 OptIn —— 只有显式声明
    /// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` 的 **32 位** 进程才启用；64 位进程强制启用。
    /// 所以「32 位 + 未声明 NX_COMPAT」的样本在真机上可以在 RW 页取指，
    /// 而我们一律要求 EXEC 位，会把这类样本记成 `ExecDenied` ——
    /// 量测里 16 件恶意样本（9 件 ASPack、EP 落在只有 RW 的 `.aspack` 节）全部如此。
    ///
    /// 放宽不是宽容，是**忠实**；但每一次放宽都必须可观测（`exec_on_nonexec`），
    /// 否则又会变成"静默把我们的宽松当样本的事实"。
    pub exec_relaxed: bool,
    /// 在不可执行页上成功取指的指令数。`exec_relaxed=false` 时恒为 0。
    pub exec_on_nonexec: u64,
}

impl Mem {
    /// 按布局建出镜像 + 栈 + PEB/TEB 三块系统区。镜像内容由调用方给（`load_image` 负责填充）。
    pub fn new(ly: Layout, image: Vec<u8>) -> Self {
        let mut m = Self {
            regions: BTreeMap::new(),
            layout: ly,
            next_pool: ly.pool_base,
            write_ops: 0,
            bytes_written: 0,
            spans: Vec::new(),
            max_spans: MAX_SPANS,
            spans_overflow: false,
            pool_requested: BTreeMap::new(),
            exec_relaxed: false,
            exec_on_nonexec: 0,
        };
        m.insert(Region {
            va: ly.image_base,
            kind: RegionKind::Image,
            protect: Protect(READ | WRITE),
            data: image,
            executed: false,
            written: false,
        });
        m.insert(Region {
            va: ly.stack_base,
            kind: RegionKind::Stack,
            protect: Protect(READ | WRITE),
            data: vec![0; ly.stack_size as usize],
            executed: false,
            written: false,
        });
        // PEB/TEB 先给零页，再把几个"自洽"的字段填成 layout 推出的固定值：
        // TEB+0x08 StackBase、+0x10 StackLimit、+0x30 Self、+0x60 PEB。
        // mingw CRT 启动会走 gs:[off] 读 TEB 拿栈基址/PEB，全零会让下一次解引用落到
        // 地址 0 附近（我们这里必然 Unmapped），而真实进程这些字段永远指向有效的自身结构。
        // 值全部来自 layout，没有时钟/随机，确定性不变。
        // 块大小按**真实 TEB 尺寸**给，不是"够填我们认识的那四个字段就行"：
        // x64 的 TEB 有 0x1838 字节，编译器为 `__declspec(thread)` 发出的访问是
        // `mov rax, gs:[0x1480 + idx*8]`（TlsSlots 就在 +0x1480）。只给 0x2000 的话，
        // 那个偏移落在块外 —— 量测里表现为 `Unmapped { va: teb+0x1480 }`，
        // 看上去像"样本越界"，实际是我们的 TEB 建小了。给 PEB 0x1000 + TEB 0x3000。
        let mut sys = vec![0u8; 0x4000];
        let t = (ly.teb - ly.peb) as usize;
        sys[t + 0x08..t + 0x10].copy_from_slice(&ly.stack_base.to_le_bytes());
        sys[t + 0x10..t + 0x18].copy_from_slice(&(ly.stack_base - ly.stack_size).to_le_bytes());
        sys[t + 0x30..t + 0x38].copy_from_slice(&ly.teb.to_le_bytes());
        sys[t + 0x60..t + 0x68].copy_from_slice(&ly.peb.to_le_bytes());
        m.insert(Region {
            va: ly.peb,
            kind: RegionKind::Sys,            // 真机上 PEB/TEB 都是 PAGE_READWRITE，样本对它们的写是**合法动作**：
            // MSVC 每个带 `__try` 的函数的入口都会 `mov fs:[0], eax` 装 SEH 链，
            // 退出时再装回去。原来这里写死只读，于是量测 277 件真实恶意样本时，
            // 权限拒绝的 40 件全部是 `mov fs:[0], eax` 这一类写 —— 我们的权限模型
            // 比真机更严，把合法动作记成了样本的错。只读不是"更保守"，是记错账。
            // 注意：不可执行 ⇒ 不会进 dump 候选（见 `dump_candidates` 的 exec 闸），
            // 所以放宽写权限不会让我们凭空交出一块"解壳产物"。
            protect: Protect(READ | WRITE),
            data: sys,
            executed: false,
            written: false,
        });
        // 动态解析桩页：只可执行。内容全 `int3` —— 正常路径根本不会执行到它
        // （`jump_to` 会先把目标反查回 API），填 `int3` 是为了"漏登记"时给一个
        // 明确的停机点，而不是让 0 字节被解码成一串 add [eax], al。
        m.insert(Region {
            va: ly.stub_base,
            kind: RegionKind::Stub,
            protect: Protect(EXEC),
            data: vec![0xCC; STUB_PAGE_BYTES],
            executed: false,
            written: false,
        });
        m
    }

    fn insert(&mut self, r: Region) {
        self.regions.insert(r.va, r);
    }

    pub fn regions(&self) -> impl Iterator<Item = &Region> {
        self.regions.values()
    }

    pub fn region_at(&self, va: u64) -> Option<&Region> {
        // 找到最后一个 base <= va 的区域，再看 va 是否落在它范围内
        let (&base, r) = self.regions.range(..=va).next_back()?;
        if va >= base && va < r.end() {
            Some(r)
        } else {
            None
        }
    }

    fn find_span(&self, va: u64, len: u64) -> Result<(u64, u64), Fault> {
        let r = self
            .regions
            .range(..=va)
            .next_back()
            .map(|(b, r)| (*b, r))
            .ok_or(Fault::Unmapped { va, len })?;
        if va < r.0 || va >= r.1.end() {
            return Err(Fault::Unmapped { va, len });
        }
        let off = va - r.0;
        if off + len > r.1.len() {
            return Err(Fault::Straddle { va, len });
        }
        Ok((r.0, off))
    }

    /// 取指：要求 EXEC。这是"忠实于故障"最关键的一处——跳到数据页执行在真机上会 #PF，
    /// 我们也停，于是"控制流落到不可执行处"是一个明确的停止原因，而不是继续解码垃圾。
    ///
    /// **唯一的例外是 DEP 未启用**（`exec_relaxed`，见字段注释）：32 位且未声明
    /// `NX_COMPAT` 的进程在真机上可以在 RW 页取指，此时放行并计数。
    pub fn fetch(&mut self, va: u64, len: usize) -> Result<Vec<u8>, Fault> {
        let (base, off) = self.find_span(va, len as u64)?;
        if !self.regions[&base].protect.exec() {
            if !self.exec_relaxed {
                let p = self.regions[&base].protect;
                return Err(Fault::ExecDenied { va, protect: p });
            }
            // 放行：计数留在 Outcome 里，报告必须能说"这件跑过不可执行页 N 条",
            // 否则下一步会把"我们的宽松"当成"样本的行为"。
            self.exec_on_nonexec = self.exec_on_nonexec.saturating_add(1);
        }
        let start = off as usize;
        let r = self.regions.get_mut(&base).expect("find_span 已确认存在");
        r.executed = true;
        Ok(r.data[start..start + len].to_vec())
    }

    pub fn protect_of(&self, va: u64) -> Option<Protect> {
        self.region_at(va).map(|r| r.protect)
    }

    /// 只查询、不写：`[va, va+len)` 是否完整地落在一个**可写**区域里。
    /// API 层要先判断调用方给的 out-param 是否有效，才能按 Windows 的语义决定
    /// "返回 FALSE"还是"照做" —— 不能靠"先写一次看它会不会失败"来判断，那会留下半次写。
    pub fn writable(&self, va: u64, len: u64) -> bool {
        match self.region_at(va) {
            Some(r) => r.protect.write() && r.contains(va, len),
            None => false,
        }
    }

    pub fn read(&self, va: u64, out: &mut [u8]) -> Result<(), Fault> {
        let (base, off) = self.find_span(va, out.len() as u64)?;
        let r = &self.regions[&base];
        if !r.protect.read() {
            return Err(Fault::Denied {
                va,
                len: out.len() as u64,
                protect: r.protect,
                need: "read",
            });
        }
        let s = off as usize;
        out.copy_from_slice(&r.data[s..s + out.len()]);
        Ok(())
    }

    pub fn read_u8(&self, va: u64) -> Result<u8, Fault> {
        let mut b = [0u8; 1];
        self.read(va, &mut b)?;
        Ok(b[0])
    }

    /// 读 n 个字节。n>8 时用堆缓冲，避免调用方各自手写"读进一个数组"的那段易错代码。
    pub fn read_n(&self, va: u64, n: usize) -> Result<Vec<u8>, Fault> {
        let mut v = vec![0u8; n];
        self.read(va, &mut v)?;
        Ok(v)
    }

    /// 某个地址所在区域当前是否可执行。自解码触发器用它区分"写在数据上"与"写在代码上"。
    pub fn region_executable(&self, va: u64) -> bool {
        self.region_at(va)
            .map(|r| r.protect.exec())
            .unwrap_or(false)
    }

    pub fn region_kind_of(&self, va: u64) -> Option<RegionKind> {
        self.region_at(va).map(|r| r.kind)
    }

    pub fn read_u32(&self, va: u64) -> Result<u32, Fault> {
        let mut b = [0u8; 4];
        self.read(va, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u64(&self, va: u64) -> Result<u64, Fault> {
        let mut b = [0u8; 8];
        self.read(va, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn write(&mut self, va: u64, bytes: &[u8], budget: &Budget) -> Result<(), Fault> {
        let len = bytes.len() as u64;
        let (base, off) = self.find_span(va, len)?;
        let p = self.regions[&base].protect;
        if !p.write() {
            return Err(Fault::Denied {
                va,
                len,
                protect: p,
                need: "write",
            });
        }
        if self.write_ops >= budget.max_write_ops {
            return Err(Fault::Budget {
                kind: "write_ops",
                used: self.write_ops,
                limit: budget.max_write_ops,
            });
        }
        self.write_ops += 1;
        self.bytes_written = self.bytes_written.saturating_add(len);
        // 写日志满时**不停机**：它只是"哪里被写过"的簿记，不是地址空间的限制，
        // 真机上也没有这个东西。原来满 8192 条就停整场仿真 —— 量测里 9 件解壳样本
        // 卡在这条上（逐字节解密的典型形态就是几万条离散写）。
        //
        // 现在的口径：先合并相邻区间（粒度变粗，"被写过"这个事实不丢）；
        // 合并后仍满就置 `spans_overflow`，之后只保留区域级的 `written` 标志。
        // `dump_candidates` 会对这类区域按整块交候选 —— 宁可给出带噪声的候选，
        // 也不要在解壳的中途把整场仿真掐掉。
        if self.spans.len() >= self.max_spans {
            self.compact_spans();
            if self.spans.len() >= self.max_spans {
                self.spans_overflow = true;
            }
        }
        if !self.spans_overflow {
            self.spans.push(Span { base, off, len });
        }
        let r = self.regions.get_mut(&base).expect("find_span 已确认存在");
        let s = off as usize;
        r.data[s..s + bytes.len()].copy_from_slice(bytes);
        r.written = true;
        Ok(())
    }

    /// 把写日志按区域分组后合并相邻区间，腾出空间。合并只影响**粒度**，
    /// 不影响"哪块被写过" —— 那正是 dump 候选唯一需要的信息。
    fn compact_spans(&mut self) {
        let mut merged: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
        for s in self.spans.drain(..) {
            merged.entry(s.base).or_default().push((s.off, s.len));
        }
        for (base, list) in merged {
            for (off, len) in coalesce(&list) {
                self.spans.push(Span { base, off, len });
            }
        }
    }

    pub fn write_u8(&mut self, va: u64, v: u8, b: &Budget) -> Result<(), Fault> {
        self.write(va, &[v], b)
    }
    pub fn write_u32(&mut self, va: u64, v: u32, b: &Budget) -> Result<(), Fault> {
        self.write(va, &v.to_le_bytes(), b)
    }
    pub fn write_u64(&mut self, va: u64, v: u64, b: &Budget) -> Result<(), Fault> {
        self.write(va, &v.to_le_bytes(), b)
    }

    /// 改保护。**按范围切区域**，而不是把整块区域的保护一起改掉。
    /// 这条不是讲究：镜像本来是一整块区域，若不切，最后一条节的保护会盖住整张镜像，
    /// 于是 `.text` 变得不可执行 —— 仿真会在第一条取指就停在 `ExecDenied`，
    /// 而"停在访存被拒"看起来像是样本的问题，实际是我们把权限模型做粗了。
    pub fn set_protect(
        &mut self,
        va: u64,
        len: u64,
        to: Protect,
    ) -> Result<Option<Protect>, Fault> {
        if len == 0 {
            return Ok(None);
        }
        let (base, _) = self.find_span(va, len)?;
        let old = self.regions[&base].protect;
        self.carve(va, len, to)?;
        Ok(Some(old))
    }

    /// 把包含 `[va, va+len)` 的区域切成"前段 / 本段 / 后段"三块，本段用新保护。
    /// 用 `Vec::split_off`（不是切片克隆）：三次分割只多分配一次原大小的缓冲，
    /// 全盘扫描时每个文件都走这条路，克隆会把它变成 N 倍内存。
    pub fn carve(&mut self, va: u64, len: u64, to: Protect) -> Result<(), Fault> {
        let (base, off) = self.find_span(va, len)?;
        let whole = {
            let r = &self.regions[&base];
            off == 0 && len == r.len()
        };
        if whole {
            self.regions
                .get_mut(&base)
                .expect("find_span 已确认存在")
                .protect = to;
            return Ok(());
        }
        if self.regions.len() + 2 > MAX_REGIONS {
            return Err(Fault::Budget {
                kind: "regions",
                used: self.regions.len() as u64,
                limit: MAX_REGIONS as u64,
            });
        }
        // 拆区会把落在边界上的写日志一分为二/三，所以先把最坏增量算出来（每条至多 +2）。
        // 这一步必须在改动任何区域之前：预算到点就报，不能把区域切成一半再说停。
        let affected = self.spans.iter().filter(|s| s.base == base).count();
        if self.spans.len() + affected * 2 > self.max_spans {
            self.compact_spans();
            if self.spans.len() + affected * 2 > self.max_spans {
                // 合并也腾不出：放弃这块的精确日志，让它按整块候选（见 `dump_candidates`）。
                // **不中止拆区** —— 保护位改动是样本的正常动作，拒绝它等于把
                // "我们记不下账"记成"样本的 VirtualProtect 被拒"。
                self.spans.retain(|s| s.base != base);
                self.spans_overflow = true;
            }
        }
        let old = self.regions.remove(&base).expect("find_span 已确认存在");
        let kind = old.kind;
        let prev = old.protect;
        let old_len = old.len();
        self.remap_spans(base, old_len, va, len);
        let mut data = old.data;
        let hi = data.split_off((off + len) as usize);
        let mut mid = data.split_off(off as usize);
        let lo = data;
        mid.truncate(len as usize);
        if !lo.is_empty() {
            self.insert(Region {
                va: old.va,
                kind,
                protect: prev,
                data: lo,
                executed: old.executed,
                written: old.written,
            });
        }
        self.insert(Region {
            va,
            kind,
            protect: to,
            data: mid,
            // 本段继承"被写过/被执行过"：carve 只改权限，不改内容也不改历史。
            // 清成 false 等于宣布"这段内存没被样本碰过"，而它恰恰就是脱壳产物。
            executed: old.executed,
            written: old.written,
        });
        if !hi.is_empty() {
            self.insert(Region {
                va: va + len,
                kind,
                protect: prev,
                data: hi,
                executed: old.executed,
                written: old.written,
            });
        }
        Ok(())
    }

    /// 拆区之后把旧基址名下的写日志按"前段 / 本段 / 后段"重挂到新基址上。
    /// 不做这件事，`carve` 一发生，那些日志的键就指向一个已经不存在的区域：
    /// dump 阶段按区域基址取日志时认不到它们，于是"样本就地解码了一节、又 VirtualProtect
    /// 其中一段"的产物会**凭空从取回列表里消失** —— 这比报错更难发现，因为它看起来像"没解出东西"。
    fn remap_spans(&mut self, old_base: u64, old_len: u64, mid_va: u64, mid_len: u64) {
        let segs = [
            (old_base, mid_va),                     // 前段 [old_base, mid_va)
            (mid_va, mid_va + mid_len),             // 本段
            (mid_va + mid_len, old_base + old_len), // 后段
        ];
        let mut rest = Vec::with_capacity(self.spans.len());
        std::mem::swap(&mut self.spans, &mut rest);
        for s in rest.into_iter() {
            if s.base != old_base {
                self.spans.push(s);
                continue;
            }
            let from = s.base + s.off;
            let to = from + s.len;
            for (nb, hi) in segs {
                if hi <= nb {
                    continue; // 空段：本段贴着区首或区尾时会出现
                }
                let x = from.max(nb);
                let y = to.min(hi);
                if y > x {
                    self.spans.push(Span {
                        base: nb,
                        off: x - nb,
                        len: y - x,
                    });
                }
            }
        }
    }

    /// 给 dump 候选用的"这一段属于文件镜像吗"
    pub fn region_in_image(&self, va: u64) -> bool {
        self.region_at(va)
            .map(|r| r.kind == RegionKind::Image)
            .unwrap_or(false)
    }

    /// 仿真分配。对齐到 64 KiB，方便"落在池里"这个判断稳定。
    pub fn alloc(&mut self, size: u64, protect: Protect, b: &Budget) -> Result<u64, Fault> {
        if size == 0 || size > b.max_pool_bytes {
            return Err(Fault::Budget {
                kind: "pool_bytes",
                used: size,
                limit: b.max_pool_bytes,
            });
        }
        let at = round_up(self.next_pool, 0x1_0000);
        // 真机的 VirtualAlloc/HeapAlloc 都按**页**提交：申请 0x48 字节，实际可写到
        // 下一个页边界（0x1000）为止。region 只覆盖"申请长度"会让"样本写到边界外
        // 一点点"变成 Straddle/Unmapped —— 那是我们比真机严。量测里 6 件解壳样本
        // 正是卡在这里（`rep stosd` 的目标块申请 0x140，写满 0x140 后继续）。
        let span = round_up(size, 0x1_000);
        let end = at + span;
        if end > self.layout.pool_end || self.regions.len() >= MAX_REGIONS {
            return Err(Fault::Budget {
                kind: "pool_bytes",
                used: end.saturating_sub(self.layout.pool_base),
                limit: self.layout.pool_end - self.layout.pool_base,
            });
        }
        self.next_pool = end;
        self.pool_requested.insert(at, at + size);
        self.insert(Region {
            va: at,
            kind: RegionKind::Pool,
            protect,
            data: vec![0; span as usize],
            executed: false,
            written: false,
        });
        Ok(at)
    }

    /// 把一段"被写过、且现在是可执行的（或是池里的）"内存作为 dump 候选交出去。
    /// 顺序按 (kind 优先级, va) 固定——`BTreeMap` 的迭代序本身是确定的，这里只是再把
    /// 同一条纪律写在候选选择上，避免"dump 先后"影响复扫结果（复扫会因先到先命中而短路）。
    pub fn dump_candidates(&self, b: &Budget) -> Vec<DumpCandidate> {
        // 先按区域归并写日志
        let mut merged: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
        for s in &self.spans {
            merged.entry(s.base).or_default().push((s.off, s.len));
        }
        let mut out = Vec::new();
        for (&base, r) in &self.regions {
            let pool_like = matches!(r.kind, RegionKind::Pool);
            let exec_or_pool = r.protect.exec() || pool_like;
            if !exec_or_pool {
                continue;
            }
            let spans: Vec<(u64, u64)> = if pool_like {
                // 池里的东西整块都是"文件里没有的"。交多长，三件事取最大者：
                //
                //   * 样本**申请**的长度（`pool_requested`）—— 申请 4 字节却按整页 dump
                //     会把 4092 个零混进产物，取回块的哈希就再也对不上原件；
                //   * 实际**写到**的最远处 —— 申请 0x48 却写满 0x140 的样本（页对齐
                //     正是为它们加的）不能被申请长度截掉；
                //   * 日志溢出时无从知道写到哪，只好整块交（上层还有 `max_dump_bytes`
                //     与"与原文件比对"，噪声会在那里被认出来）。
                if !r.written && !r.executed {
                    continue;
                }
                let hw = merged
                    .get(&base)
                    .and_then(|l| l.iter().map(|(o, n)| o + n).max());
                let req = self
                    .pool_requested
                    .range(..=r.va)
                    .next_back()
                    .map(|(_, &e)| e.saturating_sub(r.va))
                    .unwrap_or(r.len())
                    .min(r.len());
                let len = match hw {
                    Some(h) => req.max(h).min(r.len()),
                    None if self.spans_overflow => r.len(),
                    None => req,
                };
                if len == 0 {
                    continue;
                }
                vec![(0, len)]
            } else {
                match merged.get(&base) {
                    // 写日志溢出：这块确实被写过（`written`），但精确区间已经放弃记录。
                    // 按整块交候选 —— 上层还有 `max_dump_bytes` 截断与"与原文件比对"
                    // 这一步，噪声会在那里被认出来；而"整场仿真在解壳中途停掉"是不可恢复的。
                    None if self.spans_overflow && r.written => vec![(0, r.len())],
                    None => continue,
                    Some(list) => coalesce(list),
                }
            };
            for (off, len) in spans {
                let take = len.min(b.max_dump_bytes);
                if take == 0 {
                    continue;
                }
                out.push(DumpCandidate {
                    va: base + off,
                    bytes: r.data[off as usize..off as usize + take as usize].to_vec(),
                    in_image: matches!(r.kind, RegionKind::Image),
                    executed: r.executed,
                });
                if out.len() >= b.max_dump_regions {
                    return out;
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct DumpCandidate {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub in_image: bool,
    pub executed: bool,
}

/// 合并/去重叠：同一区域里多条写日志压成不重叠区间。不合并会产出几百条 4 字节的 dump，
/// 每块单独哈希后什么都命中不了——而真实脱壳工具交出去的是"一整片被解开的代码"。
fn coalesce(list: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut v = list.to_vec();
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (off, len) in v {
        if len == 0 {
            continue;
        }
        match out.last_mut() {
            Some(last) if off <= last.0 + last.1 + 16 => {
                let end = (off + len).max(last.0 + last.1);
                last.1 = end - last.0;
            }
            _ => out.push((off, len)),
        }
    }
    out
}
