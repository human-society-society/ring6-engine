//! L5 v2：IL 抽象解释器 —— 把"调用了谁"推进到"用什么参数调用"。
//!
//! # 边界（先写清楚，免得被当成万能）
//!
//! **不执行**真实代码、不建进程、不分配真实内存、不调 BCL。
//! 只在一套抽象值域上推演：常量整数、已知/部分已知字符串、字节数组、StringBuilder、
//! 编码标记、类型令牌。认不出的值一律 [`Val::Unknown`]，**不猜**。
//!
//! 能回答的问题：
//! - 写的是哪个注册表键（`SetValue("Software\\...\\Run", ...)`）
//! - 连的是哪个地址（`"https://" + host + "/api"` 这类运行时拼接）
//! - 起的是哪个进程、带什么参数（`Process.Start("cmd.exe", "/c ...")`）
//! - 落盘到哪个路径、`Assembly.Load` 的字节有多长
//!
//! 不能回答的问题：反射按字符串调方法（`MethodInfo.Invoke("Run")`）、
//! 真正加解密后的明文（只算字节数组上的简单变换，见 [`Interp::xor_loop_hint`]）、
//! 网络下载回来的二阶段。
//!
//! # 为什么值域里"部分已知"很重要
//!
//! 恶意件的路径/URL 几乎都是 `已知前缀 + 未知变量`。全有或全无的值域会把
//! `"C:\\Users\\" + user + "\\AppData\\Roaming\\"` 整个丢掉，而这恰恰是最有信息量的证据。
//! 所以字符串用**洞**表示未知片段（[`HOLE`]），渲染时显示成 `<*>`。
//!
//! # 预算
//!
//! 逐个方法有步数上限，整件样本有总预算；到点就停，返回已有的证据，
//! 由上层 [`crate::ManagedSummary::evidence`] 决定能说多少话。

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use crate::{il, meta, sinks, tables, MethodRec, SinkKind};

/// 未知识符串片段的占位符。IL 字符串里出现的概率可以忽略，渲染时换成 `<*>`。
pub const HOLE: char = '\u{0}';
/// 单件样本的解释预算（指令条数）。到点停，不续。
///
/// 2026-11-26 从 400k 提到 6M：解密循环要**按字节展开**，一个 2KB 的字符串
/// 循环体 20 条指令就是 4 万步，400k 只够跑十个。预算留够是这一轮的前提。
const TOTAL_BUDGET: u64 = 2_000_000;
/// 单个方法的预算。要容得下"几千字节数组逐字节变换"。
const METHOD_BUDGET: u32 = 150_000;
/// 调用内联深度。深了会指数爆炸，3 层够覆盖"外壳 → 解密 → 拼接"。
const MAX_DEPTH: u8 = 3;
/// 字符串长度上限。恶意件会拼出兆级字符串来拖死分析器。
const MAX_STR: usize = 4096;
/// 数组长度上限。
const MAX_ARRAY: usize = 65_536;
/// 堆上限（数组个数）。`newarr` 在循环里会被反复调用，没有上限就是内存炸弹。
const MAX_HEAP: usize = 4_096;
/// 证据条数上限。
const MAX_EVIDENCE: usize = 24;
/// 最多记多少条"还原出来的字符串"（解密/解码产物）。
const MAX_RECOVERED: usize = 8;
/// 最多解释多少个"含 sink 调用"的方法。大库（`MySql.Data.dll` 6,743 个方法）
/// 会有上百个这样的方法，全跑一遍要 300ms —— 前 96 个已经能给足证据。
const MAX_TARGETS: usize = 96;
/// 同一个跳转目标允许出现多少个不同状态（循环展开的上限）。
///
/// 这就是"解密循环能不能跑完"的闸门：8 个状态只能展开 8 次迭代，256 字节的
/// 数组会停在半路，尾巴还是密文。提到 4,096 之后，4KB 以内的数组可以完整展开。
const MAX_STATES_PER_PC: usize = 4096;
/// 单个方法累计入队的状态总数。防止"嵌套循环 4096×4096"把内存吃光。
const MAX_STATES_PER_METHOD: usize = 16_384;
/// 单件样本的**墙钟**上限。步数预算挡不住"每步都很贵"的样本
/// （2026-11-26 实测一件样本 6M 步烧了 225 秒），必须有时间闸。
/// 到点即停，已产出的证据保留 —— 分析器超时是常态，不是异常。
const WALL_LIMIT_MS: u128 = 120;
/// 每多少步看一次表。看表本身有开销，别每步都看。
const CLOCK_EVERY: u32 = 4096;

/// 抽象值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    /// 认不出。**不猜**，也不参与任何常量折叠。
    Unknown,
    Null,
    Int(i64),
    /// 字符串；[`HOLE`] 表示未知片段。
    Str(String),
    /// 堆上数组的引用。**数组是引用语义**：`stelem` 必须让所有持有者看见变化，
    /// 内联 `Vec` 只能改副本 —— 那是 2026-11-26 单测抓到的第一个真 bug。
    Arr(u32),
    /// `StringBuilder` 的当前内容。
    Sb(String),
    /// 编码标记：0 UTF-8、1 ASCII、2 UTF-16LE、3 平台默认。
    Enc(u8),
    /// `typeof(X)` / `ldtoken` 的类型全名。
    Type(String),
}

/// 一条带参数的调用证据。`args` 已经渲染成人类可读形式。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEvidence {
    pub kind: SinkKind,
    pub target: String,
    pub caller: String,
    pub args: String,
}

impl CallEvidence {
    /// 一行渲染，直接进 note。
    pub fn render(&self) -> String {
        let short = short_target(&self.target);
        if self.args.is_empty() {
            format!("{} {short}", self.kind.label())
        } else {
            format!("{} {short}({})", self.kind.label(), self.args)
        }
    }
}

/// `[mscorlib]System.IO.File::WriteAllBytes` → `System.IO.File::WriteAllBytes`。
fn short_target(t: &str) -> &str {
    match t.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(_, tail)| tail),
        None => t,
    }
}

/// 把字符串渲染成不含控制字符的形式，洞显示为 `<*>`。
pub fn render_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            HOLE => o.push_str("<*>"),
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn truncate_str(mut s: String) -> String {
    if s.chars().count() > MAX_STR {
        let cut: String = s.chars().take(MAX_STR).collect();
        s = cut + "…";
    }
    s
}

fn cat(a: &str, b: &str) -> String {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    // 相邻的未知片段折叠成一个：`<*><*><*>` 与 `<*>` 携带的信息完全一样，
    // 但前者会让 note 一眼看去全是噪声。
    if a.ends_with(HOLE) && b.starts_with(HOLE) {
        s.push_str(&b[HOLE.len_utf8()..]);
    } else {
        s.push_str(b);
    }
    truncate_str(s)
}

/// 像不像"人间可读的字符串"。解密产物如果不满足这条，宁可不报。
fn looks_like_text(s: &str) -> bool {
    let n = s.chars().count();
    if n < 6 || n > MAX_STR {
        return false;
    }
    if s.contains(HOLE) {
        return false;
    }
    let ok = s
        .chars()
        .filter(
            |c| matches!(*c, '\u{20}'..='\u{7E}' | '\u{4E00}'..='\u{9FFF}' | '\t' | '\n' | '\r'),
        )
        .count();
    ok * 100 >= n * 85
}

/// 一个实参有没有信息量。
///
/// 纯洞字符串（`"<*>"`）只说明"这里有个变量"，不算证据；小整数多数是枚举常量
/// （`RegistryValueKind.String`、`AppWinStyle.NormalFocus`），单独出现也是噪声。
/// 只放过两类整数：能当 HKEY 根用的（`0x8000000x` 这类大数）和字节长度。
fn has_info_val(v: &Val) -> bool {
    match v {
        Val::Unknown => false,
        Val::Str(s) | Val::Sb(s) => s.chars().any(|c| c != HOLE),
        Val::Null => false,
        Val::Int(i) => i.unsigned_abs() >= 0x1_0000,
        Val::Type(_) | Val::Enc(_) => true,
        // 数组要看堆里的内容，由 `Interp::has_info` 处理
        Val::Arr(_) => true,
    }
}

/// 值 → 字符串（用于 `ToString` / `Concat`）。认不出就返回 `None`。
fn to_text(v: &Val) -> Option<String> {
    match v {
        Val::Str(s) => Some(s.clone()),
        Val::Sb(s) => Some(s.clone()),
        Val::Int(i) => Some(i.to_string()),
        Val::Null => Some(String::new()),
        Val::Type(t) => Some(t.clone()),
        _ => None,
    }
}

/// 值 → 布尔（分支判定）。`None` = 不知道，两条路都要走。
fn truth(v: &Val) -> Option<bool> {
    match v {
        Val::Int(i) => Some(*i != 0),
        Val::Null => Some(false),
        Val::Str(s) => Some(!s.is_empty()),
        _ => None,
    }
}

/// 堆上的对象。`Items` 是 `string[]` 这类引用数组，`Bytes` 是 `byte[]`。
#[derive(Clone, PartialEq, Eq, Debug)]
enum Obj {
    Bytes(Vec<u8>),
    /// 长度已知、内容已不可知（往字节数组里写过未知值）。读出来一律 `Unknown`，
    /// 但 `ldlen` 仍然要给出长度 —— 谎报长度会让循环提前结束。
    OpaqueBytes(usize),
    Items(Vec<Val>),
}

#[derive(Clone, PartialEq, Eq)]
struct Frame {
    args: Vec<Val>,
    locals: Vec<Val>,
    stack: Vec<Val>,
}

impl Frame {
    fn new(args: Vec<Val>) -> Self {
        Frame {
            args,
            locals: Vec::new(),
            stack: Vec::new(),
        }
    }

    fn push(&mut self, v: Val) -> Option<()> {
        if self.stack.len() >= 64 {
            return None;
        }
        self.stack.push(v);
        Some(())
    }

    fn pop(&mut self) -> Option<Val> {
        self.stack.pop()
    }

    fn pop2(&mut self) -> Option<(Val, Val)> {
        let b = self.stack.pop()?;
        let a = self.stack.pop()?;
        Some((a, b))
    }

    fn local(&self, i: usize) -> Val {
        self.locals.get(i).cloned().unwrap_or(Val::Unknown)
    }

    fn set_local(&mut self, i: usize, v: Val) {
        if i >= 128 {
            return;
        }
        if self.locals.len() <= i {
            self.locals.resize(i + 1, Val::Unknown);
        }
        self.locals[i] = v;
    }

    fn arg(&self, i: usize) -> Val {
        self.args.get(i).cloned().unwrap_or(Val::Unknown)
    }
}

/// 解释器。生命周期跟着一次 [`summarize`](crate::summarize) 调用。
pub struct Interp<'d, 'a> {
    data: &'d [u8],
    /// `None` 只在单测里出现：那时只跑 `run_body`（不需要 PE / 元数据）。
    pe: Option<&'a r6_pe::PeView<'d>>,
    md: Option<&'a meta::Metadata<'d>>,
    methods: &'a [MethodRec],
    owner: &'a [Option<u32>],
    /// 字段值。**流不敏感**：只记"最后一次写进去的常量"。
    /// 对初始化模式（`this.url = "…"` / `static readonly`）够用；对多值复用的字段
    /// 会取最后一个 —— 这条近似会写进文档，不当成精确结果。
    fields: HashMap<u32, Val>,
    evidence: Vec<CallEvidence>,
    seen_evidence: Vec<(String, String, String)>,
    /// 数组堆。只增不减，容量见 [`MAX_HEAP`]。
    heap: Vec<Obj>,
    /// 解释器**算出来**的字符串（Base64/编码/异或循环的产物），与字面量区分开。
    recovered: Vec<String>,
    seen_recovered: Vec<String>,
    budget: u64,
    /// 跑过的方法数，进摘要。
    pub methods_run: u32,
    /// 内联过的调用数，进摘要（用来看解释器真的动起来了没）。
    pub calls_inlined: u32,
    /// 当前正在解释的方法全名。证据要记"谁调用的"。
    current: String,
    /// `R6_IL_TRACE=1` 时把"为什么放弃这条方法"打到 stderr。开发期用，默认关。
    trace: bool,
    /// 解释开始的时刻。墙钟闸用。
    started: std::time::Instant,
    /// 是否已因超时停过。只用于决定还要不要继续跑后面的方法。
    timed_out: bool,
}

impl<'d, 'a> Interp<'d, 'a> {
    pub(crate) fn new(
        data: &'d [u8],
        pe: &'a r6_pe::PeView<'d>,
        md: &'a meta::Metadata<'d>,
        methods: &'a [MethodRec],
        owner: &'a [Option<u32>],
    ) -> Self {
        Interp {
            data,
            pe: Some(pe),
            md: Some(md),
            methods,
            owner,
            fields: HashMap::new(),
            evidence: Vec::new(),
            seen_evidence: Vec::new(),
            heap: Vec::new(),
            recovered: Vec::new(),
            seen_recovered: Vec::new(),
            budget: TOTAL_BUDGET,
            methods_run: 0,
            calls_inlined: 0,
            current: String::new(),
            trace: std::env::var_os("R6_IL_TRACE").is_some(),
            started: std::time::Instant::now(),
            timed_out: false,
        }
    }

    /// 跑一遍：先静态构造器（填常量字段），再跑所有"含 sink 调用"的方法。
    ///
    /// 只跑含 sink 的方法，是因为参数证据只会出现在那里；把 4,618 个方法全解释一遍
    /// 除了烧预算没有收益（实测 obfuscated 样本 90% 的方法与 sink 无关）。
    pub(crate) fn run(mut self) -> (Vec<CallEvidence>, Vec<String>) {
        let mut cctors: Vec<u32> = Vec::new();
        let mut targets: Vec<u32> = Vec::new();
        for m in self.methods {
            if !m.parsed {
                continue;
            }
            if m.name == ".cctor" {
                cctors.push(m.row);
            }
            if m.calls.iter().any(|(t, _)| sinks::classify(t).is_some()) {
                targets.push(m.row);
            }
        }
        for row in cctors {
            if self.budget == 0 {
                break;
            }
            self.exec(row, Vec::new(), 0);
        }
        for row in targets.into_iter().take(MAX_TARGETS) {
            if self.budget == 0 || self.timed_out {
                break;
            }
            self.exec(row, Vec::new(), 0);
        }
        (self.evidence, self.recovered)
    }

    fn spend(&mut self) -> bool {
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        true
    }

    fn rva(&self, row: u32) -> Option<u32> {
        let rva = self.md?.tables.field(tables::METHOD_DEF, row, 0)?;
        (rva != 0).then_some(rva)
    }

    /// 解释一个方法，返回它的返回值（认不出就是 `Unknown`）。`None` = 放弃执行。
    fn exec(&mut self, row: u32, args: Vec<Val>, depth: u8) -> Option<Val> {
        if depth > MAX_DEPTH {
            return None;
        }
        let rva = self.rva(row)?;
        let body = il::body(self.data, self.pe?, rva).ok()?;
        if self.timed_out || self.started.elapsed().as_millis() > WALL_LIMIT_MS {
            self.timed_out = true;
            return None;
        }
        self.methods_run += 1;
        let name = self.method_full(row);
        let saved = std::mem::replace(&mut self.current, name);
        let r = self.run_body(body, args, depth);
        self.current = saved;
        r
    }

    /// 在给定 IL 字节上跑一次。抽出来是为了单测能直接喂手工构造的方法体
    /// （不依赖编译器、不依赖样本）：解密循环的正确性必须能被独立证明。
    fn run_body(&mut self, body: &[u8], args: Vec<Val>, depth: u8) -> Option<Val> {
        let mut work: Vec<(usize, Frame)> = vec![(0, Frame::new(args))];
        let mut seen: HashMap<usize, HashSet<u64>> = HashMap::new();
        let mut queued = 0usize;
        let mut steps = 0u32;

        while let Some((start_pc, mut f)) = work.pop() {
            let mut pc = start_pc;
            loop {
                steps += 1;
                if steps % CLOCK_EVERY == 0 && self.started.elapsed().as_millis() > WALL_LIMIT_MS {
                    self.timed_out = true;
                    if self.trace {
                        eprintln!("[l5] 墙钟到点 @{} in {}", pc, self.current);
                    }
                    return None;
                }
                if steps > METHOD_BUDGET || !self.spend() {
                    if self.trace {
                        eprintln!("[l5] 预算到点 @{} in {}", pc, self.current);
                    }
                    return None;
                }
                if pc >= body.len() {
                    break;
                }
                let mut q = pc;
                let mut op = body[q];
                q += 1;
                let prefixed = op == 0xFE;
                if prefixed {
                    op = *body.get(q)?;
                    q += 1;
                }
                let kind = il::operand(op, prefixed)?;
                let start = q;
                let end = match kind {
                    il::Operand::None => q,
                    il::Operand::U8 => q + 1,
                    il::Operand::U16 => q + 2,
                    il::Operand::U32 | il::Operand::I32 | il::Operand::R4 | il::Operand::Token => {
                        q + 4
                    }
                    il::Operand::I64 | il::Operand::R8 => q + 8,
                    il::Operand::Switch => {
                        let n = read_u32(body, q)? as usize;
                        if n > 0x10_000 {
                            return None;
                        }
                        q + 4 + n * 4
                    }
                };
                if end > body.len() {
                    return None;
                }
                let next = end;

                match (prefixed, op) {
                    (false, 0x00) | (false, 0x01) => {}
                    // ldarg.0-3
                    (false, 0x02..=0x05) => {
                        let v = f.arg((op - 0x02) as usize);
                        f.push(v)?;
                    }
                    // ldloc.0-3
                    (false, 0x06..=0x09) => {
                        let v = f.local((op - 0x06) as usize);
                        f.push(v)?;
                    }
                    // stloc.0-3
                    (false, 0x0A..=0x0D) => {
                        let v = f.pop()?;
                        f.set_local((op - 0x0A) as usize, v);
                    }
                    (false, 0x0E) => {
                        let v = f.arg(read_u16(body, start)? as usize);
                        f.push(v)?;
                    }
                    // ldarga.s：地址不建模
                    (false, 0x0F) => f.push(Val::Unknown)?,
                    (false, 0x10) => {
                        let _ = f.pop()?;
                    }
                    (false, 0x11) => {
                        let v = f.local(*body.get(start)? as usize);
                        f.push(v)?;
                    }
                    (false, 0x12) => f.push(Val::Unknown)?,
                    (false, 0x13) => {
                        let i = *body.get(start)? as usize;
                        let v = f.pop()?;
                        f.set_local(i, v);
                    }
                    (false, 0x14) => f.push(Val::Null)?,
                    // ldc.i4.m1 .. ldc.i4.8
                    (false, 0x15..=0x1E) => f.push(Val::Int(i64::from(op) - 0x16))?,
                    (false, 0x1F) => f.push(Val::Int(i64::from(*body.get(start)? as i8)))?,
                    (false, 0x20) => f.push(Val::Int(i64::from(read_i32(body, start)?)))?,
                    (false, 0x21) => f.push(Val::Int(read_i64(body, start)?))?,
                    // 浮点不建模：认不出就 Unknown，别拿 0 冒充
                    (false, 0x22) | (false, 0x23) => f.push(Val::Unknown)?,
                    (false, 0x25) => {
                        let v = f.stack.last().cloned()?;
                        f.push(v)?;
                    }
                    (false, 0x26) => {
                        f.pop()?;
                    }
                    // calli 的签名在 StandAloneSig 里，不解析就不知道弹几个参数 —— 放弃，不猜
                    (false, 0x29) => {
                        return None;
                    }
                    // call / callvirt
                    (false, 0x28) | (false, 0x6F) => {
                        let tok = read_u32(body, start)?;
                        let v = self.do_call(tok, &mut f, depth)?;
                        let void = self.sig_info(tok).map(|s| s.2).unwrap_or(false);
                        if !void {
                            f.push(v)?;
                        }
                    }
                    // newobj
                    (false, 0x73) => {
                        let tok = read_u32(body, start)?;
                        let v = self.do_newobj(tok, &mut f, depth)?;
                        f.push(v)?;
                    }
                    // ret
                    (false, 0x2A) => {
                        let v = f.pop().unwrap_or(Val::Null);
                        return Some(v);
                    }
                    (false, 0x27) => {
                        return Some(Val::Unknown); // jmp：不追
                    }
                    // 分支
                    (false, 0x2B) | (false, 0xDE) | (false, 0xDD) => {
                        let d = if op == 0x2B || op == 0xDE {
                            i64::from(read_i8(body, start)?)
                        } else {
                            i64::from(read_i32(body, start)?)
                        };
                        // leave 会清空求值栈（ECMA-335 III.3.44）；不清会把 try 里的残留
                        // 带到 catch 之后，栈深对不上，后面全乱。
                        if op != 0x2B {
                            f.stack.clear();
                        }
                        let target = offset_from(next, d).ok()?;
                        // 回边必须过状态去重：`while(true)` 是最常见的恶意件外壳，
                        // 无条件 `pc = target` 会把它跑到预算耗尽，一条证据都拿不到。
                        push_state(&mut work, &mut seen, target, f, &mut queued);
                        break;
                    }
                    // finally 只在异常路径进入；正常流由 leave 跳过。走到这里说明是
                    // 正常流落进了 finally 块 —— 结束这条路径，不假装执行 finally。
                    (false, 0xDC) => break,
                    (false, 0x38) => {
                        let target = offset_from(next, i64::from(read_i32(body, start)?)).ok()?;
                        push_state(&mut work, &mut seen, target, f, &mut queued);
                        break;
                    }
                    (false, 0x2C..=0x37) | (false, 0x39..=0x44) => {
                        let short = op <= 0x37;
                        let base = if short { 0x2C } else { 0x39 };
                        let idx = op - base; // 0 brfalse, 1 brtrue, 2 beq …
                        let d = if short {
                            i64::from(read_i8(body, start)?)
                        } else {
                            i64::from(read_i32(body, start)?)
                        };
                        let target = offset_from(next, d).ok()?;
                        let taken = match idx {
                            0 | 1 => {
                                let v = f.pop()?;
                                truth(&v).map(|b| if idx == 0 { !b } else { b })
                            }
                            _ => {
                                let (a, b) = f.pop2()?;
                                compare(idx, &a, &b)
                            }
                        };
                        match taken {
                            Some(true) => {
                                push_state(&mut work, &mut seen, target, f, &mut queued);
                                break;
                            }
                            Some(false) => {}
                            None => {
                                push_state(&mut work, &mut seen, target, f.clone(), &mut queued)
                            }
                        }
                    }
                    (false, 0x45) => {
                        let n = read_u32(body, start)? as usize;
                        if n > 0x10_000 {
                            return None;
                        }
                        let v = f.pop()?;
                        let mut jump = None;
                        for i in 0..n {
                            let off = read_i32(body, start + 4 + i * 4)?;
                            let t = offset_from(next, i64::from(off)).ok()?;
                            match &v {
                                Val::Int(k) if *k == i as i64 => {
                                    jump = Some(t);
                                    break;
                                }
                                Val::Int(_) => {}
                                _ => push_state(&mut work, &mut seen, t, f.clone(), &mut queued),
                            }
                        }
                        if let Some(t) = jump {
                            push_state(&mut work, &mut seen, t, f, &mut queued);
                            break;
                        }
                    }
                    // ldstr
                    (false, 0x72) => {
                        let tok = read_u32(body, start)?;
                        let s = self
                            .md
                            .and_then(|m| m.user_string(tok & 0x00FF_FFFF))
                            .unwrap_or_else(|| String::from(HOLE));
                        f.push(Val::Str(s))?;
                    }
                    // 字段
                    (false, 0x7B) | (false, 0x7E) => {
                        let tok = read_u32(body, start)?;
                        if op == 0x7B {
                            f.pop()?; // 实例对象不建模
                        }
                        let v = self.field_value(tok);
                        f.push(v)?;
                    }
                    (false, 0x7C) | (false, 0x7F) => {
                        if op == 0x7C {
                            f.pop()?;
                        }
                        f.push(Val::Unknown)?;
                    }
                    (false, 0x7D) | (false, 0x80) => {
                        let tok = read_u32(body, start)?;
                        let v = f.pop()?;
                        if op == 0x7D {
                            f.pop()?;
                        }
                        if let Some(row) = field_row(tok) {
                            self.fields.insert(row, v);
                        }
                    }
                    (false, 0x74) | (false, 0x75) | (false, 0x8C) | (false, 0xA5) => {}
                    // 间接读写：地址不建模（`ldloca`/`ldelema` 都是 Unknown），
                    // 所以只维护栈深，不假装知道值。少了这几条，用 `ref`/`out`
                    // 的方法会整条放弃 —— 实测占放弃原因的 20%。
                    (false, 0x46..=0x50) => {
                        f.pop()?;
                        f.push(Val::Unknown)?;
                    }
                    (false, 0x51..=0x57) => {
                        f.pop2()?;
                    }
                    // unbox：拆箱得到托管指针，值本身不建模
                    (false, 0x79) => {
                        f.pop()?;
                        f.push(Val::Unknown)?;
                    }
                    (false, 0xD0) => {
                        let tok = read_u32(body, start)?;
                        let name = self.type_name(tok).unwrap_or_default();
                        if name.is_empty() {
                            f.push(Val::Unknown)?;
                        } else {
                            f.push(Val::Type(name))?;
                        }
                    }
                    // 数组
                    (false, 0x8D) => {
                        let tok = read_u32(body, start)?;
                        let n = f.pop()?;
                        let v = match n {
                            Val::Int(k) if (0..=MAX_ARRAY as i64).contains(&k) => {
                                let n = k as usize;
                                let ty = self.type_name(tok).unwrap_or_default();
                                let o = if ty.ends_with("Byte") || ty.ends_with("SByte") {
                                    Obj::Bytes(vec![0u8; n])
                                } else {
                                    Obj::Items(vec![Val::Unknown; n])
                                };
                                self.alloc_obj(o)
                            }
                            _ => Val::Unknown,
                        };
                        f.push(v)?;
                    }
                    (false, 0x8E) => {
                        let v = f.pop()?;
                        let n = match self.obj(&v) {
                            Some(Obj::Bytes(b)) => b.len() as i64,
                            Some(Obj::OpaqueBytes(n)) => *n as i64,
                            Some(Obj::Items(v)) => v.len() as i64,
                            None => match &v {
                                Val::Str(s) => s.len() as i64,
                                _ => -1,
                            },
                        };
                        f.push(if n < 0 { Val::Unknown } else { Val::Int(n) })?;
                    }
                    // ldelem.*
                    (false, 0x90..=0x9A) | (false, 0xA3) => {
                        let (arr, idx) = f.pop2()?;
                        let v = self.elem_at(&arr, &idx);
                        f.push(v)?;
                    }
                    // stelem.*
                    // stelem 没有返回值：它改的是**堆上的那个数组**，不是栈上的副本。
                    (false, 0x9B..=0xA2) | (false, 0xA4) => {
                        let v = f.pop()?;
                        let idx = f.pop()?;
                        let arr = f.pop()?;
                        self.store_elem(&arr, &idx, v);
                    }
                    // 算术/位运算（0x65 neg / 0x66 not 是单目，单独处理）
                    (false, 0x58..=0x64) => {
                        let (a, b) = f.pop2()?;
                        f.push(binop(op, &a, &b))?;
                    }
                    (false, 0x65) => {
                        let v = f.pop()?;
                        f.push(match v {
                            Val::Int(x) => Val::Int(x.wrapping_neg()),
                            _ => Val::Unknown,
                        })?;
                    }
                    (false, 0x66) => {
                        let v = f.pop()?;
                        f.push(match v {
                            Val::Int(x) => Val::Int(!x),
                            _ => Val::Unknown,
                        })?;
                    }
                    // conv.*
                    (false, 0x67..=0x6E)
                    | (false, 0x76)
                    | (false, 0x82..=0x8B)
                    | (false, 0xB3..=0xBA)
                    | (false, 0xD1..=0xD5)
                    | (false, 0xE0) => {
                        let v = f.pop()?;
                        f.push(convert(v))?;
                    }
                    // 0xD6..=0xDB 是 add.ovf / mul.ovf / sub.ovf（二元），不是 conv
                    (false, 0xD6..=0xDB) => {
                        let (a, b) = f.pop2()?;
                        f.push(binop(op, &a, &b))?;
                    }
                    (false, 0xDF) => {
                        f.pop2()?;
                    }
                    // ldobj/cpobj/stobj：结构体拷贝不在证据面上，按"吃掉操作数"处理
                    (false, 0x70) | (false, 0x81) => {
                        f.pop2()?;
                    }
                    (false, 0x71) => {
                        f.pop()?;
                        f.push(Val::Unknown)?;
                    }
                    // ldelema：地址不建模
                    (false, 0x8F) => {
                        f.pop2()?;
                        f.push(Val::Unknown)?;
                    }
                    (false, 0x7A) => break, // throw：这条路结束
                    (false, 0xC3) => {}
                    (false, 0xC2) | (false, 0xC6) => {
                        f.pop()?;
                        f.push(Val::Unknown)?;
                    }
                    // 前缀指令
                    // ceq/cgt/clt：**任一操作数未知就返回未知**。
                    // 2026-11-26 踩过的坑：这里原本把 `None == Some(-1)` 折成 false，
                    // 等于替样本回答了"这个数组是空的"，于是 foreach 体整段被判成
                    // 不可达，`Interaction.Shell("mountvol c:// /d")` 一条证据都没出来。
                    (true, 0x01..=0x05) => {
                        let (a, b) = f.pop2()?;
                        let v = if matches!(a, Val::Unknown) || matches!(b, Val::Unknown) {
                            Val::Unknown
                        } else {
                            match op {
                                0x01 => Val::Int(i64::from(a == b)),
                                0x02 => Val::Int(i64::from(cmp_int(&a, &b) == Some(1))),
                                0x03 => Val::Int(i64::from(cmp_int(&a, &b) != Some(-1))),
                                0x04 => Val::Int(i64::from(cmp_int(&a, &b) == Some(-1))),
                                _ => Val::Int(i64::from(cmp_int(&a, &b) != Some(1))),
                            }
                        };
                        f.push(v)?;
                    }
                    (true, 0x06) | (true, 0x07) => {
                        let tok = read_u32(body, start)?;
                        if op == 0x07 {
                            f.pop()?;
                        }
                        f.push(Val::Unknown)?;
                        let _ = tok;
                    }
                    (true, 0x09) => {
                        let v = f.arg(read_u16(body, start)? as usize);
                        f.push(v)?;
                    }
                    (true, 0x0A) => f.push(Val::Unknown)?,
                    (true, 0x0B) => {
                        f.pop()?;
                    }
                    (true, 0x0C) => {
                        let v = f.local(read_u16(body, start)? as usize);
                        f.push(v)?;
                    }
                    (true, 0x0D) => f.push(Val::Unknown)?,
                    (true, 0x0E) => {
                        let i = read_u16(body, start)? as usize;
                        let v = f.pop()?;
                        f.set_local(i, v);
                    }
                    (true, 0x15) => {
                        f.pop()?;
                    }
                    (true, 0x12) | (true, 0x13) | (true, 0x14) | (true, 0x19) | (true, 0x1E) => {}
                    (true, 0x16) => {}
                    (true, 0x1C) => f.push(Val::Unknown)?,
                    (true, 0x11) => break,
                    _ => {
                        if self.trace {
                            eprintln!(
                                "[l5] 未支持 opcode {op:#04x} prefixed={prefixed} @{pc} in {}",
                                self.current
                            );
                        }
                        return None; // 认不出的指令：整条方法放弃，不猜
                    }
                }
                pc = next;
            }
        }
        Some(Val::Unknown)
    }

    fn method_full(&self, row: u32) -> String {
        let ty = self
            .owner
            .get(row as usize)
            .and_then(|o| *o)
            .and_then(|t| self.md?.type_def_name(t))
            .unwrap_or_else(|| "<Module>".into());
        match self.md.and_then(|m| m.method_def_name(row)) {
            Some(n) => format!("{ty}::{n}"),
            None => ty,
        }
    }

    fn render_args(&self, args: &[Val]) -> String {
        args.iter()
            .map(|v| match v {
                Val::Unknown => "?".to_string(),
                Val::Null => "null".to_string(),
                Val::Int(i) => i.to_string(),
                Val::Str(s) => format!("\"{}\"", shorten(&render_str(s), 96)),
                Val::Sb(s) => format!("\"{}\"", shorten(&render_str(s), 96)),
                Val::Enc(_) => "<encoding>".to_string(),
                Val::Type(t) => format!("<{t}>"),
                Val::Arr(_) => match self.obj(v) {
                    Some(Obj::Bytes(b)) => format!("<{}B>", b.len()),
                    Some(Obj::OpaqueBytes(n)) => format!("<{}B?>", n),
                    Some(Obj::Items(x)) => format!("<{}项>", x.len()),
                    None => "<arr?>".to_string(),
                },
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn has_info(&self, v: &Val) -> bool {
        match self.obj(v) {
            Some(Obj::Bytes(b)) => !b.is_empty(),
            Some(Obj::OpaqueBytes(n)) => *n > 0,
            Some(Obj::Items(v)) => v.iter().any(|x| self.has_info(x)),
            None => has_info_val(v),
        }
    }

    fn alloc_obj(&mut self, o: Obj) -> Val {
        if self.heap.len() >= MAX_HEAP {
            return Val::Unknown;
        }
        self.heap.push(o);
        Val::Arr((self.heap.len() - 1) as u32)
    }

    fn obj(&self, v: &Val) -> Option<&Obj> {
        match v {
            Val::Arr(i) => self.heap.get(*i as usize),
            _ => None,
        }
    }

    fn bytes_of(&self, v: &Val) -> Option<&[u8]> {
        match self.obj(v)? {
            Obj::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn field_value(&self, tok: u32) -> Val {
        match field_row(tok) {
            Some(row) => self.fields.get(&row).cloned().unwrap_or(Val::Unknown),
            None => Val::Unknown,
        }
    }

    fn type_name(&self, tok: u32) -> Option<String> {
        let table = (tok >> 24) as usize;
        let row = tok & 0x00FF_FFFF;
        match table {
            t if t == tables::TYPE_DEF => self.md?.type_def_name(row),
            t if t == tables::TYPE_REF => self.md?.type_ref_name(row).map(|(n, _)| n),
            _ => None,
        }
    }

    /// `(参数个数, 是否实例方法, 是否返回 void)`。
    fn sig_info(&self, tok: u32) -> Option<(u32, bool, bool)> {
        let table = (tok >> 24) as usize;
        let row = tok & 0x00FF_FFFF;
        let blob_idx = match table {
            t if t == tables::METHOD_DEF => self.md?.tables.field(tables::METHOD_DEF, row, 4)?,
            t if t == tables::MEMBER_REF => self.md?.tables.field(tables::MEMBER_REF, row, 2)?,
            t if t == tables::METHOD_SPEC => {
                let m = self.md?.tables.field(tables::METHOD_SPEC, row, 0)?;
                let (t2, r2) = tables::decode_coded(tables::Coded::MethodDefOrRef, m)?;
                return self.sig_info(((t2 as u32) << 24) | r2);
            }
            _ => return None,
        };
        let blob = self.md?.blob(blob_idx)?;
        sig_params(blob)
    }

    fn do_call(&mut self, tok: u32, f: &mut Frame, depth: u8) -> Option<Val> {
        let (name, internal) = self.resolve_name(tok).unwrap_or_default();
        let (nparams, has_this, _) = self.sig_info(tok).unwrap_or((0, false, true));
        let n = nparams as usize + usize::from(has_this);
        if f.stack.len() < n {
            return None;
        }
        let args = f.stack.split_off(f.stack.len() - n);

        // 证据先记：参数还没被折叠掉，这是拿"写哪个键"的唯一时机。
        // 实例方法跳过 arg0（`this`）—— 它永远是 `?`，只会挤占 note 的宽度。
        if let Some(kind) = sinks::classify(&name) {
            if self.trace {
                eprintln!(
                    "[l5] sink {name} args={} in {}",
                    self.render_args(&args),
                    self.current
                );
            }
            let shown = if has_this { &args[1..] } else { &args[..] };
            self.record(kind, &name, shown);
        }
        if let Some(row) = internal {
            if depth < MAX_DEPTH {
                self.calls_inlined += 1;
                return Some(self.exec(row, args, depth + 1).unwrap_or(Val::Unknown));
            }
        }
        Some(self.intrinsic(&name, &args).unwrap_or(Val::Unknown))
    }

    fn do_newobj(&mut self, tok: u32, f: &mut Frame, depth: u8) -> Option<Val> {
        let (name, internal) = self.resolve_name(tok).unwrap_or_default();
        let (nparams, has_this, _) = self.sig_info(tok).unwrap_or((0, false, true));
        let n = nparams as usize + usize::from(has_this);
        if f.stack.len() < n {
            return None;
        }
        let args = f.stack.split_off(f.stack.len() - n);
        if let Some(kind) = sinks::classify(&name) {
            self.record(kind, &name, &args);
        }
        if let Some(row) = internal {
            if depth < MAX_DEPTH {
                self.calls_inlined += 1;
                self.exec(row, args.clone(), depth + 1);
            }
        }
        if name.ends_with("System.Text.StringBuilder::.ctor") {
            return Some(Val::Sb(match args.first() {
                Some(Val::Str(s)) => s.clone(),
                _ => String::new(),
            }));
        }
        Some(Val::Unknown)
    }

    fn resolve_name(&self, tok: u32) -> Option<(String, Option<u32>)> {
        let table = (tok >> 24) as usize;
        let row = tok & 0x00FF_FFFF;
        match table {
            t if t == tables::METHOD_DEF => {
                if row == 0 || row as usize >= self.owner.len() {
                    return None;
                }
                let ty = self
                    .owner
                    .get(row as usize)
                    .and_then(|o| *o)
                    .and_then(|t| self.md?.type_def_name(t))
                    .unwrap_or_else(|| "<Module>".into());
                let n = self.md?.method_def_name(row)?;
                Some((format!("{ty}::{n}"), Some(row)))
            }
            t if t == tables::MEMBER_REF => Some((self.md?.member_ref_name(row)?, None)),
            t if t == tables::METHOD_SPEC => {
                let m = self.md?.tables.field(tables::METHOD_SPEC, row, 0)?;
                let (t2, r2) = tables::decode_coded(tables::Coded::MethodDefOrRef, m)?;
                let (name, _) = self.resolve_name(((t2 as u32) << 24) | r2)?;
                let internal = if t2 == tables::METHOD_DEF {
                    Some(r2)
                } else {
                    None
                };
                Some((format!("{name}<>"), internal))
            }
            _ => None,
        }
    }

    /// 记录一条带参数的调用证据。全 Unknown 的不记 —— 那是噪声，不是证据。
    /// 记一条"算出来"的字符串。只收**像文本**的：长度 ≥6、≥85% 可打印。
    ///
    /// 这条门槛是防自欺的：解密循环没跑完（数组被截断）或密钥不对时，
    /// 产物是乱码 —— 乱码进 note 就是伪造证据。宁可少报一条。
    fn record_recovered(&mut self, s: &str) {
        if self.recovered.len() >= MAX_RECOVERED {
            return;
        }
        if !looks_like_text(s) {
            return;
        }
        if self.seen_recovered.iter().any(|x| x == s) {
            return;
        }
        self.seen_recovered.push(s.to_string());
        self.recovered.push(s.to_string());
    }

    fn record(&mut self, kind: SinkKind, target: &str, args: &[Val]) {
        if self.evidence.len() >= MAX_EVIDENCE {
            return;
        }
        if !args.iter().any(|v| self.has_info(v)) {
            return;
        }
        let rendered = self.render_args(args);
        let key = (
            kind.label().to_string(),
            target.to_string(),
            rendered.clone(),
        );
        if self.seen_evidence.contains(&key) {
            return;
        }
        self.seen_evidence.push(key);
        self.evidence.push(CallEvidence {
            kind,
            target: target.to_string(),
            caller: self.current.clone(),
            args: rendered,
        });
    }

    fn intrinsic(&mut self, name: &str, args: &[Val]) -> Option<Val> {
        let t = short_target(name);
        let a0 = args.first();
        let s0 = a0.and_then(to_text);
        Some(match t {
            // —— 字符串 ——
            "System.String::Concat" => {
                if let Some(Obj::Items(items)) = args.first().and_then(|a| self.obj(a)) {
                    let mut out = String::new();
                    for it in items {
                        out = cat(&out, &to_text(it).unwrap_or_else(|| HOLE.to_string()));
                    }
                    Val::Str(out)
                } else {
                    let mut out = String::new();
                    for a in args {
                        out = cat(&out, &to_text(a).unwrap_or_else(|| HOLE.to_string()));
                    }
                    Val::Str(out)
                }
            }
            "System.String::Format" => {
                let f = s0?;
                Val::Str(format_braces(&f, &args[1..]))
            }
            "System.String::Join" => {
                let sep = s0?;
                let mut out = String::new();
                if let Some(Obj::Items(items)) = args.get(1).and_then(|a| self.obj(a)) {
                    for (i, it) in items.iter().enumerate() {
                        if i > 0 {
                            out = cat(&out, &sep);
                        }
                        out = cat(&out, &to_text(it).unwrap_or_else(|| HOLE.to_string()));
                    }
                }
                Val::Str(out)
            }
            "System.String::ToLower" | "System.String::ToLowerInvariant" => {
                Val::Str(s0?.to_lowercase())
            }
            "System.String::ToUpper" | "System.String::ToUpperInvariant" => {
                Val::Str(s0?.to_uppercase())
            }
            "System.String::Trim" => Val::Str(s0?.trim().to_string()),
            "System.String::TrimEnd" => Val::Str(s0?.trim_end().to_string()),
            "System.String::TrimStart" => Val::Str(s0?.trim_start().to_string()),
            "System.String::Substring" => {
                let s = s0?;
                let start = match args.get(1) {
                    Some(Val::Int(i)) if *i >= 0 => *i as usize,
                    _ => return Some(Val::Unknown),
                };
                match args.get(2) {
                    Some(Val::Int(n)) if *n >= 0 => {
                        Val::Str(s.chars().skip(start).take(*n as usize).collect::<String>())
                    }
                    Some(Val::Int(_)) => Val::Unknown,
                    None => Val::Str(s.chars().skip(start).collect::<String>()),
                    _ => Val::Unknown,
                }
            }
            "System.String::Replace" => {
                let s = s0?;
                let from = args.get(1).and_then(to_text)?;
                let to = args.get(2).and_then(to_text)?;
                Val::Str(s.replace(&from, &to))
            }
            "System.String::get_Length" => Val::Int(s0?.chars().count() as i64),
            "System.String::IsNullOrEmpty" => Val::Int(i64::from(s0?.is_empty())),
            "System.String::IsNullOrWhiteSpace" => Val::Int(i64::from(s0?.trim().is_empty())),
            "System.String::op_Equality" | "System.String::Equals" => {
                let a = a0.cloned().unwrap_or(Val::Unknown);
                let b = args.get(1).cloned().unwrap_or(Val::Unknown);
                match (to_text(&a), to_text(&b)) {
                    (Some(x), Some(y)) => Val::Int(i64::from(x == y)),
                    _ => Val::Int(i64::from(a == b)),
                }
            }
            "System.String::op_Inequality" => {
                let a = a0.cloned().unwrap_or(Val::Unknown);
                let b = args.get(1).cloned().unwrap_or(Val::Unknown);
                match (to_text(&a), to_text(&b)) {
                    (Some(x), Some(y)) => Val::Int(i64::from(x != y)),
                    _ => Val::Unknown,
                }
            }
            // —— 数字/对象转字符串 ——
            "System.Object::ToString"
            | "System.Int32::ToString"
            | "System.Int64::ToString"
            | "System.UInt32::ToString"
            | "System.UInt64::ToString"
            | "System.Int16::ToString"
            | "System.Byte::ToString"
            | "System.Char::ToString"
            | "System.Boolean::ToString"
            | "Microsoft.VisualBasic.CompilerServices.Conversions::ToString" => match s0 {
                Some(s) => Val::Str(s),
                None => Val::Unknown,
            },
            // —— StringBuilder ——
            "System.Text.StringBuilder::.ctor" => Val::Sb(match a0 {
                Some(Val::Str(s)) => s.clone(),
                _ => String::new(),
            }),
            "System.Text.StringBuilder::Append" => {
                let cur = a0.and_then(to_text).unwrap_or_default();
                let add = args
                    .get(1)
                    .and_then(to_text)
                    .unwrap_or_else(|| String::from(HOLE));
                Val::Sb(cat(&cur, &add))
            }
            "System.Text.StringBuilder::AppendLine" => {
                let cur = a0.and_then(to_text).unwrap_or_default();
                let add = args
                    .get(1)
                    .and_then(to_text)
                    .unwrap_or_else(|| String::from(HOLE));
                Val::Sb(cat(&cat(&cur, &add), "\n"))
            }
            "System.Text.StringBuilder::AppendFormat" => {
                let cur = a0.and_then(to_text).unwrap_or_default();
                let f = args
                    .get(1)
                    .and_then(to_text)
                    .unwrap_or_else(|| String::from(HOLE));
                Val::Sb(cat(&cur, &format_braces(&f, &args[2..])))
            }
            "System.Text.StringBuilder::ToString" => Val::Str(a0.and_then(to_text)?),
            "System.Text.StringBuilder::get_Length" => Val::Int(s0?.chars().count() as i64),
            "System.Text.StringBuilder::Clear" => Val::Sb(String::new()),
            // —— 编码 ——
            "System.Text.Encoding::get_UTF8" => Val::Enc(0),
            "System.Text.Encoding::get_ASCII" => Val::Enc(1),
            "System.Text.Encoding::get_Unicode" => Val::Enc(2),
            "System.Text.Encoding::get_Default" => Val::Enc(3),
            "System.Text.Encoding::GetString" => {
                let bytes = match args.get(1).and_then(|a| self.bytes_of(a)) {
                    Some(b) => b.to_vec(),
                    None => return Some(Val::Unknown),
                };
                // 三参重载：GetString(byte[], index, count)
                let slice = match (args.get(2), args.get(3)) {
                    (Some(Val::Int(i)), Some(Val::Int(n))) if *i >= 0 && *n >= 0 => {
                        let (i, n) = (*i as usize, *n as usize);
                        match bytes.get(i..i.saturating_add(n)) {
                            Some(sl) => sl.to_vec(),
                            None => return Some(Val::Unknown),
                        }
                    }
                    _ => bytes,
                };
                let out = decode(a0, &slice);
                self.record_recovered(&out);
                Val::Str(out)
            }
            "System.Text.Encoding::GetBytes" => match args.get(1).and_then(to_text) {
                Some(s) => {
                    let b = encode(a0, &s);
                    self.alloc_obj(Obj::Bytes(b))
                }
                None => Val::Unknown,
            },
            // —— 编码转换 ——
            "System.Convert::FromBase64String" => match a0 {
                Some(Val::Str(s)) => match base64_decode(s) {
                    Some(b) => {
                        if let Ok(t) = std::str::from_utf8(&b) {
                            self.record_recovered(t);
                        }
                        self.alloc_obj(Obj::Bytes(b))
                    }
                    None => Val::Unknown,
                },
                _ => Val::Unknown,
            },
            "System.Convert::ToBase64String" => match a0.and_then(|a| self.bytes_of(a)) {
                Some(b) => Val::Str(base64_encode(b)),
                None => Val::Unknown,
            },
            "System.Convert::ToInt32" | "System.Convert::ToInt64" => match a0 {
                Some(Val::Str(s)) => match s.trim().parse::<i64>() {
                    Ok(v) => Val::Int(v),
                    Err(_) => Val::Unknown,
                },
                Some(Val::Int(i)) => Val::Int(*i),
                _ => Val::Unknown,
            },
            "System.BitConverter::ToString" => match a0.and_then(|a| self.bytes_of(a)) {
                Some(b) => Val::Str(
                    b.iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<Vec<_>>()
                        .join("-"),
                ),
                None => Val::Unknown,
            },
            // —— 环境/路径 ——
            "System.Environment::GetFolderPath" => match a0 {
                Some(Val::Int(i)) => Val::Str(folder_symbol(*i).to_string()),
                _ => Val::Unknown,
            },
            "System.Environment::GetEnvironmentVariable" => match s0 {
                Some(s) => Val::Str(format!("%{}%", s)),
                None => Val::Unknown,
            },
            "System.Environment::get_CurrentDirectory" => Val::Str("%CD%".into()),
            "System.IO.Path::GetTempPath" => Val::Str("%TEMP%\\".into()),
            "System.IO.Path::Combine" => {
                let mut out = String::new();
                for a in args {
                    let piece = to_text(a).unwrap_or_else(|| String::from(HOLE));
                    if piece.is_empty() {
                        continue;
                    }
                    if out.is_empty() {
                        out = piece;
                    } else {
                        let sep = if out.ends_with('\\') || out.ends_with('/') {
                            ""
                        } else {
                            "\\"
                        };
                        out = cat(&cat(&out, sep), &piece);
                    }
                }
                Val::Str(out)
            }
            // —— VB 专有 ——
            "Microsoft.VisualBasic.Strings::Chr" | "Microsoft.VisualBasic.Strings::ChrW" => {
                match a0 {
                    Some(Val::Int(i)) if (0..=0x10FFFF).contains(i) => {
                        Val::Str(char::from_u32(*i as u32).unwrap_or(HOLE).to_string())
                    }
                    _ => Val::Unknown,
                }
            }
            "Microsoft.VisualBasic.Strings::StrReverse" => match s0 {
                Some(s) => Val::Str(s.chars().rev().collect()),
                None => Val::Unknown,
            },
            _ => return None,
        })
    }
}

/// `String.Format` 的 `{n}` 替换。认不出的实参留洞。
fn format_braces(fmt: &str, args: &[Val]) -> String {
    let mut out = String::new();
    let mut rest = fmt;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(t) = tail.strip_prefix("{{") {
            out.push('{');
            rest = t;
            continue;
        }
        let Some(close) = tail.find('}') else {
            out.push_str(tail);
            return truncate_str(out);
        };
        let inner = &tail[1..close];
        let idx: usize = inner
            .split(':')
            .next()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(usize::MAX);
        match args.get(idx).and_then(to_text) {
            Some(s) => out.push_str(&s),
            None => out.push(HOLE),
        }
        rest = &tail[close + 1..];
    }
    out.push_str(rest);
    truncate_str(out)
}

fn decode(enc: Option<&Val>, b: &[u8]) -> String {
    let kind = match enc {
        Some(Val::Enc(k)) => *k,
        _ => 0,
    };
    match kind {
        1 => String::from_utf8_lossy(b).to_string(),
        2 => {
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(b).to_string(),
    }
    .replace('\0', &HOLE.to_string())
}

fn encode(enc: Option<&Val>, s: &str) -> Vec<u8> {
    let kind = match enc {
        Some(Val::Enc(k)) => *k,
        _ => 0,
    };
    match kind {
        2 => s
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect::<Vec<u8>>(),
        _ => s.as_bytes().to_vec(),
    }
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' || c == b'\r' || c == b'\n' || c == b' ' {
            continue;
        }
        let v = T.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn base64_encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(T[((v >> 18) & 63) as usize] as char);
        out.push(T[((v >> 12) & 63) as usize] as char);
        out.push(if n > 1 {
            T[((v >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            T[(v & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// `Environment.SpecialFolder` → 符号路径。写符号而不是展开，是因为真值依赖运行账户。
fn folder_symbol(v: i64) -> &'static str {
    match v {
        0 => "%DESKTOP%",
        2 => "%PROGRAMFILES%",
        5 => "%USERPROFILE%\\Documents",
        26 => "%APPDATA%",
        28 => "%LOCALAPPDATA%",
        35 => "%WINDIR%\\Fonts",
        36 => "%USERPROFILE%",
        37 => "%WINDIR%\\System32",
        38 => "%PROGRAMDATA%",
        40 => "%WINDIR%\\System32",
        41 => "%WINDIR%",
        42 => "%WINDIR%\\System32",
        43 => "%PROGRAMFILES%\\Common Files",
        46 => "%PROGRAMDATA%\\Templates",
        _ => "%SPECIALFOLDER%",
    }
}

impl Interp<'_, '_> {
    fn elem_at(&self, arr: &Val, idx: &Val) -> Val {
        let i = match idx {
            Val::Int(i) if *i >= 0 => *i as usize,
            _ => return Val::Unknown,
        };
        match self.obj(arr) {
            Some(Obj::Bytes(b)) => match b.get(i) {
                Some(v) => Val::Int(i64::from(*v)),
                None => Val::Unknown,
            },
            Some(Obj::OpaqueBytes(_)) => Val::Unknown,
            Some(Obj::Items(v)) => match v.get(i) {
                Some(x) => x.clone(),
                None => Val::Unknown,
            },
            None => Val::Unknown,
        }
    }

    /// 写数组。**不返回新值**：改的是堆上那个对象，所有持有者立刻可见。
    /// 往字节数组里写未知值时，整个数组降级成 `OpaqueBytes` ——
    /// 保留长度（循环还要用），但不再宣称任何一个字节的内容。
    fn store_elem(&mut self, arr: &Val, idx: &Val, v: Val) {
        let Val::Arr(id) = arr else { return };
        let Some(slot) = self.heap.get_mut(*id as usize) else {
            return;
        };
        let i = match idx {
            Val::Int(i) if *i >= 0 => *i as usize,
            _ => return,
        };
        match slot {
            Obj::Bytes(b) if i < b.len() => match v {
                Val::Int(k) => b[i] = (k & 0xFF) as u8,
                _ => {
                    let n = b.len();
                    *slot = Obj::OpaqueBytes(n);
                }
            },
            Obj::Items(items) if i < items.len() => items[i] = v,
            _ => {}
        }
    }
}

fn cmp_int(a: &Val, b: &Val) -> Option<i8> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Some(match x.cmp(y) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }),
        _ => None,
    }
}

/// 条件分支的比较。`idx` 见 ECMA-335 III.3.20 系列：2 beq / 3 bge / 4 bgt / 5 ble / 6 blt / 7 bne.un
fn compare(idx: u8, a: &Val, b: &Val) -> Option<bool> {
    let c = cmp_int(a, b)?;
    Some(match idx {
        2 => c == 0,
        3 => c >= 0,
        4 => c > 0,
        5 => c <= 0,
        6 => c < 0,
        7 => c != 0,
        8 => c >= 0, // bge.un / bgt.un 等在整数上等价，浮点不建模
        9 => c > 0,
        10 => c <= 0,
        11 => c < 0,
        _ => return None,
    })
}

/// 二元算术/位运算。opcode 按 ECMA-335 III.3.58：0x58 add … 0x64 shr.un。
fn binop(op: u8, a: &Val, b: &Val) -> Val {
    let (x, y) = match (a, b) {
        (Val::Int(x), Val::Int(y)) => (*x, *y),
        _ => return Val::Unknown,
    };
    match op {
        0x58 => Val::Int(x.wrapping_add(y)),
        0x59 => Val::Int(x.wrapping_sub(y)),
        0x5A => Val::Int(x.wrapping_mul(y)),
        0x5B | 0x5C => {
            if y == 0 {
                Val::Unknown
            } else {
                Val::Int(x.wrapping_div(y))
            }
        }
        0x5D | 0x5E => {
            if y == 0 {
                Val::Unknown
            } else {
                Val::Int(x.wrapping_rem(y))
            }
        }
        0x5F => Val::Int(x & y),
        0x60 => Val::Int(x | y),
        0x61 => Val::Int(x ^ y),
        0x62 => {
            if (0..64).contains(&y) {
                Val::Int(x.wrapping_shl(y as u32))
            } else {
                Val::Unknown
            }
        }
        0x63 | 0x64 => {
            if (0..64).contains(&y) {
                Val::Int(x.wrapping_shr(y as u32))
            } else {
                Val::Unknown
            }
        }
        _ => Val::Unknown,
    }
}

fn convert(v: Val) -> Val {
    match v {
        Val::Int(i) => Val::Int(i),
        // conv.* 作用在字符串/对象上不是合法 IL；保持 Unknown，不制造值
        _ => Val::Unknown,
    }
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}…")
}

/// 把字符串渲染成 `"…","…"` 形式；全 Unknown 的实参写成 `?`，不隐藏位置。

fn push_state(
    work: &mut Vec<(usize, Frame)>,
    seen: &mut HashMap<usize, HashSet<u64>>,
    pc: usize,
    f: Frame,
    queued: &mut usize,
) {
    if *queued >= MAX_STATES_PER_METHOD {
        return;
    }
    let e = seen.entry(pc).or_default();
    if e.len() >= MAX_STATES_PER_PC {
        return;
    }
    // 用摘要去重而不是把整个 Frame 存进 Vec 再线性比较：
    // 4,096 个状态时后者是 O(n²) 次帧比较，实测把单件样本拖到几分钟。
    if !e.insert(frame_key(&f)) {
        return;
    }
    work.push((pc, f));
    *queued += 1;
}

/// 帧的 64 位摘要。数组按**引用 id** 参与哈希（引用语义，内容变化不该影响状态身份）。
fn frame_key(f: &Frame) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for v in f.args.iter().chain(f.locals.iter()).chain(f.stack.iter()) {
        hash_val(v, &mut h);
    }
    h.finish()
}

fn hash_val<H: Hasher>(v: &Val, h: &mut H) {
    match v {
        Val::Unknown => 0u8.hash(h),
        Val::Null => 1u8.hash(h),
        Val::Int(i) => {
            2u8.hash(h);
            i.hash(h);
        }
        Val::Str(s) => {
            3u8.hash(h);
            s.hash(h);
        }
        Val::Sb(s) => {
            4u8.hash(h);
            s.hash(h);
        }
        Val::Arr(i) => {
            5u8.hash(h);
            i.hash(h);
        }
        Val::Enc(k) => {
            6u8.hash(h);
            k.hash(h);
        }
        Val::Type(t) => {
            7u8.hash(h);
            t.hash(h);
        }
    }
}

fn field_row(tok: u32) -> Option<u32> {
    let table = (tok >> 24) as usize;
    (table == tables::FIELD).then_some(tok & 0x00FF_FFFF)
}

fn offset_from(next: usize, delta: i64) -> Result<usize, ()> {
    let t = next as i64 + delta;
    if t < 0 {
        return Err(());
    }
    Ok(t as usize)
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_i8(b: &[u8], at: usize) -> Option<i8> {
    Some(*b.get(at)? as i8)
}

fn read_i64(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// 方法签名：返回 `(参数个数, 是否实例方法, 是否返回 void)`。
///
/// ECMA-335 II.23.2.1：`callconv` 之后（泛型还有 `GenParamCount`）是 `ParamCount`，
/// 再往后是返回类型。只解到"够算清栈"为止，不解参数类型。
fn sig_params(blob: &[u8]) -> Option<(u32, bool, bool)> {
    let conv = *blob.first()?;
    let mut p = 1usize;
    if conv & 0x10 != 0 {
        meta::compressed(blob, &mut p)?;
    }
    let n = meta::compressed(blob, &mut p)?;
    let ret = *blob.get(p)?;
    Some((n, conv & 0x20 != 0, ret == 0x01))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只跑 `run_body` 的机器：不碰 PE、不碰元数据。
    fn test_machine() -> Interp<'static, 'static> {
        Interp {
            data: &[],
            pe: None,
            md: None,
            methods: &[],
            owner: &[],
            fields: HashMap::new(),
            evidence: Vec::new(),
            seen_evidence: Vec::new(),
            heap: Vec::new(),
            recovered: Vec::new(),
            seen_recovered: Vec::new(),
            budget: TOTAL_BUDGET,
            methods_run: 0,
            calls_inlined: 0,
            current: String::new(),
            trace: false,
            started: std::time::Instant::now(),
            timed_out: false,
        }
    }

    /// 手写一段 IL：`for (i = 0; i < a.Length; i++) a[i] ^= 0x5A; return a;`
    ///
    /// 这段字节是**独立于任何编译器**构造的，用来证明"循环真的被展开到数组末尾"，
    /// 而不是"编译器的某种写法恰好被支持"。
    fn xor_loop_body() -> Vec<u8> {
        vec![
            0x16, 0x0A, // ldc.i4.0 ; stloc.0
            0x2B, 0x0D, // br.s -> 17
            0x02, 0x06, 0x02, 0x06, 0x91, 0x1F, 0x5A, 0x61, 0x9C, // a[i] ^= 0x5A
            0x06, 0x17, 0x58, 0x0A, // i = i + 1
            0x06, 0x02, 0x8E, 0x69, 0x32, 0xED, // i < a.Length ? -> 4
            0x02, 0x2A, // ldarg.0 ; ret
        ]
    }

    #[test]
    fn xor_loop_decrypts_the_whole_array() {
        let plain: Vec<u8> = b"C://Users//Public//payload.exe".to_vec();
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5A).collect();
        let mut m = test_machine();
        let arg = m.alloc_obj(Obj::Bytes(enc));
        let out = m
            .run_body(&xor_loop_body(), vec![arg], 0)
            .expect("方法体应能跑完");
        match m.obj(&out) {
            Some(Obj::Bytes(b)) => assert_eq!(b, &plain),
            other => panic!("期望字节数组，得到 {other:?}"),
        }
    }

    #[test]
    fn loop_unrolls_past_the_old_eight_state_cap() {
        // 旧实现每个 offset 只留 8 个状态，300 字节的数组会停在半路。
        let plain: Vec<u8> = (0..300u32).map(|i| b'a' + (i % 26) as u8).collect();
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5A).collect();
        let mut m = test_machine();
        let arg = m.alloc_obj(Obj::Bytes(enc));
        let out = m
            .run_body(&xor_loop_body(), vec![arg], 0)
            .expect("方法体应能跑完");
        match m.obj(&out) {
            Some(Obj::Bytes(b)) => assert_eq!(b, &plain),
            other => panic!("期望字节数组，得到 {other:?}"),
        }
    }

    #[test]
    fn budget_exhaustion_does_not_hang() {
        let plain = vec![b'x'; 4096];
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5A).collect();
        let mut m = test_machine();
        m.budget = 5_000; // 明显不够跑完 4KB
        let arg = m.alloc_obj(Obj::Bytes(enc));
        let t = std::time::Instant::now();
        let _ = m.run_body(&xor_loop_body(), vec![arg], 0);
        assert!(t.elapsed().as_secs() < 5, "预算到点必须立刻返回");
    }

    #[test]
    fn signature_counts_params_and_this() {
        // instance void M(int32) → callconv 0x20, paramcount 1, ret ELEMENT_TYPE_VOID
        assert_eq!(sig_params(&[0x20, 1, 0x01, 0x08]), Some((1, true, true)));
        // static string M(string, string) → 0x00, 2, ret 0x0E
        assert_eq!(
            sig_params(&[0x00, 2, 0x0E, 0x0E, 0x0E]),
            Some((2, false, false))
        );
        // generic instance: 0x30 (generic|hasthis), genparam 1, param 1, ret void
        assert_eq!(sig_params(&[0x30, 1, 1, 0x01, 0x08]), Some((1, true, true)));
    }

    #[test]
    fn base64_roundtrip() {
        let b = b"http://example.com/a";
        let e = base64_encode(b);
        assert_eq!(base64_decode(&e).as_deref(), Some(&b[..]));
    }

    #[test]
    fn format_replaces_placeholders() {
        let out = format_braces(
            "{0}\\{1}.exe",
            &[Val::Str("C:".into()), Val::Str("a".into())],
        );
        assert_eq!(out, "C:\\a.exe");
        // 实参认不出 → 留洞，不拿空串冒充
        let out = format_braces("{0}\\x", &[Val::Unknown]);
        assert!(out.contains(HOLE));
    }

    #[test]
    fn concat_keeps_unknown_as_hole() {
        let mut s = String::new();
        for a in [
            Val::Str("https://".into()),
            Val::Unknown,
            Val::Str("/api".into()),
        ] {
            s = cat(&s, &to_text(&a).unwrap_or_else(|| HOLE.to_string()));
        }
        assert_eq!(render_str(&s), "https://<*>/api");
    }

    #[test]
    fn path_combine_avoids_double_separator() {
        let p = {
            let mut out = String::new();
            for piece in ["%APPDATA%\\", "x"] {
                if out.is_empty() {
                    out = piece.to_string();
                } else {
                    let sep = if out.ends_with('\\') { "" } else { "\\" };
                    out = cat(&cat(&out, sep), piece);
                }
            }
            out
        };
        assert_eq!(p, "%APPDATA%\\x");
    }
}
