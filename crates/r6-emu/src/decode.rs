//! x86 指令子集解码器（§7.7.4 的"自研最小子集"那一半）。
//!
//! # 边界是这个文件的产品
//!
//! 解码器的错误不会崩溃，只会**安静地解错长度**：长度错一字节，后面每条指令都是垃圾，
//! 而仿真器照样跑出一份"看起来像解壳"的内存。所以这里的纪律是：
//!
//! - 认不出的编码一律 `Err(DecodeError::Unsupported)`，**绝不"跳过一个字节继续"**；
//!   变体里带 opcode + ModRM 的 reg 域，好让扩展优先级由实测语料决定而不是由我猜。
//! - 操作数长度、立即数长度、位移长度逐条按 Intel 表写死，不用"通常如此"推断。
//! - `Insn` 是 `Copy` 的：解释器可以先把指令整个拷走再碰内存，避免"边改内存边借用指令"。
//! - `mnemonic()` 输出的字符串只为**对账**存在（与 dumpbin / Capstone 的助记符比长度和类别），
//!   它不参与任何判决。
//!
//! 本文件的正确性由 `tests/x86_oracle.rs` 用三个外部权威钉住：微软 MASM 编码、微软 dumpbin
//! 反汇编、Capstone(BSD-3) 反汇编。它们互为独立厂商实现，比我再写一个 Python 解码器强得多。

/// 仿真模式。决定默认操作数长度、压栈长度、以及 `0xFF /7` 这类"32 位有、64 位无效"的编码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    I386,
    X64,
}

impl Mode {
    pub const fn x64(self) -> bool {
        matches!(self, Mode::X64)
    }
    /// 压栈/弹出实际移动的字节数：i386 是操作数长度（0x66 下 2），x64 **恒为 8**
    /// （0x66 前缀在 x64 下对 push/pop 无效，这是规范里少数"前缀被忽略"的地方之一）。
    pub const fn stack_width(self, op16: bool) -> Width {
        match self {
            Mode::X64 => Width::W64,
            Mode::I386 => {
                if op16 {
                    Width::W16
                } else {
                    Width::W32
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    pub const fn bytes(self) -> usize {
        match self {
            Width::W8 => 1,
            Width::W16 => 2,
            Width::W32 => 4,
            Width::W64 => 8,
        }
    }
    pub const fn bits(self) -> u32 {
        (self.bytes() * 8) as u32
    }
    pub const fn mask(self) -> u64 {
        match self {
            Width::W8 => 0xFF,
            Width::W16 => 0xFFFF,
            Width::W32 => 0xFFFF_FFFF,
            Width::W64 => u64::MAX,
        }
    }
    pub const fn top_bit(self) -> u64 {
        1u64 << (self.bits() - 1)
    }
    /// 把 `v` 当作本宽度的**有符号**数解释。
    pub const fn signed(self, v: u64) -> i64 {
        let shift = 64 - self.bits();
        ((v as i64) << shift) >> shift
    }
    pub const fn wrap(self, v: u64) -> u64 {
        v & self.mask()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seg {
    Fs,
    Gs,
}

/// 内存操作数。`rip` = PC 相对（x64）；`a32` = 地址按 32 位算（x64 下 0x67，或 i386 默认）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemRef {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i64,
    pub rip: bool,
    pub a32: bool,
    pub seg: Option<Seg>,
}

#[derive(Debug, Clone, Copy)]
pub enum Operand {
    /// 8 位寄存器。`high` = AH/CH/DH/BH（无 REX 时索引 4..8 是高位寄存器，
    /// 有 REX 时同一编码是 SPL/BPL/SIL/DIL —— 读错就等于读了一个不存在的寄存器）
    R8 {
        idx: u8,
        high: bool,
    },
    Rn {
        idx: u8,
        w: Width,
    },
    M {
        w: Width,
        m: MemRef,
    },
    Imm {
        v: i64,
        w: Width,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepKind {
    Rep,
    Repnz,
}

/// `0F 54/55/56/57` 的四种位逻辑动作。**没有浮点语义**：
/// 它们对 16 字节逐位做与/与非/或/异或，不读不写 x87 状态，也不置浮点异常标志。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseLogicKind {
    /// 0F 54 `andps`：dst = dst & src
    And,
    /// 0F 55 `andnps`：dst = ~dst & src（SDM：先取反**目的**，不是源）
    AndNot,
    /// 0F 56 `orps`
    Or,
    /// 0F 57 `xorps`（编译器用它把 xmm 清零：`xorps xmm15, xmm15`）
    Xor,
}

/// SSE 位逻辑的第二操作数。寄存器形式直接给 xmm 下标；内存形式给地址计算式，
/// 由执行侧按 16 字节读 —— 与 `Operand` 分开，是因为 `Operand` 只表达整型宽度，
/// 硬塞一个 128 位宽度会牵动 read/write/addr_of 全链路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseSrc {
    Xmm(u8),
    Mem(MemRef),
}

/// `0F BA` 按 ModRM.reg 选出的四种位操作。reg 4..7 恰好对应 SDM 的编码顺序。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitTestKind {
    /// /4：只测试，把被测位送进 CF
    Bt,
    /// /5：测试并置 1
    Bts,
    /// /6：测试并清 0
    Btr,
    /// /7：测试并取反
    Btc,
}

/// 语义类别。解释器按这个分派，**不再看 opcode**——opcode 的解释只发生在这里。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Alu(Alu),
    Test,
    /// 移位/旋转：count 由 src 给出（1、CL、或立即数）
    Shift(ShiftKind),
    Mov,
    Movzx {
        from: Width,
    },
    Movsx {
        from: Width,
    },
    Lea,
    Push,
    Pop,
    PushAd,
    PopAd,
    PushF,
    PopF,
    IncDec(Alu),
    Neg,
    Not,
    Mul,
    Imul,
    ImulRm,
    ImulImm,
    Div,
    Jmp,
    Jcc,
    Call,
    Ret,
    Leave,
    Cmovcc,
    Setcc,
    Xchg,
    CmpXchg,
    Bswap,
    /// `0F BA /4../7`：BT / BTS / BTR / BTC（位测试，按 ModRM.reg 选动作）。
    /// 结果只落在 CF 上；`/5../7` 另外改写目的操作数。
    BitTest(BitTestKind),
    /// `0F 01 D0`：XGETBV —— 读扩展控制寄存器（XCR0），EDX:EAX 返回。
    /// MSVC 运行库的 `__isa_available` 靠它判断 OS 是否使能了 AVX 状态。
    Xgetbv,
    /// `0F 01 F9`：RDTSCP —— 读 TSC 并附 TSC_AUX（反调试/沙箱探测常用）。
    Rdtscp,
    /// `F7 /7`：IDIV —— **有符号**除法，与 `F7 /6` 的 DIV 只差符号语义。
    Idiv,
    /// `0F 54/55/56/57`：ANDPS/ANDNPS/ORPS/XORPS 的**位逻辑面**。
    /// 编译器最常用的是 `xorps xmmN, xmmN`（清零）—— 不建模它，x64 样本几乎寸步难行。
    SseLogic {
        kind: SseLogicKind,
        dst: u8,
        src: SseSrc,
    },
    /// `0F 10 / 0F 11`：MOVUPS 的 16 字节搬运（无对齐要求）。
    /// `to_xmm=true` 是载入，`false` 是写回。**只做 MOVUPS**：
    /// MOVAPS（0F 28/29）有对齐 #GP 语义、MOVSS（F3 前缀）只写低 32 位并保留高位，
    /// 两者都要额外模型，混进来就会"看起来支持 SSE"而在别处安静解错。
    SseMove {
        to_xmm: bool,
        xmm: u8,
        other: SseSrc,
    },
    /// `D9 /7`：FNSTCW m16 —— 把 x87 控制字写进内存。
    Fnstcw,
    /// `D9 /5`：FLDCW m16 —— 从内存装载 x87 控制字。
    Fldcw,
    /// `D6`：SALC（未公开指令）—— AL = CF ? 0xFF : 0。壳与混淆器用它做无分支取反。
    Salc,
    /// `0F C0/C1`：XADD r/m, r —— 原子交换后相加（SDM：TEMP = SRC + DST；SRC = DST；DST = TEMP）。
    Xadd,
    SignAcc,
    Nop,
    /// x87 初始化（DB E3）。仿真不建模 x87 寄存器栈/状态字，故语义为 no-op；
    /// 但它是有名字的真实指令，不能偷偷塞进 Nop——oracle 需要按 fninit 对账。
    FnInit,
    /// CET 间接分支落点标记（`wide` = ENDBR64，否则 ENDBR32）。语义是 no-op，但它标出的是
    /// "这里是 CFG 检查点"，仿真里控制流落到它上面与普通 nop 不同。
    Endbr {
        wide: bool,
    },
    Cpuid,
    Rdtsc,
    Syscall,
    Sysenter,
    Int,
    Iret,
    Hlt,
    Ud2,
    Cmc,
    Flag(FlagOp),
    Str(StrOp),
    Loop(LoopKind),
    Moffs(MoffsDir),
    Refuse(Refusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftKind {
    Rol,
    Ror,
    Rcl,
    Rcr,
    Shl,
    Shr,
    Sar,
    Shld,
    Shrd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagOp {
    Clc,
    Stc,
    Cld,
    Std,
    Cli,
    Sti,
    Lahf,
    Sahf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrOp {
    Movs,
    Cmps,
    Stos,
    Lods,
    Scas,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopKind {
    Loop,
    Loope,
    Loopne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoffsDir {
    /// mov acc, moffs
    ToAcc,
    /// mov moffs, acc
    FromAcc,
}

/// 结构上"合法但我们拒绝执行"的东西。这些不是解码失败，是**策略**：真 syscall、远转移、
/// FPU/SSE/MMX、AVX-512 前缀。拒绝的理由各不相同，报告里也就必须长得不一样。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// 0F 05 / 0F 34：直接系统调用（Hell's Gate 的形态，本身是线索）
    DirectSyscall,
    /// 远调用/远转移/段间跳转
    FarControl,
    /// x87 / MMX / SSE / AVX / AVX-512
    NonGprIsa,
    /// 0F 0D/0F 31 之外的特权或序列化指令
    Privileged,
}

/// 一条解码出来的指令。`Copy` 是刻意的（见模块头）。
#[derive(Debug, Clone, Copy)]
pub struct Insn {
    pub op: Op,
    pub len: usize,
    pub w: Width,
    pub dst: Option<Operand>,
    pub src: Option<Operand>,
    pub src2: Option<Operand>,
    pub cond: u8,
    /// 相对位移：**相对下一条指令**解释
    pub rel: i64,
    pub rep: Option<RepKind>,
    pub lock: bool,
    /// 字符串指令的访问宽度（movsb 是 1、movsd 是 w、movsq 是 8）
    pub str_w: Width,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// 窗口里放不下这条指令（取指跨越区域边界或样本以截断结尾）
    Truncated { need: usize, have: usize },
    /// 编码存在、但不在本子集里
    Unsupported {
        two_byte: bool,
        opcode: u16,
        reg_field: u8,
        has_modrm: bool,
        why: &'static str,
    },
    /// REX 之后又出现传统前缀等非法前缀组合
    BadPrefix { at: usize, byte: u8 },
}

#[derive(Debug, Clone, Copy)]
struct Pfx {
    op16: bool,
    addr32: bool,
    rex: u8,
    lock: bool,
    rep: Option<RepKind>,
    seg: Option<Seg>,
}

impl Pfx {
    const fn rex_w(&self) -> bool {
        self.rex & 8 != 0
    }
    const fn rex_b(&self) -> bool {
        self.rex & 1 != 0
    }
    const fn rex_x(&self) -> bool {
        self.rex & 2 != 0
    }
    const fn rex_r(&self) -> bool {
        self.rex & 4 != 0
    }
}

/// 解码结果里给对账用的助记符（Intel 语法，只到助记符级别）。
pub fn mnemonic(insn: &Insn) -> &'static str {
    match insn.op {
        Op::Alu(a) => match a {
            Alu::Add => "add",
            Alu::Or => "or",
            Alu::Adc => "adc",
            Alu::Sbb => "sbb",
            Alu::And => "and",
            Alu::Sub => "sub",
            Alu::Xor => "xor",
            Alu::Cmp => "cmp",
        },
        Op::Test => "test",
        Op::Shift(k) => match k {
            ShiftKind::Rol => "rol",
            ShiftKind::Ror => "ror",
            ShiftKind::Rcl => "rcl",
            ShiftKind::Rcr => "rcr",
            ShiftKind::Shl => "shl",
            ShiftKind::Shr => "shr",
            ShiftKind::Sar => "sar",
            ShiftKind::Shld => "shld",
            ShiftKind::Shrd => "shrd",
        },
        Op::Mov => "mov",
        Op::Movzx { .. } => "movzx",
        Op::Movsx { .. } => "movsx",
        Op::Lea => "lea",
        Op::Push => "push",
        Op::Pop => "pop",
        Op::PushAd => "pushad",
        Op::PopAd => "popad",
        Op::PushF => "pushfd",
        Op::PopF => "popfd",
        Op::IncDec(Alu::Add) => "inc",
        Op::IncDec(_) => "dec",
        Op::Neg => "neg",
        Op::Not => "not",
        Op::Mul => "mul",
        Op::Imul => "imul",
        Op::ImulRm => "imul",
        Op::ImulImm => "imul",
        Op::Div => "div",
        Op::Jmp => "jmp",
        Op::Jcc => CONDITION_NAMES[insn.cond as usize % 16],
        Op::Call => "call",
        Op::Ret => "ret",
        Op::Leave => "leave",
        Op::Cmovcc => "cmov",
        Op::Setcc => "set",
        Op::Xchg => "xchg",
        Op::CmpXchg => "cmpxchg",
        Op::BitTest(BitTestKind::Bt) => "bt",
        Op::BitTest(BitTestKind::Bts) => "bts",
        Op::BitTest(BitTestKind::Btr) => "btr",
        Op::BitTest(BitTestKind::Btc) => "btc",
        Op::Xgetbv => "xgetbv",
        Op::Rdtscp => "rdtscp",
        Op::Idiv => "idiv",
        Op::SseLogic { kind, .. } => match kind {
            SseLogicKind::And => "andps",
            SseLogicKind::AndNot => "andnps",
            SseLogicKind::Or => "orps",
            SseLogicKind::Xor => "xorps",
        },
        Op::SseMove { .. } => "movups",
        Op::Fnstcw => "fnstcw",
        Op::Fldcw => "fldcw",
        Op::Salc => "salc",
        Op::Xadd => "xadd",
        Op::Bswap => "bswap",
        Op::SignAcc => "cwde",
        Op::Nop => "nop",
        Op::FnInit => "fninit",
        Op::Endbr { wide: true } => "endbr64",
        Op::Endbr { wide: false } => "endbr32",
        Op::Cpuid => "cpuid",
        Op::Rdtsc => "rdtsc",
        Op::Syscall => "syscall",
        Op::Sysenter => "sysenter",
        Op::Int => "int",
        Op::Iret => "iretd",
        Op::Hlt => "halt",
        Op::Ud2 => "ud2",
        Op::Cmc => "cmc",
        Op::Flag(f) => match f {
            FlagOp::Clc => "clc",
            FlagOp::Stc => "stc",
            FlagOp::Cld => "cld",
            FlagOp::Std => "std",
            FlagOp::Cli => "cli",
            FlagOp::Sti => "sti",
            FlagOp::Lahf => "lahf",
            FlagOp::Sahf => "sahf",
        },
        Op::Str(s) => match (s, insn.rep) {
            (StrOp::Movs, Some(RepKind::Rep)) => "rep movs",
            (StrOp::Cmps, Some(RepKind::Rep)) => "rep cmps",
            (StrOp::Cmps, Some(RepKind::Repnz)) => "repne cmps",
            (StrOp::Stos, Some(RepKind::Rep)) => "rep stos",
            (StrOp::Lods, _) => "lods",
            (StrOp::Scas, Some(RepKind::Repnz)) => "repne scas",
            (StrOp::Movs, _) => "movs",
            (StrOp::Cmps, _) => "cmps",
            (StrOp::Stos, _) => "stos",
            (StrOp::Scas, _) => "scas",
        },
        Op::Loop(k) => match k {
            LoopKind::Loop => "loop",
            LoopKind::Loope => "loope",
            LoopKind::Loopne => "loopne",
        },
        Op::Moffs(_) => "mov",
        Op::Refuse(_) => "refuse",
    }
}

pub const CONDITION_NAMES: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

/// `cond` 索引 → 完整助记符（jcc 用 `j`+名字，setcc 用 `set`+名字）。
pub fn condition_name(cond: u8) -> &'static str {
    CONDITION_NAMES[cond as usize % 16]
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Truncated { need, have } => {
                write!(f, "取指窗口不足：需要 {need} 字节，只有 {have}")
            }
            DecodeError::Unsupported {
                two_byte,
                opcode,
                reg_field,
                has_modrm,
                why,
            } => write!(
                f,
                "不在子集：{}{:02X}{} —— {why}",
                if *two_byte { "0F " } else { "" },
                opcode,
                if *has_modrm {
                    format!(" /{reg_field}")
                } else {
                    String::new()
                },
            ),
            DecodeError::BadPrefix { at, byte } => {
                write!(f, "非法前缀组合：偏移 {at} 处的 {byte:02X}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

struct Cur<'a> {
    b: &'a [u8],
    i: usize,
    mode: Mode,
}

impl<'a> Cur<'a> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        let v = *self.b.get(self.i).ok_or(DecodeError::Truncated {
            need: self.i + 1,
            have: self.b.len(),
        })?;
        self.i += 1;
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<u64, DecodeError> {
        if self.i + n > self.b.len() {
            return Err(DecodeError::Truncated {
                need: self.i + n,
                have: self.b.len(),
            });
        }
        let mut v: u64 = 0;
        for k in 0..n {
            v |= (self.b[self.i + k] as u64) << (8 * k);
        }
        self.i += n;
        Ok(v)
    }
    fn imm8(&mut self) -> Result<i64, DecodeError> {
        Ok(self.byte()? as i8 as i64)
    }
    fn immv(&mut self, w: Width) -> Result<i64, DecodeError> {
        let v = self.take(w.bytes())?;
        Ok(w.signed(v))
    }
    /// x64：81 /r、C7 /0、累加器立即数 ALU（05/0D/…/3D）与 A9 在 REX.W 下的
    /// 立即数都是 imm32 符号扩展到 64 位，不是 imm64。读 8 字节会吞掉下一条指令。
    fn immv_x64(&mut self, w: Width) -> Result<i64, DecodeError> {
        if w == Width::W64 {
            let v = self.take(4)?;
            Ok((v as u32 as i32) as i64)
        } else {
            self.immv(w)
        }
    }
    fn u32rel(&mut self) -> Result<i64, DecodeError> {
        let v = self.take(4)?;
        Ok((v as u32) as i32 as i64)
    }
    fn unsupported(
        &self,
        two_byte: bool,
        opcode: u16,
        reg_field: u8,
        has_modrm: bool,
        why: &'static str,
    ) -> DecodeError {
        DecodeError::Unsupported {
            two_byte,
            opcode,
            reg_field,
            has_modrm,
            why,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Rm {
    Reg(u8),
    Mem(MemRef),
}

/// 解 ModRM + SIB + disp。`a32` 已经由前缀算好，这里只按编码规则走。
fn decode_rm(
    c: &mut Cur,
    pfx: &Pfx,
    two_byte: bool,
    opc: u16,
) -> Result<(u8, u8, Rm), DecodeError> {
    let m = c.byte()?;
    let md = m >> 6;
    let reg = ((m >> 3) & 7) | if pfx.rex_r() { 8 } else { 0 };
    let rm3 = m & 7;
    let mut mem = MemRef {
        base: None,
        index: None,
        scale: 1,
        disp: 0,
        rip: false,
        a32: pfx.addr32 || !c.mode.x64(),
        seg: pfx.seg,
    };
    let rm = if md == 3 {
        Rm::Reg(rm3 | if pfx.rex_b() { 8 } else { 0 })
    } else {
        let low = rm3 | if pfx.rex_b() { 8 } else { 0 };
        if rm3 == 4 {
            // SIB
            let sib = c.byte()?;
            let scale = 1u8 << (sib >> 6);
            let idx_raw = (sib >> 3) & 7;
            let base_raw = sib & 7;
            // index==4(且无 REX.X) 表示没有变址寄存器；REX.X 时 4 = R12，是合法变址
            let index = if idx_raw == 4 && !pfx.rex_x() {
                None
            } else {
                Some(idx_raw | if pfx.rex_x() { 8 } else { 0 })
            };
            let mut base = if base_raw == 5 {
                if md == 0 {
                    // SIB.base=5,mod=0：只有位移。REX.B 时是 RIP 相对
                    if pfx.rex_b() && c.mode.x64() {
                        mem.rip = true;
                    }
                    None
                } else {
                    Some(5 | if pfx.rex_b() { 8 } else { 0 })
                }
            } else {
                Some(base_raw | if pfx.rex_b() { 8 } else { 0 })
            };
            let disp = match md {
                0 => {
                    if base.is_none() {
                        if c.mode.x64() && pfx.rex_b() {
                            c.u32rel()?
                        } else {
                            // 绝对地址（32 位定宽）
                            (c.take(4)? as u32) as i64
                        }
                    } else {
                        0
                    }
                }
                1 => c.imm8()?,
                _ => c.u32rel()?,
            };
            mem.base = base.take();
            mem.index = index;
            mem.scale = scale;
            mem.disp = disp;
            if mem.base.is_none() && !mem.rip {
                mem.disp = disp;
            }
            Rm::Mem(mem)
        } else if rm3 == 5 && md == 0 {
            if c.mode.x64() {
                mem.rip = true;
                mem.disp = c.u32rel()?;
            } else {
                mem.disp = (c.take(4)? as u32) as i64;
            }
            Rm::Mem(mem)
        } else {
            let base = low;
            // mod=0 且 rm 不是 4/5 时**没有位移**（`88 18` = `mov [eax], bl` 只占 2 字节）。
            // 早先这里写成 `1 => imm8, _ => disp32`，于是每条 [reg] 寻址都多吞 4 个字节，
            // 后续指令全体错位 —— 长度对账一撞就露出来了。
            let disp = match md {
                0 => 0,
                1 => c.imm8()?,
                _ => c.u32rel()?,
            };
            mem.base = Some(base);
            mem.disp = disp;
            Rm::Mem(mem)
        }
    };
    let _ = (two_byte, opc);
    Ok((md, reg, rm))
}

fn rn(idx: u8, w: Width) -> Operand {
    Operand::Rn { idx, w }
}

/// 按宽度把 Rm 变成操作数。
fn rm_op(rm: Rm, w: Width) -> Operand {
    match rm {
        Rm::Reg(i) => {
            if w == Width::W8 {
                Operand::R8 {
                    idx: i,
                    high: (4..8).contains(&i),
                }
            } else {
                Operand::Rn { idx: i, w }
            }
        }
        Rm::Mem(m) => Operand::M { w, m },
    }
}

/// `rm` 必须是内存操作数（lea / 字符串目的之类），否则解码错误。
fn rm_mem(rm: Rm, w: Width, c: &Cur, two_byte: bool, opc: u16) -> Result<Operand, DecodeError> {
    match rm {
        Rm::Mem(m) => Ok(Operand::M { w, m }),
        Rm::Reg(_) => Err(c.unsupported(two_byte, opc, 0, true, "该编码要求内存操作数")),
    }
}

const fn alu_of(group: u8) -> Alu {
    match group {
        0 => Alu::Add,
        1 => Alu::Or,
        2 => Alu::Adc,
        3 => Alu::Sbb,
        4 => Alu::And,
        5 => Alu::Sub,
        6 => Alu::Xor,
        _ => Alu::Cmp,
    }
}

/// 移位组的 `/reg` → 语义。**这张表逐条对过外部权威**（微软 MASM 编码 + dumpbin 反汇编，
/// 见 `tests/fixtures/x86_oracle.tsv`）：`/0 ROL /1 ROR /2 RCL /3 RCR /4 SHL /5 SHR /7 SAR`。
/// 我最初把 `/2` 记成 ROL（"SHL 的别名"那类直觉），权威给出的字节是 `D1 D0` = `rcl`——
/// 记错这一格，仿真就会把一次带进位的循环移位执行成一次普通循环移位，而轨迹看着完全合理。
const fn shift_of(sub: u8) -> Option<ShiftKind> {
    match sub {
        0 => Some(ShiftKind::Rol),
        1 => Some(ShiftKind::Ror),
        2 => Some(ShiftKind::Rcl),
        3 => Some(ShiftKind::Rcr),
        4 => Some(ShiftKind::Shl),
        5 => Some(ShiftKind::Shr),
        6 => Some(ShiftKind::Shl),
        7 => Some(ShiftKind::Sar),
        _ => None,
    }
}

pub fn decode(bytes: &[u8], mode: Mode) -> Result<Insn, DecodeError> {
    let x64 = mode.x64();
    let mut c = Cur {
        b: bytes,
        i: 0,
        mode,
    };
    let mut pfx = Pfx {
        op16: false,
        addr32: false,
        rex: 0,
        lock: false,
        rep: None,
        seg: None,
    };

    // 前缀。**只看下一个字节，不是它就不消费**——早先版本先 `i += 1` 再判断，于是把 opcode
    // 也吃掉了一格，结果 `03 C3`（add eax,ebx）被解成 `C3`（ret）：整份轨迹从第一条指令就错位，
    // 而长度看起来依然"合理"。这个 bug 是外部权威（MASM 编码 + dumpbin/Capstone 长度）撞出来的。
    loop {
        let Some(&b) = bytes.get(c.i) else {
            return Err(DecodeError::Truncated {
                need: c.i + 1,
                have: bytes.len(),
            });
        };
        let is_pfx = matches!(
            b,
            0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65
        ) || (x64 && matches!(b, 0x40..=0x4f));
        if !is_pfx {
            break;
        }
        if pfx.rex != 0 {
            // REX 之后再来传统前缀不是合法编码（硬件把 0x66 当 opcode 的一部分处理，
            // 而我们要的是"不猜"）：显式拒绝，比解出一条没人能解释的指令好。
            return Err(DecodeError::BadPrefix { at: c.i, byte: b });
        }
        c.i += 1;
        match b {
            0x66 => pfx.op16 = true,
            0x67 => pfx.addr32 = true,
            0xF0 => pfx.lock = true,
            0xF2 => pfx.rep = Some(RepKind::Repnz),
            0xF3 => pfx.rep = Some(RepKind::Rep),
            // CS/SS/DS/ES 覆盖在平坦模型下无语义，接受并忽略
            0x2E | 0x36 | 0x3E | 0x26 => {}
            0x64 => pfx.seg = Some(Seg::Fs),
            0x65 => pfx.seg = Some(Seg::Gs),
            0x40..=0x4F => pfx.rex = b,
            _ => {}
        }
    }

    let w = if x64 && pfx.rex_w() {
        Width::W64
    } else if pfx.op16 {
        Width::W16
    } else {
        Width::W32
    };
    let sw = mode.stack_width(pfx.op16);
    // 地址尺寸覆盖（0x67）**整个拒绝**，不是"按 32 位处理"。半处理会让循环/字符串计数的
    // 宽度与地址宽度不一致，解出一条现实中不存在的轨迹；而 i386 的 0x67 意味着 16 位寻址，
    // 我们连段限长的语义都没有。真实代码里它极罕见，语料实测会告诉我们何时值得补。

    // 地址尺寸覆盖（0x67）**整个拒绝**，但要等读到 opcode 之后再报：把 0x67 本身当 opcode 报出去，
    // "停在哪个编码"就成了前缀而不是那条真指令（对账测试正是这样把它抓住的）。
    let addr_override = pfx.addr32;
    let mut two_byte = false;
    let mut opc = c.byte()? as u16;
    if opc == 0x0F {
        two_byte = true;
        opc = c.byte()? as u16;
        if opc == 0x38 || opc == 0x3A || opc == 0x3B {
            return Err(c.unsupported(two_byte, opc, 0, true, "0F 38/3A 三字节扩展"));
        }
    }
    let o = opc as u8;

    // 0x67 在 x64 下表示"这次访存按 32 位地址算"，`decode_rm` 已经把 addr32 透传到
    // MemRef.a32（emu.addr_of 会按 32 位回绕），所以是可以忠实执行的。i386 下 0x67
    // 表示 16 位寻址，需要段限长语义，仍然拒绝。
    if addr_override && !c.mode.x64() {
        return Err(c.unsupported(
            two_byte,
            opc,
            0,
            false,
            "地址尺寸覆盖不在本子集（16/32 位寻址混用需段语义）",
        ));
    }
    // ---- 00..3F：八个 ALU 组 ×8 形态 ----
    if !two_byte && o < 0x40 {
        let g = (o >> 3) & 7;
        let l = o & 7;
        let alu = Op::Alu(alu_of(g));
        let mk = |dst: Operand, src: Operand, len: usize, w8: bool| Insn {
            op: alu,
            len,
            w: if w8 { Width::W8 } else { w },
            dst: Some(dst),
            src: Some(src),
            src2: None,
            cond: 0,
            rel: 0,
            rep: pfx.rep,
            lock: pfx.lock,
            str_w: Width::W8,
        };
        match l {
            0..=3 => {
                let (md, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
                let _ = md;
                // 四种形态：l=0 r/m8,r8；l=1 r/m,r（全宽）；l=2 r8,r/m8；l=3 r,r/m（全宽）。
                // 字节形态是偶数 l（0/2）。原来写 `l < 2` 把 l=1 当字节、l=2 当全宽，
                // 于是 `48 29 C4`（sub rsp,rax，l=1）被解成 sub spl,al —— 只改了 RSP 的
                // 第 8~15 位，整个栈帧错开 0x5798，函数返回时 ret 从零槽取到 0。
                let bw = l & 1 == 0;
                let (a, b) = if l == 0 || l == 1 {
                    (
                        rm_op(rm, if bw { Width::W8 } else { w }),
                        rn(reg, if bw { Width::W8 } else { w }),
                    )
                } else {
                    (
                        rn(reg, if bw { Width::W8 } else { w }),
                        rm_op(rm, if bw { Width::W8 } else { w }),
                    )
                };
                let (dst, src, wid) = if bw {
                    (fix8(a, pfx.rex != 0), fix8(b, pfx.rex != 0), Width::W8)
                } else {
                    (a, b, w)
                };
                return Ok(Insn {
                    op: alu,
                    len: c.i,
                    w: wid,
                    dst: Some(dst),
                    src: Some(src),
                    src2: None,
                    cond: 0,
                    rel: 0,
                    rep: pfx.rep,
                    lock: pfx.lock,
                    str_w: Width::W8,
                });
            }
            4 | 5 => {
                // 累加器与立即数
                let (wid, imm) = if l == 4 {
                    (Width::W8, c.imm8()?)
                } else {
                    (w, c.immv_x64(w)?)
                };
                let acc = if wid == Width::W8 {
                    fix8(rm_op(Rm::Reg(0), Width::W8), pfx.rex_b())
                } else {
                    rn(0, wid)
                };
                return Ok(mk(
                    acc,
                    Operand::Imm { v: imm, w: wid },
                    c.i,
                    wid == Width::W8,
                ));
            }
            _ => {
                return Err(c.unsupported(two_byte, opc, l, false, "段寄存器/BCD 调整形态"));
            }
        }
    }

    // ---- 其余逐条 ----
    match (two_byte, o) {
        (false, 0x60) | (false, 0x61) if !x64 => {
            let op = if o == 0x60 { Op::PushAd } else { Op::PopAd };
            Ok(plain(op, c.i, sw, pfx))
        }
        (false, 0x40..=0x4F) if !x64 => {
            // i386 下 0x40-0x4F 是 inc/dec r32
            let is_inc = (o & 8) == 0;
            let idx = o & 7;
            let dst = rn(idx, w);
            Ok(plain(
                Op::IncDec(if is_inc { Alu::Add } else { Alu::Sub }),
                c.i,
                w,
                pfx,
            )
            .with_dst(dst))
        }
        (false, 0x50..=0x57) => {
            let dst = rn((o & 7) | if pfx.rex_b() { 8 } else { 0 }, sw);
            Ok(plain(Op::Push, c.i, sw, pfx).with_src(dst))
        }
        (false, 0x58..=0x5F) => {
            let dst = rn((o & 7) | if pfx.rex_b() { 8 } else { 0 }, sw);
            Ok(plain(Op::Pop, c.i, sw, pfx).with_dst(dst))
        }
        (false, 0x63) => {
            // MOVSXD r64, r/m32：把 32 位源符号扩展到 64 位目的。mingw 的
            // `_ValidateImageBase` 用 `movsxd rdx,eax` 把 e_lfanew 转成指针偏移，
            // 不认这条会停在 CRT 初始化中途（而它跟恶意逻辑无关）。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            Ok(plain(Op::Movsx { from: Width::W32 }, c.i, w, pfx)
                .with_dst(rn(reg, w))
                .with_src(rm_op(rm, Width::W32)))
        }
        (false, 0x68) => {
            let v = (c.take(4)? as u32) as i32 as i64;
            Ok(plain(Op::Push, c.i, sw, pfx).with_src(Operand::Imm { v, w: Width::W64 }))
        }
        (false, 0x6A) => {
            let v = c.imm8()?;
            Ok(plain(Op::Push, c.i, sw, pfx).with_src(Operand::Imm { v, w: Width::W64 }))
        }
        (false, 0x69) | (false, 0x6B) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let imm = if o == 0x69 { c.immv_x64(w)? } else { c.imm8()? };
            Ok(Insn {
                op: Op::ImulImm,
                len: c.i,
                w,
                dst: Some(rn(reg, w)),
                src: Some(rm_op(rm, w)),
                src2: Some(Operand::Imm { v: imm, w }),
                cond: 0,
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (false, 0x70..=0x7F) => {
            let rel = c.imm8()?;
            Ok(plain(Op::Jcc, c.i, w, pfx).with_cond_rel(o & 15, rel))
        }
        (false, 0x80) | (false, 0x81) | (false, 0x82) | (false, 0x83) => {
            // 立即数 ALU 组。0x82 是 0x80 的别名（规范上无效，多数 CPU 接受）—— 一并拒绝更稳
            if o == 0x82 {
                return Err(c.unsupported(two_byte, opc, 0, true, "0x82 是历史别名，拒绝"));
            }
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let _ = reg;
            let bw = o == 0x80;
            let wid = if bw { Width::W8 } else { w };
            let imm = if bw || o == 0x83 {
                c.imm8()?
            } else {
                c.immv_x64(w)?
            };
            let alu = alu_of(reg);
            Ok(Insn {
                op: Op::Alu(alu),
                len: c.i,
                w: wid,
                dst: Some(if bw {
                    fix8(rm_op(rm, Width::W8), pfx.rex_b())
                } else {
                    rm_op(rm, w)
                }),
                src: Some(Operand::Imm { v: imm, w: wid }),
                src2: None,
                cond: 0,
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (false, 0x84) | (false, 0x85) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let wid = if o == 0x84 { Width::W8 } else { w };
            Ok(Insn {
                op: Op::Test,
                len: c.i,
                w: wid,
                dst: Some(if wid == Width::W8 {
                    fix8(rm_op(rm, Width::W8), pfx.rex_b())
                } else {
                    rm_op(rm, w)
                }),
                src: Some(if wid == Width::W8 {
                    fix8(rm_op(Rm::Reg(reg), Width::W8), pfx.rex_r())
                } else {
                    rn(reg, w)
                }),
                src2: None,
                cond: 0,
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (false, 0x86) | (false, 0x87) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let wid = if o == 0x86 { Width::W8 } else { w };
            let a = if wid == Width::W8 {
                fix8(rm_op(rm, Width::W8), pfx.rex_b())
            } else {
                rm_op(rm, w)
            };
            let b = if wid == Width::W8 {
                fix8(rm_op(Rm::Reg(reg), Width::W8), pfx.rex_r())
            } else {
                rn(reg, w)
            };
            Ok(plain(Op::Xchg, c.i, wid, pfx).with_dst(a).with_src(b))
        }
        (false, 0x88) | (false, 0x89) | (false, 0x8A) | (false, 0x8B) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let bw = o == 0x88 || o == 0x8A;
            let wid = if bw { Width::W8 } else { w };
            let (dst, src) = if o == 0x88 || o == 0x89 {
                (rm_op(rm, wid), rn_or8(reg, bw, w, pfx.rex != 0))
            } else {
                (rn_or8(reg, bw, w, pfx.rex != 0), rm_op(rm, wid))
            };
            let dst = if bw { fix8(dst, pfx.rex != 0) } else { dst };
            let src = if bw { fix8(src, pfx.rex != 0) } else { src };
            Ok(plain(Op::Mov, c.i, wid, pfx).with_dst(dst).with_src(src))
        }
        (false, 0x8C) | (false, 0x8E) => Err(c.unsupported(two_byte, opc, 0, true, "段寄存器存取")),
        (false, 0x8D) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let m = rm_mem(rm, w, &c, two_byte, opc)?;
            Ok(plain(Op::Lea, c.i, w, pfx).with_dst(rn(reg, w)).with_src(m))
        }
        (false, 0x8F) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            if x64 {
                return Err(c.unsupported(two_byte, opc, reg, true, "x64 下 0x8F /0 无效"));
            }
            Ok(plain(Op::Pop, c.i, sw, pfx).with_dst(rm_op(rm, sw)))
        }
        (false, 0x90) => {
            // nop / xchg acc, reg
            if pfx.rex != 0 {
                return Ok(plain(Op::Xchg, c.i, w, pfx)
                    .with_dst(rn(0, w))
                    .with_src(rn(pfx.rex_b() as u8, w)));
            }
            Ok(plain(Op::Nop, c.i, w, pfx))
        }
        (false, 0x91..=0x97) => Ok(plain(Op::Xchg, c.i, w, pfx)
            .with_dst(rn(0, w))
            .with_src(rn((o & 7) | if pfx.rex_b() { 8 } else { 0 }, w))),
        (false, 0x98) => Ok(plain(Op::SignAcc, c.i, w, pfx)),
        (false, 0x99) => Ok(plain(Op::SignAcc, c.i, w, pfx).with_cond(1)),
        (false, 0x9C) => Ok(plain(Op::PushF, c.i, sw, pfx)),
        (false, 0x9D) => Ok(plain(Op::PopF, c.i, sw, pfx)),
        (false, 0x9E) => Ok(plain(Op::Flag(FlagOp::Sahf), c.i, w, pfx)),
        (false, 0x9F) => Ok(plain(Op::Flag(FlagOp::Lahf), c.i, w, pfx)),
        (false, 0xA0..=0xA3) => {
            // moffs：位移宽度 = 地址宽度
            let aw = if x64 && !pfx.addr32 {
                Width::W64
            } else {
                Width::W32
            };
            let off = c.take(aw.bytes())? as i64;
            let bw = (o & 1) == 0;
            let wid = if bw { Width::W8 } else { w };
            let m = Operand::M {
                w: wid,
                m: MemRef {
                    base: None,
                    index: None,
                    scale: 1,
                    disp: off,
                    rip: false,
                    a32: aw == Width::W32,
                    seg: pfx.seg,
                },
            };
            let acc = if bw {
                fix8(rm_op(Rm::Reg(0), Width::W8), pfx.rex_b())
            } else {
                rn(0, wid)
            };
            let op = Op::Moffs(if o == 0xA0 || o == 0xA1 {
                MoffsDir::ToAcc
            } else {
                MoffsDir::FromAcc
            });
            let (dst, src) = if o == 0xA0 || o == 0xA1 {
                (acc, m)
            } else {
                (m, acc)
            };
            Ok(plain(op, c.i, wid, pfx).with_dst(dst).with_src(src))
        }
        (false, 0xA4)
        | (false, 0xA5)
        | (false, 0xA6)
        | (false, 0xA7)
        | (false, 0xAA)
        | (false, 0xAB)
        | (false, 0xAC)
        | (false, 0xAD)
        | (false, 0xAE)
        | (false, 0xAF) => {
            let kind = match o {
                0xA4 | 0xA5 => StrOp::Movs,
                0xA6 | 0xA7 => StrOp::Cmps,
                0xAA | 0xAB => StrOp::Stos,
                0xAC | 0xAD => StrOp::Lods,
                _ => StrOp::Scas,
            };
            let sw2 = if (o & 1) == 0 { Width::W8 } else { w };
            Ok(Insn {
                op: Op::Str(kind),
                len: c.i,
                w,
                dst: None,
                src: None,
                src2: None,
                cond: 0,
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: sw2,
            })
        }
        (false, 0xA8) | (false, 0xA9) => {
            let (wid, imm) = if o == 0xA8 {
                (Width::W8, c.imm8()?)
            } else {
                (w, c.immv_x64(w)?)
            };
            let acc = if wid == Width::W8 {
                fix8(rm_op(Rm::Reg(0), Width::W8), pfx.rex_b())
            } else {
                rn(0, wid)
            };
            Ok(plain(Op::Test, c.i, wid, pfx)
                .with_dst(acc)
                .with_src(Operand::Imm { v: imm, w: wid }))
        }
        (false, 0xB0..=0xB7) => {
            let imm = c.byte()? as i64;
            Ok(plain(Op::Mov, c.i, Width::W8, pfx)
                .with_dst(fix8(
                    rm_op(
                        Rm::Reg((o & 7) | if pfx.rex_b() { 8 } else { 0 }),
                        Width::W8,
                    ),
                    pfx.rex_b(),
                ))
                .with_src(Operand::Imm {
                    v: imm,
                    w: Width::W8,
                }))
        }
        (false, 0xB8..=0xBF) => {
            // x64 下 REX.W + B8 = movabs r64, imm64（8 字节立即数）
            let iw = if x64 && pfx.rex_w() { Width::W64 } else { w };
            let v = c.take(iw.bytes())? as i64;
            Ok(plain(Op::Mov, c.i, iw, pfx)
                .with_dst(rn((o & 7) | if pfx.rex_b() { 8 } else { 0 }, iw))
                .with_src(Operand::Imm { v, w: iw }))
        }
        (false, 0xC0) | (false, 0xC1) | (false, 0xD0) | (false, 0xD2) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let Some(k) = shift_of(reg) else {
                return Err(c.unsupported(two_byte, opc, reg, true, "移位组该子编码无定义"));
            };
            let bw = o == 0xC0 || o == 0xD0 || o == 0xD2;
            let wid = if bw { Width::W8 } else { w };
            let imm = if o == 0xC0 || o == 0xC1 {
                c.byte()? as u64
            } else {
                1
            };
            // D2/D3 计数来自 CL：编码成 Imm 会把语义写死成常数，所以留给解释器用 cond=1 标记
            let count = Operand::Imm {
                v: imm as i64,
                w: Width::W8,
            };
            let dst = if bw {
                fix8(rm_op(rm, Width::W8), pfx.rex_b())
            } else {
                rm_op(rm, w)
            };
            Ok(Insn {
                op: Op::Shift(k),
                len: c.i,
                w: wid,
                dst: Some(dst),
                src: Some(count),
                src2: None,
                cond: if o == 0xD2 { 1 } else { 0 },
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (false, 0xD1) | (false, 0xD3) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let Some(k) = shift_of(reg) else {
                return Err(c.unsupported(two_byte, opc, reg, true, "移位组该子编码无定义"));
            };
            // D1 = 移 1 位；D3 = 移 CL 位。两者编码都不含立即数，所以计数来源记在 cond 上
            // （cond=1 是"读 CL"的暗号，解释器据此取寄存器而不是读 src）。
            Ok(Insn {
                op: Op::Shift(k),
                len: c.i,
                w,
                dst: Some(rm_op(rm, w)),
                src: None,
                src2: None,
                cond: if o == 0xD3 { 1 } else { 0 },
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (false, 0xC2) => {
            let n = c.take(2)? as i64;
            Ok(plain(Op::Ret, c.i, w, pfx).with_imm(n))
        }
        (false, 0xC3) => Ok(plain(Op::Ret, c.i, w, pfx).with_imm(0)),
        (false, 0xC9) => Ok(plain(Op::Leave, c.i, sw, pfx)),
        (false, 0xCC) => Ok(plain(Op::Int, c.i, w, pfx).with_imm(3)),
        (false, 0xCD) => {
            let n = c.byte()? as i64;
            Ok(plain(Op::Int, c.i, w, pfx).with_imm(n))
        }
        (false, 0xC6) | (false, 0xC7) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            if reg != 0 {
                return Err(c.unsupported(two_byte, opc, reg, true, "X87 扩展名（C6/C7 /n!=0）"));
            }
            let bw = o == 0xC6;
            let wid = if bw { Width::W8 } else { w };
            let imm = if bw {
                c.imm8()?
            } else {
                c.immv_x64(w)?
            };
            let dst = if bw {
                fix8(rm_op(rm, Width::W8), pfx.rex_b())
            } else {
                rm_op(rm, w)
            };
            Ok(plain(Op::Mov, c.i, wid, pfx)
                .with_dst(dst)
                .with_src(Operand::Imm { v: imm, w: wid }))
        }
        (false, 0xDB) => {
            // DB E3 = fninit：重置 x87 状态字。仿真不建模 x87 状态，没什么可重置的，
            // 按 no-op 忠实处理；否则 CRT 的 _fpreset 会卡住整条初始化链。
            let b = c.byte()?;
            if b == 0xE3 {
                Ok(plain(Op::FnInit, c.i, w, pfx))
            } else {
                Err(c.unsupported2(two_byte, opc, "x87 浮点指令面"))
            }
        }
        (false, 0xC4)
        | (false, 0xC5)
        | (false, 0x62)
        | (false, 0x6D)
        | (false, 0x6F)
        // 0xD6（SALC）与 0xD9（x87 控制字 FNSTCW/FLDCW）已单独实现，不再走这条兜底
        | (false, 0xD4)
        | (false, 0xD5)
        | (false, 0xD7)
        | (false, 0xD8)
        | (false, 0xDA)
        | (false, 0xDC..=0xDF)
        | (false, 0xE4..=0xE7)
        | (false, 0x27)
        | (false, 0x2F)
        | (false, 0x37)
        | (false, 0x3F)
        | (false, 0x06)
        | (false, 0x07)
        | (false, 0x0E)
        | (false, 0x16)
        | (false, 0x17)
        | (false, 0x1E)
        | (false, 0x1F) => {
            let why = if (0xD8..=0xDF).contains(&o) {
                "x87/MMX/SSE 浮点与向量指令面"
            } else if o == 0xC4 || o == 0xC5 || o == 0x62 {
                "VEX/EVEX（AVX/AVX-512）前缀即 opcode"
            } else {
                "段寄存器/BCD/端口 IO"
            };
            Err(c.unsupported2(two_byte, opc, why))
        }
        (false, 0xE0..=0xE3) => {
            let rel = c.imm8()?;
            // 逐条钉死：`db 0E0/0E1/0E2/0E3` 喂给 dumpbin 与 Capstone 都答
            // E0=loopne、E1=loope、E2=loop、E3=jecxz。**E1 与 E2 不是 LOOP/LOOPE 的直觉顺序**，
            // 我最初按"E1=LOOP"写，两条权威实现一起把它纠了回来；记反之后每条用 LOOP 解壳的
            // 样本都会在错误的循环次数上收敛，而轨迹看着完全正常。
            let kind = match o {
                0xE0 => LoopKind::Loopne,
                0xE1 => LoopKind::Loope,
                0xE2 => LoopKind::Loop,
                _ => {
                    return Err(c.unsupported(
                        two_byte,
                        opc,
                        0,
                        false,
                        "E3 是 JCXZ，计数条件不同，不在本子集",
                    ))
                }
            };
            Ok(plain(Op::Loop(kind), c.i, w, pfx).with_rel(rel))
        }
        (false, 0xE8) => {
            let rel = c.u32rel()?;
            Ok(plain(Op::Call, c.i, w, pfx).with_rel(rel))
        }
        (false, 0xE9) | (false, 0xEB) => {
            let rel = if o == 0xE9 { c.u32rel()? } else { c.imm8()? };
            Ok(plain(Op::Jmp, c.i, w, pfx).with_rel(rel))
        }
        (false, 0xEA) | (false, 0x9A) => Ok(plain(Op::Refuse(Refusal::FarControl), c.i, w, pfx)),
        (false, 0xF4) => Ok(plain(Op::Hlt, c.i, w, pfx)),
        (false, 0xF5) => Ok(plain(Op::Cmc, c.i, w, pfx)),
        (false, 0xF8) | (false, 0xF9) => Ok(plain(
            Op::Flag(if o == 0xF8 { FlagOp::Clc } else { FlagOp::Stc }),
            c.i,
            w,
            pfx,
        )),
        (false, 0xFA) | (false, 0xFB) | (false, 0xFC) | (false, 0xFD) => {
            let f = match o {
                0xFA => FlagOp::Cli,
                0xFB => FlagOp::Sti,
                0xFC => FlagOp::Cld,
                _ => FlagOp::Std,
            };
            Ok(plain(Op::Flag(f), c.i, w, pfx))
        }
        (false, 0xFE) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            if reg > 1 {
                return Err(c.unsupported(two_byte, opc, reg, true, "0xFE 只定义 /0 /1"));
            }
            Ok(plain(
                Op::IncDec(if reg == 0 { Alu::Add } else { Alu::Sub }),
                c.i,
                Width::W8,
                pfx,
            )
            .with_dst(fix8(rm_op(rm, Width::W8), pfx.rex_b())))
        }
        (false, 0xFF) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            // FF 组：/0 inc /1 dec /2 call /3 callf /4 jmp /5 jmpf /6 push /7 pop(仅 i386)
            let op = match reg {
                0 => Op::IncDec(Alu::Add),
                1 => Op::IncDec(Alu::Sub),
                2 => Op::Call,
                4 => Op::Jmp,
                6 => Op::Push,
                3 | 5 => return Ok(plain(Op::Refuse(Refusal::FarControl), c.i, w, pfx)),
                7 => {
                    if x64 {
                        return Err(c.unsupported(two_byte, opc, reg, true, "x64 下 FF /7 无效"));
                    }
                    Op::Pop
                }
                _ => return Err(c.unsupported(two_byte, opc, reg, true, "FF 组该子编码无定义")),
            };
            let target_width = match op {
                Op::Call | Op::Jmp | Op::Push | Op::Pop => sw,
                _ => w,
            };
            let rmv = rm_op(rm, target_width);
            let mut ins = plain(op, c.i, w, pfx);
            match op {
                Op::IncDec(_) => ins.dst = Some(rmv),
                Op::Pop => ins.dst = Some(rmv),
                _ => ins.src = Some(rmv),
            }
            Ok(ins)
        }
        (false, 0xD6) => {
            // SALC（也叫 SETALC）：未公开但真实存在。`AL = CF ? 0xFF : 0`。
            // 壳与混淆器用它做无分支的"取全 1/全 0"，所以不认它等于直接放弃这类样本。
            // 只在 32 位有效；x64 下 D6 是无效指令，按子集外拒绝。
            if c.mode.x64() {
                return Err(c.unsupported(false, 0xD6, 0, false, "SALC 只在 32 位有效"));
            }
            Ok(plain(Op::Salc, c.i, Width::W8, pfx))
        }
        (false, 0xD9) => {
            // x87 **只建模控制字这一小块**：CRT 的浮点初始化会 `fnstcw` 保存、
            // 改完再 `fldcw` 恢复。整块 x87 状态（ST(i)、状态字、tag word）不建模，
            // 其余 D8..DF 编码继续显式拒绝 —— 半个 x87 比没有更危险。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let m = match rm {
                Rm::Mem(m) => m,
                Rm::Reg(_) => {
                    return Err(c.unsupported(false, 0xD9, reg, true, "x87 寄存器形式（ST(i)）未建模"))
                }
            };
            match reg {
                5 => Ok(plain(Op::Fldcw, c.i, Width::W16, pfx).with_src(Operand::M {
                    w: Width::W16,
                    m,
                })),
                7 => Ok(plain(Op::Fnstcw, c.i, Width::W16, pfx).with_dst(Operand::M {
                    w: Width::W16,
                    m,
                })),
                _ => Err(c.unsupported(false, 0xD9, reg, true, "x87 其余编码未建模（只做控制字）")),
            }
        }
        (false, 0xF6) | (false, 0xF7) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let bw = o == 0xF6;
            let wid = if bw { Width::W8 } else { w };
            let dst = if bw {
                fix8(rm_op(rm, Width::W8), pfx.rex_b())
            } else {
                rm_op(rm, w)
            };
            let op = match reg {
                0 | 1 => {
                    // test r/m, imm —— 注意 imm8 **不做符号扩展**（与 80 /0 那条相反）
                    let v = if bw {
                        c.byte()? as u64 as i64
                    } else {
                        c.take(w.bytes())? as i64
                    };
                    return Ok(plain(Op::Test, c.i, wid, pfx)
                        .with_dst(dst)
                        .with_src(Operand::Imm { v, w: wid }));
                }
                2 => Op::Not,
                3 => Op::Neg,
                4 => Op::Mul,
                5 => Op::Imul,
                6 => Op::Div,
                // /7 是 **IDIV**（有符号），不是"无定义"。原实现把 6..7 之外全拒，
                // 于是 `F7 FF`（idiv edi）被记成 decode_gap —— 量测里 1 件停在这里。
                _ => Op::Idiv,
            };
            Ok(plain(op, c.i, wid, pfx).with_dst(dst))
        }
        // ---- 0F 两位 ----
        (true, 0xC0) | (true, 0xC1) => {
            // XADD r/m, r。写回顺序**不能反**：先把旧 DST 写进 SRC，再把和写进 DST。
            // 若 dst==src（`xadd eax,eax`），顺序反了结果就完全不同 ——
            // 真机上等价于"翻倍"，反了就是"不变"。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let bw = o == 0xC0;
            let wid = if bw { Width::W8 } else { w };
            let dst = if bw {
                fix8(rm_op(rm, Width::W8), pfx.rex_b())
            } else {
                rm_op(rm, w)
            };
            Ok(plain(Op::Xadd, c.i, wid, pfx)
                .with_dst(dst)
                .with_src(rn_or8(reg, bw, w, pfx.rex_r())))
        }
        (true, 0x10) | (true, 0x11) => {
            // MOVUPS：16 字节原样搬运，**没有对齐要求**，也没有浮点解释。
            // 有 F3 前缀是 MOVSS（只写低 32 位、高位保留）—— 那个"部分写"我们没建模，
            // 具名拒绝：否则 xmm 的高 12 字节会停在旧值，而样本可能正靠那个旧值算后面的东西。
            if pfx.rep.is_some() {
                return Err(c.unsupported2(
                    two_byte,
                    opc,
                    "MOVSS/MOVSD 的部分写未建模（F3/F2 前缀）",
                ));
            }
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let other = match rm {
                Rm::Reg(i) => SseSrc::Xmm(i & 15),
                Rm::Mem(m) => SseSrc::Mem(m),
            };
            Ok(plain(
                Op::SseMove {
                    to_xmm: o == 0x10,
                    xmm: reg & 15,
                    other,
                },
                c.i,
                w,
                pfx,
            ))
        }
        (true, 0x54) | (true, 0x55) | (true, 0x56) | (true, 0x57) => {
            // SSE 位逻辑面。**只做逐位运算**，不做数据移动（0F 10/11/28/29 仍未实现）：
            // 位运算没有舍入、没有 MXCSR 标志、没有对齐要求，语义是闭合的；
            // 而 movaps 的对齐 #GP 与 movups 的部分重叠行为需要额外模型，
            // 混在一起做就会"看起来支持 SSE"，实际在别处安静解错。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let kind = match o {
                0x54 => SseLogicKind::And,
                0x55 => SseLogicKind::AndNot,
                0x56 => SseLogicKind::Or,
                _ => SseLogicKind::Xor,
            };
            let src = match rm {
                Rm::Reg(i) => SseSrc::Xmm(i & 15),
                Rm::Mem(m) => SseSrc::Mem(m),
            };
            Ok(plain(
                Op::SseLogic {
                    kind,
                    dst: reg & 15,
                    src,
                },
                c.i,
                w,
                pfx,
            ))
        }
        (true, 0x01) => {
            // 组 7（系统指令面）。本子集只实现 MSVC 运行库在**用户态**真的会发的两条：
            //   0F 01 D0  XGETBV  —— `__isa_available` 读 XCR0 决定走不走 AVX 路径
            //   0F 01 F9  RDTSCP  —— 带 TSC_AUX 的时间戳（反调试常用）
            // 其余（SGDT/SIDT/LGDT/LIDT/SMSW/LMSW/INVLPG/SWAPGS/XSETBV）需要段表、
            // 控制寄存器或特权级模型。**逐个点名拒绝**，不要混成一句"系统面" ——
            // 那会让读数的人以为要扩的是整块指令面，而不是某一条。
            let modrm = c.byte()?;
            match modrm {
                0xD0 => Ok(plain(Op::Xgetbv, c.i, w, pfx)),
                0xF9 => Ok(plain(Op::Rdtscp, c.i, w, pfx)),
                0xD1 => Err(c.unsupported2(two_byte, opc, "XSETBV 需特权级 #GP 语义")),
                0xF8 => Err(c.unsupported2(two_byte, opc, "SWAPGS 仅内核态")),
                _ => {
                    // 内存形式（mod != 11）：/0 sgdt /1 sidt /2 lgdt /3 lidt
                    // /4 smsw /6 lmsw /7 invlpg。这些都要段描述符表或 CR0 模型。
                    let why: &'static str = match (modrm >> 3) & 7 {
                        0 => "SGDT 需 GDT 模型",
                        1 => "SIDT 需 IDT 模型",
                        2 => "LGDT 需 GDT 模型（且特权）",
                        3 => "LIDT 需 IDT 模型（且特权）",
                        4 => "SMSW 需 CR0 模型",
                        6 => "LMSW 需 CR0 模型（且特权）",
                        _ => "INVLPG 需 TLB 模型（且特权）",
                    };
                    Err(c.unsupported(two_byte, opc, (modrm >> 3) & 7, true, why))
                }
            }
        }
        (true, 0x05) | (true, 0x34) => {
            let op = if o == 0x05 { Op::Syscall } else { Op::Sysenter };
            Ok(plain(op, c.i, w, pfx))
        }
        (true, 0x0B) => Ok(plain(Op::Ud2, c.i, w, pfx)),
        (true, 0x0E) | (true, 0x07) | (true, 0x30) | (true, 0x32) | (true, 0x33) => {
            Ok(plain(Op::Refuse(Refusal::Privileged), c.i, w, pfx))
        }
        (true, 0x1E) => {
            // 长度必须解对，否则后面全部错位。语义上 CET 落点与普通多字节 nop 都是 no-op，
            // 但**要按字节把它们区分开**：外部权威给出 `F3 0F 1E FA` = endbr64、
            // `F3 0F 1E FB` = endbr32（区分位在 ModRM 的最后一名，不在运行模式、也不在 reg 域），
            // 其余 `0F 1E /6` 形态是 nop。
            let m = bytes.get(c.i).copied().unwrap_or(0);
            let (_, _, _) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            if matches!(pfx.rep, Some(RepKind::Rep)) && (m == 0xFA || m == 0xFB) {
                return Ok(plain(Op::Endbr { wide: m == 0xFA }, c.i, w, pfx));
            }
            Ok(plain(Op::Nop, c.i, w, pfx))
        }
        (true, 0x1F) => {
            let (_, _, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let _ = rm;
            Ok(plain(Op::Nop, c.i, w, pfx))
        }
        (true, 0x31) => Ok(plain(Op::Rdtsc, c.i, w, pfx)),
        (true, 0xA2) => Ok(plain(Op::Cpuid, c.i, w, pfx)),
        (true, 0x40..=0x4F) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            Ok(plain(Op::Cmovcc, c.i, w, pfx)
                .with_cond(o & 15)
                .with_dst(rn(reg, w))
                .with_src(rm_op(rm, w)))
        }
        (true, 0x80..=0x8F) => {
            let rel = c.u32rel()?;
            Ok(plain(Op::Jcc, c.i, w, pfx).with_cond_rel(o & 15, rel))
        }
        (true, 0x90..=0x9F) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let _ = reg;
            Ok(plain(Op::Setcc, c.i, Width::W8, pfx)
                .with_cond(o & 15)
                .with_dst(fix8(rm_op(rm, Width::W8), pfx.rex_b())))
        }
        (true, 0xA0) | (true, 0xA1) | (true, 0xA8) | (true, 0xA9) => {
            // 段寄存器压栈/弹出：它们**不是**普通的 Push/Pop——压的是段选择子（16 位），
            // 而在 x64 下除 FS/GS 外全部无效。解成 Push 会让解释器写错栈宽，所以显式拒绝。
            Err(c.unsupported(two_byte, opc, 0, false, "段寄存器 push/pop"))
        }
        (true, 0xA4) | (true, 0xAC) | (true, 0xA5) | (true, 0xAD) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            // 外部权威的读法（`0F AC D8 04` = `shrd eax,ebx,4`：AC 的 reg 域是**第二个源**）：
            // A4/A5 = SHLD（reg 是源），AC/AD = SHRD（reg 是源），**只有 reg==2 时才是 ROR**，
            // 那时 reg 域才是子操作号。混为一谈会把一次 shrd 解成"未定义子编码"。
            let by_cl = o == 0xA5 || o == 0xAD;
            let (k, src) = match (o, reg) {
                (0xA4, _) | (0xA5, _) => (ShiftKind::Shld, Some(rn(reg, w))),
                (0xAC, 1) | (0xAD, 1) => (ShiftKind::Shld, Some(rn(reg, w))),
                (0xAC, 2) | (0xAD, 2) => (ShiftKind::Ror, None),
                _ => (ShiftKind::Shrd, Some(rn(reg, w))),
            };
            let count = if by_cl {
                // A5/AD 的计数来自 CL，编码里**没有**立即数字节（`0F A5 D8` 只有 3 字节）
                None
            } else {
                Some(c.byte()? as i64)
            };
            let dst = rm_op(rm, w);
            Ok(Insn {
                op: Op::Shift(k),
                len: c.i,
                w,
                dst: Some(dst),
                src,
                src2: count.map(|v| Operand::Imm { v, w: Width::W8 }),
                cond: if by_cl { 1 } else { 0 },
                rel: 0,
                rep: pfx.rep,
                lock: pfx.lock,
                str_w: Width::W8,
            })
        }
        (true, 0xAF) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            Ok(plain(Op::ImulRm, c.i, w, pfx)
                .with_dst(rn(reg, w))
                .with_src(rm_op(rm, w)))
        }
        (true, 0xB6) | (true, 0xB7) | (true, 0xBE) | (true, 0xBF) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let from = if o == 0xB6 || o == 0xBE {
                Width::W8
            } else {
                Width::W16
            };
            let op = if o == 0xB6 || o == 0xB7 {
                Op::Movzx { from }
            } else {
                Op::Movsx { from }
            };
            Ok(plain(op, c.i, w, pfx)
                .with_dst(rn(reg, w))
                .with_src(rm_op(rm, from)))
        }
        (true, 0xBC) | (true, 0xBD) => {
            if pfx.rep.is_some() {
                // F3 0F BC/BD 是 TZCNT/LZCNT，不是带前缀的 BSF/BSR。把它们当 SHR/SHL 执行
                // 等于**替样本编造语义**（结果可能碰巧一样，进位/零标志一定不一样），所以拒绝。
                return Err(c.unsupported(
                    two_byte,
                    opc,
                    0,
                    true,
                    "F3 前缀的 0F BC/BD 是 TZCNT/LZCNT，不在本子集",
                ));
            }
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            Ok(plain(
                Op::Shift(if o == 0xBC {
                    ShiftKind::Shl
                } else {
                    ShiftKind::Shr
                }),
                c.i,
                w,
                pfx,
            )
            .with_dst(rn(reg, w))
            .with_src(rm_op(rm, w))
            .with_cond(if o == 0xBC { 2 } else { 3 }))
        }
        // BT/BTS/BTR/BTC 有**两套编码**，第三操作数的形态不同：
        //   0F A3 / AB / B3 / BB   r/m, r     —— 位偏移在寄存器里
        //   0F BA /4 /5 /6 /7 ib  r/m, imm8  —— 位偏移是立即数
        // 第一版只写了 0F BA 并当成"寄存器偏移"，MASM 生成的真实字节
        // （`bt edx,ecx` = `0F A3 CA`）当场把它证伪 —— 夹具的价值就在这里。
        (true, 0xA3) | (true, 0xAB) | (true, 0xB3) | (true, 0xBB) => {
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let kind = match o {
                0xA3 => BitTestKind::Bt,
                0xAB => BitTestKind::Bts,
                0xB3 => BitTestKind::Btr,
                _ => BitTestKind::Btc,
            };
            Ok(plain(Op::BitTest(kind), c.i, w, pfx)
                .with_dst(rm_op(rm, w))
                .with_src(rn(reg, w)))
        }
        (true, 0xBA) => {
            // 0F BA 的 ModRM.reg 是**动作选择**（4..7），位偏移是紧跟的 imm8。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let kind = match reg {
                4 => BitTestKind::Bt,
                5 => BitTestKind::Bts,
                6 => BitTestKind::Btr,
                7 => BitTestKind::Btc,
                // 0..3 在 SDM 里是保留编码（会 #UD）。报出来，不猜。
                _ => {
                    return Err(c.unsupported2(
                        two_byte,
                        opc,
                        "0F BA 的 reg 只允许 4..7（bt/bts/btr/btc 立即数形式）",
                    ))
                }
            };
            let imm = c.byte()?;
            Ok(plain(Op::BitTest(kind), c.i, w, pfx)
                .with_dst(rm_op(rm, w))
                .with_src(Operand::Imm {
                    v: imm as i64,
                    w: Width::W8,
                }))
        }
        (true, 0xB0) | (true, 0xB1) => {
            // CMPXCHG r/m, r：把累加器与目的比较，相等则写入源，否则把目的载入累加器。
            // LOCK 前缀在单线程仿真里天然原子，忽略即可（pfx.lock 已解析）。
            let (_, reg, rm) = decode_rm(&mut c, &pfx, two_byte, opc)?;
            let bw = o == 0xB0;
            let wid = if bw { Width::W8 } else { w };
            let dst = if bw {
                fix8(rm_op(rm, Width::W8), pfx.rex != 0)
            } else {
                rm_op(rm, w)
            };
            let src = rn_or8(reg, bw, w, pfx.rex != 0);
            Ok(plain(Op::CmpXchg, c.i, wid, pfx)
                .with_dst(dst)
                .with_src(src))
        }
        (true, 0xC8..=0xCF) => {
            let idx = (o & 7) | if pfx.rex_b() { 8 } else { 0 };
            Ok(plain(Op::Bswap, c.i, w, pfx).with_dst(rn(idx, w)))
        }
        (true, 0x00..=0x04)
        | (true, 0x08..=0x0D)
        | (true, 0x10..=0x17)
        | (true, 0x20..=0x2F)
        | (true, 0x70..=0x7F)
        | (true, 0xA6)
        | (true, 0xA7)
        | (true, 0xB2)
        | (true, 0xB4)
        | (true, 0xB5)
        | (true, 0xB8)
        | (true, 0xB9)
        // 0xC0/0xC1（XADD）已单独实现
        | (true, 0xC2..=0xC7)
        | (true, 0xD0..=0xFF) => {
            let why = if (0x10..=0x2F).contains(&o) {
                "SSE 数据移动/逻辑面"
            } else if o == 0xB8 || o == 0xB9 {
                // 0F B8 = JMPE（无 F3）/ POPCNT（F3 前缀），0F B9 = UD1。
                // 原文写 "0xB8..0xBB 都是 POPCNT 类"是错的：0F BA 是 bt/bts/btr/btc，
                // 已在上面的分支单独解码；0F BB = BTC（旧编码），不在本子集。
                "POPCNT/JMPE（需要前缀语义区分）"
            } else {
                "系统/缓存/SSE/3DNow 面"
            };
            Err(c.unsupported2(two_byte, opc, why))
        }
        (tb, other) => Err(c.unsupported(tb, other as u16, 0, false, "本子集未定义该 opcode")),
    }
}

/// 无 REX 时索引 4..7 的 8 位寄存器是 AH/CH/DH/BH；有 REX 时是 SPL/BPL/SIL/DIL。
fn fix8(op: Operand, has_rex: bool) -> Operand {
    match op {
        Operand::R8 { idx, high } => Operand::R8 {
            idx,
            high: if has_rex { false } else { high },
        },
        other => other,
    }
}

fn rn_or8(reg: u8, bw: bool, w: Width, rex_r: bool) -> Operand {
    if bw {
        fix8(
            Operand::R8 {
                idx: reg,
                high: (4..8).contains(&reg),
            },
            rex_r,
        )
    } else {
        Operand::Rn { idx: reg, w }
    }
}

fn plain(op: Op, len: usize, w: Width, pfx: Pfx) -> Insn {
    Insn {
        op,
        len,
        w,
        dst: None,
        src: None,
        src2: None,
        cond: 0,
        rel: 0,
        rep: pfx.rep,
        lock: pfx.lock,
        str_w: Width::W8,
    }
}

impl Insn {
    fn with_dst(mut self, o: Operand) -> Self {
        self.dst = Some(o);
        self
    }
    fn with_src(mut self, o: Operand) -> Self {
        self.src = Some(o);
        self
    }
    fn with_imm(mut self, v: i64) -> Self {
        self.src = Some(Operand::Imm { v, w: Width::W64 });
        self
    }
    fn with_rel(mut self, rel: i64) -> Self {
        self.rel = rel;
        self
    }
    fn with_cond(mut self, c: u8) -> Self {
        self.cond = c;
        self
    }
    fn with_cond_rel(mut self, c: u8, rel: i64) -> Self {
        self.cond = c;
        self.rel = rel;
        self
    }
}

impl Cur<'_> {
    fn unsupported2(&self, two_byte: bool, opcode: u16, why: &'static str) -> DecodeError {
        DecodeError::Unsupported {
            two_byte,
            opcode,
            reg_field: 0,
            has_modrm: false,
            why,
        }
    }
}
