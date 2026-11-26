#![forbid(unsafe_code)]
//! L4 脱壳与仿真（§7.7.4）。
//!
//! # 这一层存在的理由，和它不做什么
//!
//! §7.1 的并行双轨里，本地那一半必须能处理"运行时才展开的真实代码"：加壳样本的文件字节与它
//! 真正执行的字节不是同一份，S2 特征码在文件上永远扫不到东西 —— 这不是"检出率低"，
//! 而是**判决面上根本没有那个内容**。L4 做的事就一件：在不创建进程的前提下，把解壳后的内存取回来，
//! 交给 S2/S4/S6 与 L3 复扫。
//!
//! 三条明确的不做：
//!
//! 1. **不执行宿主代码。** 本 crate 一个 `unsafe` 都没有（crate 级 `forbid`，机器可查），
//!    没有进程/线程创建、没有真分配、没有真 syscall：所有"执行"都是对我们自己分配的字节缓冲区
//!    做的取指-解码-改状态循环。这条承诺不需要读者相信注释，`#![forbid(unsafe_code)]` +
//!    依赖面检查就够（见 `tools/verify.sh` 的结构检查）。
//! 2. **不打分。** 解开一个包不是罪证 —— 合法加壳软件满地都是（§7.7.1 特意把"壳类型"作为 ML
//!    特征而不是惩罚项）。L4 的价值是**让 S2 看得见**；判决分数仍须来自不可变依据（§7.10.1、M2-13）。
//!    L4 自己只对"直接 syscall"这类**结构性事实**出分，且恒为 `Indicative`。
//! 3. **不编轨迹。** 未知 opcode、未模拟的 API、越权访问、预算用尽一律停机并说明是哪一种。
//!    "跳过一条继续跑"会产出一份真机上取不到的内存，而复扫命中就成了我们自己造出来的证据 ——
//!    那是这一层最坏的失效方式，比停在第 3 条指令坏得多。
//!
//! # 为什么不是 Unicorn
//!
//! Unicorn 是 GPL-2.0，不能内嵌进闭源产品（§13.1 已裁决），Capstone/Zydis 只解决反汇编、
//! 不解决"执行到一半把内存取回来"。所以指令语义这一半必须自研，代价换来的是**边界可控**：
//! 我们不认识的编码就停，而不是某个第三方库替我们决定怎么继续。

// 让 `tests/` 里同一份文件既能作为集成测试跑，也能挂进已获本机 Smart App Control 放行的
// lib 测试二进制（新编出的集成测试 exe 最容易被随机拦截，见 tools/verify.sh 的重试循环）。
extern crate self as r6_emu;

/// 动态行为意图分诊：只消费本层仿真观测，不读静态导入表、不写回判决。
pub mod behavior_ttp;
pub mod decode;
pub mod emu;
pub mod mem;

#[cfg(test)]
mod tests;

pub use decode::{
    condition_name, decode, mnemonic, Alu, DecodeError, Insn, LoopKind, MemRef, Mode, MoffsDir, Op,
    Operand, Refusal, RepKind, Seg, ShiftKind, StrOp, Width,
};
pub use emu::{emulate, AntiKind, Dump, Halt, Outcome, Stop, Trigger};
pub use mem::{Budget, DumpCandidate, Fault, Layout, Mem, Protect, Region, RegionKind};

// 同一份对账测试既作为集成测试跑，也挂进 lib 测试二进制：新编出的集成测试 exe 最容易被
// 本机 Smart App Control 拦掉，挂进已放行的 lib 测试里能保证这条对账一定被执行。
#[cfg(test)]
#[path = "../tests/x86_oracle.rs"]
mod x86_oracle_in_lib;

#[cfg(test)]
#[path = "../tests/unpack_e2e.rs"]
mod unpack_e2e_in_lib;
