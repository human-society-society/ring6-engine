// 指令语义与闭合 API 模拟。本文件通过 `include!` 并入 `emu` 模块，与之共享作用域。
//
// # 语义的写法约定
//
// 每个 ALU 语义都走同一对函数（`alu_run` 算值、`alu_flags` 算标志），因为**标志位是仿真里
// 最容易安静出错的地方**：分支条件读的是标志，标志错了控制流就改道，而寄存器看起来还正常。
// 所以标志规则按 Intel 的表逐条写，并被 `tests.rs` 的边界用例（溢出、借位、符号、奇偶）
// 与 MASM 夹具一起钉住。
//
// 计数与掩码：移位计数按宽度取模（8/16/32 → &31，64 → &63），计数为 0 时**不改标志**
// （Intel 明确保留，很多壳用它做"看不见的一致性检查"）。

use crate::decode::{Alu, StrOp};

impl Session<'_> {
    fn exec(&mut self, insn: &Insn, next: u64) -> Result<Flow, Stop> {
        match insn.op {
            Op::Alu(a) => {
                let src = self.read_op(insn.src.as_ref().unwrap(), next)?;
                let dst = self.read_op(insn.dst.as_ref().unwrap(), next)?;
                let w = insn.w;
                let r = self.alu_run(a, dst, src, w);
                if a != Alu::Cmp {
                    self.write(insn.dst.as_ref().unwrap(), r, next)?;
                }
                Ok(Flow::Next)
            }
            Op::Test => {
                let src = self.read_op(insn.src.as_ref().unwrap(), next)?;
                let dst = self.read_op(insn.dst.as_ref().unwrap(), next)?;
                let r = dst & src;
                self.f.cf = false;
                self.f.of = false;
                self.f.zf = insn.w.wrap(r) == 0;
                self.f.sf = r & insn.w.top_bit() != 0;
                self.f.pf = parity8(insn.w.wrap(r) as u8);
                self.f.af = false;
                Ok(Flow::Next)
            }
            Op::IncDec(a) => {
                let dst = self.read_op(insn.dst.as_ref().unwrap(), next)?;
                let w = insn.w;
                // INC/DEC 保留 CF —— 单独走一条路径，否则一次 `inc` 会覆盖掉刚由 add 建立的进位链
                let cf = self.f.cf;
                // DEC 就是减 1。写成"减去宽度内全 1 再加 1"会得到 2^bits，按位宽截断后等于减 0 ——
                // 于是 `dec ecx` 变成空转，`jne` 永远为真，一次解壳循环要等到访存越界才停。
                let r = self.alu_run(a, dst, 1, w);
                self.write(insn.dst.as_ref().unwrap(), r, next)?;
                self.f.cf = cf;
                Ok(Flow::Next)
            }
            Op::Shift(_) => self.do_shift(insn, next),
            Op::Mov => {
                let v = self.read_op(insn.src.as_ref().unwrap(), next)?;
                self.write(insn.dst.as_ref().unwrap(), v, next)
                    .map(|_| Flow::Next)
            }
            Op::Movzx { from } => {
                // 零扩展：只取源宽度那几字节，不碰高位
                let raw = self.read_op(insn.src.as_ref().unwrap(), next)?;
                self.write(insn.dst.as_ref().unwrap(), from.wrap(raw), next)
                    .map(|_| Flow::Next)
            }
            Op::Movsx { from } => {
                // 符号扩展：先按**源**宽度解释成有符号，再让目的宽度包住它
                let raw = from.wrap(self.read_op(insn.src.as_ref().unwrap(), next)?);
                let v = from.signed(raw);
                self.write(insn.dst.as_ref().unwrap(), v as u64, next)
                    .map(|_| Flow::Next)
            }
            Op::Lea => {
                let m = match insn.src.as_ref().unwrap() {
                    Operand::M { m, .. } => m,
                    _ => {
                        return Err(Stop::Decode {
                            at: self.rip,
                            err: DecodeError::Unsupported {
                                two_byte: false,
                                opcode: 0x8D,
                                reg_field: 0,
                                has_modrm: true,
                                why: "lea 要求内存操作数",
                            },
                        })
                    }
                };
                let a = self.addr_of(m, next);
                self.write(insn.dst.as_ref().unwrap(), a, next)
                    .map(|_| Flow::Next)
            }
            Op::Push => {
                let w = self.stack_width();
                let v = self.read_op(insn.src.as_ref().unwrap(), next)?;
                if let Err(f) = self.push_val(w.wrap(v), w) {
                    return Err(Stop::Memory { at: self.rip, fault: f });
                }
                Ok(Flow::Next)
            }
            Op::Pop => {
                let w = self.stack_width();
                let v = match self.pop_val(w) {
                    Ok(v) => v,
                    Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
                };
                self.write(insn.dst.as_ref().unwrap(), v, next)
                    .map(|_| Flow::Next)
            }
            Op::PushAd | Op::PopAd => {
                // 32 位下的 8 寄存器压/弹（0x60/0x61）。顺序按 Intel：PUSHAD 压 ESP 的原值
                let w = Width::W32;
                if insn.op == Op::PushAd {
                    let esp = self.gpr(RSP, w);
                    for i in [RAX, RCX, RDX, RBX, 4u8, RBP, RSI, RDI] {
                        let v = if i == 4 { esp } else { self.gpr(i, w) };
                        if let Err(f) = self.push_val(v, w) {
                            return Err(Stop::Memory { at: self.rip, fault: f });
                        }
                    }
                } else {
                    for i in [RDI, RSI, RBP, 4u8, RBX, RDX, RCX, RAX] {
                        let v = match self.pop_val(w) {
                            Ok(v) => v,
                            Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
                        };
                        if i != 4 {
                            self.set_gpr(i, w, v);
                        }
                    }
                }
                Ok(Flow::Next)
            }
            Op::PushF => {
                let w = self.stack_width();
                let packed = self.flags_packed();
                if let Err(f) = self.push_val(w.wrap(packed), w) {
                    return Err(Stop::Memory { at: self.rip, fault: f });
                }
                Ok(Flow::Next)
            }
            Op::PopF => {
                let w = self.stack_width();
                let v = match self.pop_val(w) {
                    Ok(v) => v,
                    Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
                };
                self.flags_unpack(v);
                Ok(Flow::Next)
            }
            Op::Neg => {
                let d = insn.dst.as_ref().unwrap();
                let v = self.read_op(d, next)?;
                let w = insn.w;
                let r = w.wrap(((!(v as i64)) as u64).wrapping_add(1));
                self.f.cf = w.wrap(v) != 0;
                self.f.zf = r == 0;
                self.f.sf = r & w.top_bit() != 0;
                self.f.pf = parity8(r as u8);
                self.f.of = r == w.top_bit();
                self.write(d, r, next).map(|_| Flow::Next)
            }
            Op::Not => {
                let d = insn.dst.as_ref().unwrap();
                let v = self.read_op(d, next)?;
                self.write(d, insn.w.wrap((!(v as i64)) as u64), next)
                    .map(|_| Flow::Next)
            }
            Op::Mul | Op::Imul | Op::Div | Op::Idiv => self.do_muldiv(insn, next),
            Op::ImulRm | Op::ImulImm => {
                // 两操作数（0F AF）与三操作数带立即数（69/6B）：结果只取低半部，
                // CF/OF 在"高半部不是低半部的符号扩展"时置位 —— 多态引擎用它做自校验
                let a = self.read_op(insn.dst.as_ref().unwrap(), next)?;
                let b = self.read_op(insn.src.as_ref().unwrap(), next)?;
                let w = insn.w;
                // i64*i64 对 64 位操作数会溢出（debug panic / release abort）。
                // 用 i128 承载全积，与 do_muldiv 的 Imul 同一口径；CF/OF 照样是
                // "全积 != 低半的符号扩展"。
                let p = (w.signed(a) as i128) * (w.signed(b) as i128);
                let lo = w.wrap(p as u64);
                self.write(insn.dst.as_ref().unwrap(), lo, next)?;
                let ne = p != (w.signed(lo) as i128);
                self.f.cf = ne;
                self.f.of = ne;
                Ok(Flow::Next)
            }
            Op::Jmp => {
                // 经 IAT 的 jmp（导入 thunk / 尾部调用）：尾部调用的返回地址本来就在栈顶
                // ——thunk 自己没压栈，API 的 ret 弹的就是原始调用者的返回帧，不是猜的。
                // 于是按普通 API 调用处理，api_return 会正确弹回并做 stdcall 清栈。
                if let Some(Operand::M { m, .. }) = insn.src.as_ref() {
                    let slot = self.addr_of(m, next);
                    if let Some((dll, name)) = self.iat.get(&slot).cloned() {
                        return self.call_api(&dll, &name);
                    }
                }
                // mingw 的导入 thunk：`mov rax,[__imp_F]; call rax`。这时目标是寄存器，
                // 值是槽里的原始 Hint/Name RVA（真机由加载器改写成函数地址）。
                if let Some(api) = self.register_iat_target(insn.src.as_ref(), next) {
                    return self.call_api(&api.0, &api.1);
                }
                let t = self.jump_target(insn, next)?;
                self.jump_to(t)
            }
            Op::Jcc => {
                if self.cond_true(insn.cond) {
                    let t = self.jump_target(insn, next)?;
                    self.jump_to(t)
                } else {
                    Ok(Flow::Next)
                }
            }
            Op::Call => {
                let w = self.stack_width();
                if let Err(f) = self.push_val(next, w) {
                    return Err(Stop::Memory { at: self.rip, fault: f });
                }
                // `call dword ptr [0x00402100]` 是"经过 IAT 调用"：**分流要看槽位地址，
                // 不是槽里存的值**。槽里在未加载的镜像文件里是 ILT 的 RVA（或 0），
                // 读值再跳转会把我们带到导入表自己身上 —— 这个错是夹具撞出来的：
                // 它停在 `ExecDenied @0x402120`，那个地址正是 ILT 的位置。
                if let Some(Operand::M { m, .. }) = insn.src.as_ref() {
                    let slot = self.addr_of(m, next);
                    if let Some((dll, name)) = self.iat.get(&slot).cloned() {
                        return self.call_api(&dll, &name);
                    }
                }
                if let Some(api) = self.register_iat_target(insn.src.as_ref(), next) {
                    return self.call_api(&api.0, &api.1);
                }
                let t = self.jump_target(insn, next)?;
                self.jump_to(t)
            }
            Op::Ret => {
                let w = self.stack_width();
                let extra = match insn.src.as_ref() {
                    Some(Operand::Imm { v, .. }) => *v as u64,
                    _ => 0,
                };
                let t = match self.pop_val(w) {
                    Ok(v) => v,
                    Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
                };
                let sp = self.gpr(RSP, w).wrapping_add(extra);
                self.set_gpr(RSP, w, sp);
                if t == HALT_MARK {
                    return Err(Stop::Halted {
                        halt: Halt::ReturnedToSentinel,
                        at: t,
                    });
                }
                self.jump_to(t)
            }
            Op::Leave => {
                let w = self.stack_width();
                let bp = self.gpr(RBP, w);
                self.set_gpr(RSP, w, bp);
                let v = match self.pop_val(w) {
                    Ok(v) => v,
                    Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
                };
                self.set_gpr(RBP, w, v);
                Ok(Flow::Next)
            }
            Op::Cmovcc => {
                if self.cond_true(insn.cond) {
                    let v = self.read_op(insn.src.as_ref().unwrap(), next)?;
                    self.write(insn.dst.as_ref().unwrap(), v, next)
                        .map(|_| Flow::Next)
                } else {
                    Ok(Flow::Next)
                }
            }
            Op::Setcc => {
                let v = self.cond_true(insn.cond) as u64;
                self.write(insn.dst.as_ref().unwrap(), v, next)
                    .map(|_| Flow::Next)
            }
            Op::Xchg => {
                let a = insn.dst.as_ref().unwrap();
                let b = insn.src.as_ref().unwrap();
                let av = self.read_op(a, next)?;
                let bv = self.read_op(b, next)?;
                self.write(a, bv, next)?;
                self.write(b, av, next).map(|_| Flow::Next)
            }
            Op::CmpXchg => {
                // 累加器与目的按宽度比较（CMP 的副产物是标志，尤其 ZF）；相等则写源，
                // 否则把目的载入累加器。单线程仿真里 LOCK 天然原子。
                let d = insn.dst.as_ref().unwrap();
                let s = insn.src.as_ref().unwrap();
                let acc = self.gpr(RAX, insn.w);
                let dv = self.read_op(d, next)?;
                let equal = insn.w.wrap(acc) == insn.w.wrap(dv);
                self.alu_run(Alu::Cmp, acc, dv, insn.w);
                if equal {
                    let sv = self.read_op(s, next)?;
                    self.write(d, sv, next)?;
                } else {
                    self.set_gpr(RAX, insn.w, dv);
                }
                Ok(Flow::Next)
            }
            Op::BitTest(kind) => {
                // Intel SDM, BT/BTS/BTR/BTC：
                //   **寄存器形式**：位偏移按位宽取模（SDM 原文 "the offset is taken modulo
                //     the operand size"），位就在那个寄存器里。
                //   **内存形式**：偏移**不取模** —— 位基址按 (offset/位宽) 个元素前进，
                //     余数才是元素内位号。这才是 `bt [mem], 65` 的真实行为
                //     （很多壳用它探页边界，取模会把它变成一次永远成功的自读）。
                // 共同副产物：CF = 被测试的位（在改写之前取）。
                let d = insn.dst.as_ref().unwrap();
                // 两套编码的第三操作数不同：`0F A3/AB/B3/BB` 是寄存器，
                // `0F BA /4../7` 是 imm8。`read_op` 对两者都成立（Imm 分支即取值），
                // 所以这里不必区分 —— 但语义上必须记得 imm8 只有 8 位，
                // 内存形式下偏移上限就是 255，够不到"远越界探测"那种用法。
                let offset = self.read_op(insn.src.as_ref().unwrap(), next)?;
                let bits = u64::from(insn.w.bits());
                let is_reg = matches!(d, Operand::Rn { .. } | Operand::R8 { .. });
                let (cur, bit, mem_va) = if is_reg {
                    let v = self.read_op(d, next)?;
                    (insn.w.wrap(v), (offset % bits) as u32, None)
                } else {
                    // 内存：算出真正要访问的元素地址，再读那一个元素
                    let (m, ew) = match d {
                        Operand::M { w, m } => (m, *w),
                        _ => unreachable!(),
                    };
                    let elem = (offset / bits) as i64;
                    let base = self.addr_of(m, next);
                    let va = (base as i64).wrapping_add(elem.wrapping_mul(insn.w.bytes() as i64)) as u64;
                    if std::env::var_os("R6_DBG_BT").is_some() {
                        eprintln!("BT-DBG dst_w={:?} ew={:?} offset={} elem={} base={:#x} va={:#x}",
                            insn.w, ew, offset, elem, base, va);
                    }
                    // 按**内存操作数的宽度**读，不是按指令宽度：读多了会把相邻数据
                    // 一并带进来（那会成为一份真机上取不到的记忆）。
                    let raw = self.mem.read_n(va, ew.bytes()).map_err(|f| Stop::Memory {
                        at: va,
                        fault: f,
                    })?;
                    (le64(&raw), (offset % bits) as u32, Some(va))
                };
                self.f.cf = (cur >> bit) & 1 == 1;
                if kind != crate::decode::BitTestKind::Bt {
                    let newv = match kind {
                        crate::decode::BitTestKind::Bts => cur | (1u64 << bit),
                        crate::decode::BitTestKind::Btr => cur & !(1u64 << bit),
                        crate::decode::BitTestKind::Btc => cur ^ (1u64 << bit),
                        crate::decode::BitTestKind::Bt => unreachable!(),
                    };
                    match mem_va {
                        // 内存形式必须写在**算出来的那个元素地址**上，不能走 `write(d, ...)`：
                        // 后者会重新按原始 disp 算一次址，把越出元素宽度的偏移丢掉。
                        Some(va) => {
                            let exec = self.mem.region_executable(va);
                            let n = insn.w.bytes();
                            self.mem
                                .write(va, &newv.to_le_bytes()[..n], self.budget)
                                .map_err(|f| Stop::Memory { at: va, fault: f })?;
                            if exec {
                                self.trigger(Trigger::SelfDecodingWrite {
                                    va,
                                    len: n as u64,
                                });
                            }
                        }
                        None => {
                            self.write(d, newv, next)?;
                        }
                    }
                }
                Ok(Flow::Next)
            }
            Op::Bswap => {
                let d = insn.dst.as_ref().unwrap();
                let v = self.gpr(idx_of(d), insn.w);
                let r = match insn.w {
                    Width::W32 | Width::W16 => v as u32,
                    _ => v as u32,
                }
                .swap_bytes() as u64;
                let r = if insn.w == Width::W64 { v.swap_bytes() } else { r };
                self.set_gpr(idx_of(d), insn.w, r);
                Ok(Flow::Next)
            }
            Op::SignAcc => {
                // 0x98：AL/AX/EAX → 双倍宽；0x99（cond=1）：填 DX/EDX/RDX
                let src_w = match insn.w {
                    Width::W16 => Width::W8,
                    Width::W32 => Width::W16,
                    Width::W64 => Width::W32,
                    Width::W8 => Width::W8,
                };
                let v = self.gpr(RAX, src_w);
                let signed = src_w.signed(v);
                if insn.cond == 0 {
                    self.set_gpr(RAX, insn.w, insn.w.wrap(signed as u64));
                } else {
                    let hi = if signed < 0 { !0u64 } else { 0 };
                    self.set_gpr(RDX, insn.w, insn.w.wrap(hi));
                }
                Ok(Flow::Next)
            }
            Op::Nop | Op::Endbr { .. } | Op::FnInit => Ok(Flow::Next),
            Op::Flag(f) => {
                use crate::decode::FlagOp::*;
                match f {
                    Clc => self.f.cf = false,
                    Stc => self.f.cf = true,
                    Cld => self.df = false,
                    Std => self.df = true,
                    Cli | Sti => {}
                    Lahf => {
                        let v = self.flags_packed() & 0xFF;
                        self.set_gpr(RAX, Width::W8, v);
                    }
                    Sahf => {
                        let v = self.gpr(RAX, Width::W8);
                        self.flags_unpack(v);
                    }
                }
                Ok(Flow::Next)
            }
            Op::Cmc => {
                self.f.cf = !self.f.cf;
                Ok(Flow::Next)
            }
            Op::Str(s) => self.do_string(insn, s, next),
            Op::Loop(kind) => {
                let (reg, w) = (RCX, self.stack_width());
                let n = self.gpr(reg, w).wrapping_sub(1);
                self.set_gpr(reg, w, n);
                use crate::decode::LoopKind::*;
                let take = match kind {
                    Loop => n != 0,
                    Loope => n != 0 && self.f.zf,
                    Loopne => n != 0 && !self.f.zf,
                };
                if take {
                    let t = self.branch_rel(insn, next);
                    self.jump_to(t)
                } else {
                    Ok(Flow::Next)
                }
            }
            Op::Moffs(dir) => {
                // A0/A1 (`mov AL/EAX, moffs`) 与 A2/A3 (`mov moffs, AL/EAX`) 的
                // **内存操作数在解码时分别落在 src 与 dst** —— 因为解码器按"源/目的"
                // 摆放操作数，而累加器那一侧才是寄存器。
                //
                // 原来这里写 `match insn.dst { Some(d) => d, None => src }` 取 memop：
                // 对 `FromAcc` 恰好取到 dst=内存（正确），对 `ToAcc` 却取到 dst=**累加器**，
                // 于是 `mov eax,[绝对地址]` 退化成"读 eax 再写回 eax"的空操作 ——
                // 静默、不报错、不触发任何 stop。量测里 3 件恶意样本就死在它的下游：
                // 壳把 `VirtualAlloc` 的返回值存进全局（A3 写，正常），后面用 A1 读回来
                // 当指针用，读被吞掉后 EAX 里剩的是上一条 `push 256` 留下的 0x100，
                // 随后 `[ebx+4]` 踩到 0x104，被记成"样本访存越界"。
                // 这是**我们编的轨迹**，不是样本的事实。
                let acc = Operand::Rn { idx: RAX, w: insn.w };
                match dir {
                    MoffsDir::ToAcc => {
                        let mem = insn.src.as_ref().expect("Moffs(ToAcc) 的内存操作数在 src");
                        let v = self.read_op(mem, next)?;
                        self.write(&acc, v, next).map(|_| Flow::Next)
                    }
                    MoffsDir::FromAcc => {
                        let mem = insn.dst.as_ref().expect("Moffs(FromAcc) 的内存操作数在 dst");
                        let v = self.read_op(&acc, next)?;
                        self.write(mem, v, next).map(|_| Flow::Next)
                    }
                }
            }
            Op::Cpuid => {
                self.trigger(Trigger::AntiAnalysis {
                    kind: AntiKind::CpuidVendor,
                    at: self.rip,
                });
                let leaf = self.gpr(RAX, Width::W32) as u32;
                // 一台"正常的机器"：厂商串 GenuineIntel，家族 6 型号 142。
                // 数值本身无意义，意义在**同输入同输出**（确定性）与"不暴露仿真特征"。
                let (a, b, c, d) = match leaf {
                    0 => (0x19u32, 0x756e_6547, 0x6c65_746e, 0x4965_6e69),
                    1 => (0x0005_06e4, 0x0040_0800, 0x1f8b_fbff, 0x078b_f9ff),
                    0x8000_0000 => (0x8000_0008, 0, 0, 0),
                    _ => (0, 0, 0, 0),
                };
                self.set_gpr(RAX, Width::W32, a as u64);
                self.set_gpr(RBX, Width::W32, b as u64);
                self.set_gpr(RCX, Width::W32, c as u64);
                self.set_gpr(RDX, Width::W32, d as u64);
                Ok(Flow::Next)
            }
            Op::Rdtsc => {
                // 由步数导出：单调、可重放、不暴露墙钟
                let t = self.steps.wrapping_mul(3) + 0x1000;
                self.set_gpr(RAX, Width::W32, t & 0xFFFF_FFFF);
                self.set_gpr(RDX, Width::W32, t >> 32);
                self.trigger(Trigger::AntiAnalysis {
                    kind: AntiKind::TimingProbe,
                    at: self.rip,
                });
                Ok(Flow::Next)
            }
            Op::SseMove { to_xmm, xmm, other } => {
                let read16 = |s: &Self, o: &crate::decode::SseSrc, next: u64| -> Result<[u8; 16], Stop> {
                    let mut t = [0u8; 16];
                    match o {
                        crate::decode::SseSrc::Xmm(i) => t = s.xmm[*i as usize],
                        crate::decode::SseSrc::Mem(m) => {
                            let va = s.addr_of(m, next);
                            let raw = s.mem.read_n(va, 16).map_err(|f| Stop::Memory {
                                at: va,
                                fault: f,
                            })?;
                            t.copy_from_slice(&raw[..16]);
                        }
                    }
                    Ok(t)
                };
                if to_xmm {
                    let v = read16(self, &other, next)?;
                    self.xmm[xmm as usize] = v;
                } else {
                    let v = self.xmm[xmm as usize];
                    match other {
                        crate::decode::SseSrc::Mem(m) => {
                            let va = self.addr_of(&m, next);
                            self.mem
                                .write(va, &v, self.budget)
                                .map_err(|f| Stop::Memory { at: va, fault: f })?;
                        }
                        // 0F 11 的寄存器形式：MOVUPS xmm1, xmm2 —— 同样是 16 字节拷贝。
                        crate::decode::SseSrc::Xmm(i) => {
                            self.xmm[i as usize] = v;
                        }
                    }
                }
                Ok(Flow::Next)
            }
            Op::SseLogic { kind, dst, src } => {
                // 逐字节位运算，没有浮点语义：不舍入、不置 MXCSR 标志、不要求对齐。
                let a = self.xmm[dst as usize];
                let b = match src {
                    crate::decode::SseSrc::Xmm(i) => self.xmm[i as usize],
                    crate::decode::SseSrc::Mem(m) => {
                        let va = self.addr_of(&m, next);
                        let raw = self.mem.read_n(va, 16).map_err(|f| Stop::Memory {
                            at: va,
                            fault: f,
                        })?;
                        let mut t = [0u8; 16];
                        t.copy_from_slice(&raw[..16]);
                        t
                    }
                };
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = match kind {
                        crate::decode::SseLogicKind::And => a[i] & b[i],
                        // SDM: ANDNPS 是 `~dst & src` —— 取反的是**目的**操作数。
                        crate::decode::SseLogicKind::AndNot => (!a[i]) & b[i],
                        crate::decode::SseLogicKind::Or => a[i] | b[i],
                        crate::decode::SseLogicKind::Xor => a[i] ^ b[i],
                    };
                }
                self.xmm[dst as usize] = out;
                Ok(Flow::Next)
            }
            Op::Fnstcw => {
                let v = self.x87_cw;
                self.write(insn.dst.as_ref().unwrap(), v as u64, next)?;
                Ok(Flow::Next)
            }
            Op::Fldcw => {
                // 只存控制字本身：我们不执行浮点，所以它只影响下一次 fnstcw 读回什么。
                // 这不是"支持 x87"，是让 `fnstcw/fldcw` 这对保存-恢复**自洽**。
                let v = self.read_op(insn.src.as_ref().unwrap(), next)? as u16;
                self.x87_cw = v;
                Ok(Flow::Next)
            }
            Op::Xadd => {
                // SDM: TEMP = SRC + DST; SRC = DST; DST = TEMP。标志按 ADD 置位。
                let d = insn.dst.as_ref().unwrap();
                let src = insn.src.as_ref().unwrap();
                let dv = self.read_op(d, next)?;
                let sv = self.read_op(src, next)?;
                let sum = self.alu_run(Alu::Add, dv, sv, insn.w);
                self.write(src, dv, next)?;
                self.write(d, sum, next)?;
                Ok(Flow::Next)
            }
            Op::Salc => {
                // AL = CF ? 0xFF : 0（未公开指令，SDM 未记载，但所有实现一致）
                let v = if self.f.cf { 0xFFu64 } else { 0 };
                self.write(
                    &Operand::R8 {
                        idx: 0,
                        high: false,
                    },
                    v,
                    next,
                )?;
                Ok(Flow::Next)
            }
            Op::Xgetbv => {
                // XGETBV：ECX 选 XCR 号（只有 0 = XCR0），EDX:EAX 返回。
                // 我们这台机器声明的是 **x87+SSE 状态、AVX 位不置**（XCR0 = 0x3）。
                // 这是真实存在的机器形态（未使能 AVX 的 OS / 老 CPU），
                // 而且与"我们执行不了任何 VEX/AVX 指令"自洽 —— 给 0x7 就等于宣布有 AVX，
                // 之后第一条 VEX 指令必然撞墙，那才是编能力。
                // MSVC 的 `__isa_available` 判据就是 `(XCR0 & 6) == 6`，这里是 2，走 SSE 分支。
                let xcr = self.gpr(RCX, Width::W32);
                if xcr != 0 {
                    // 真机对 ECX != 0 发 #GP。我们停在这里并说清是哪一个 XCR。
                    return Err(Stop::Decode {
                        at: self.rip,
                        err: DecodeError::Unsupported {
                            two_byte: true,
                            opcode: 0x01,
                            reg_field: 2,
                            has_modrm: true,
                            why: "XGETBV 只定义了 XCR0（ECX=0）；其它编号真机 #GP",
                        },
                    });
                }
                self.set_gpr(RAX, Width::W32, 0x3);
                self.set_gpr(RDX, Width::W32, 0);
                Ok(Flow::Next)
            }
            Op::Rdtscp => {
                // 与 RDTSC 同一条时间轴（由步数导出，单调可重放），另外把 TSC_AUX 放进 ECX。
                // 真机上 TSC_AUX 由 OS 写入（常见 0 或 CPU 号）；我们给 0 并如实标注这不是
                // 从宿主读来的值 —— 它是我们这台虚拟机的定义，不是样本的事实。
                let t = self.steps.wrapping_mul(3) + 0x1000;
                self.set_gpr(RAX, Width::W32, t & 0xFFFF_FFFF);
                self.set_gpr(RDX, Width::W32, t >> 32);
                self.set_gpr(RCX, Width::W32, 0);
                self.trigger(Trigger::AntiAnalysis {
                    kind: AntiKind::TimingProbe,
                    at: self.rip,
                });
                Ok(Flow::Next)
            }
            Op::Syscall | Op::Sysenter => {
                // 停下来，但先记下这件事：**直接 syscall 本身是 Hell's Gate 的形态线索**，
                // 而"停在第几条"是能力边界，两者都要报。
                self.trigger(Trigger::DirectSyscall {
                    at: self.rip,
                    via: if matches!(insn.op, Op::Syscall) { "0f05" } else { "0f34" },
                });
                Err(Stop::Decode {
                    at: self.rip,
                    err: DecodeError::Unsupported {
                        two_byte: true,
                        opcode: if matches!(insn.op, Op::Syscall) { 0x05 } else { 0x34 },
                        reg_field: 0,
                        has_modrm: false,
                        why: "直接系统调用不在仿真面内（需 L5 观测真实 syscall）",
                    },
                })
            }
            Op::Int => {
                let n = match insn.src.as_ref() {
                    Some(Operand::Imm { v, .. }) => *v as u32,
                    _ => 0x21,
                };
                if n == 3 {
                    return Err(Stop::Halted {
                        halt: Halt::Exited { code: 0x8000_0003 },
                        at: self.rip,
                    });
                }
                Err(Stop::Decode {
                    at: self.rip,
                    err: DecodeError::Unsupported {
                        two_byte: false,
                        opcode: if n == 0x21 { 0xCD } else { 0xCC },
                        reg_field: 0,
                        has_modrm: false,
                        why: "软件中断不进仿真（DOS/调试语义不可靠）",
                    },
                })
            }
            Op::Iret | Op::Hlt | Op::Ud2 => Err(Stop::Decode {
                at: self.rip,
                err: DecodeError::Unsupported {
                    two_byte: false,
                    opcode: 0,
                    reg_field: 0,
                    has_modrm: false,
                    why: "特权/终止形态，不继续执行",
                },
            }),
            Op::Refuse(what) => {
                self.trigger(Trigger::Refused { at: self.rip, what });
                Err(Stop::Decode {
                    at: self.rip,
                    err: DecodeError::Unsupported {
                        two_byte: matches!(what, Refusal::NonGprIsa | Refusal::Privileged),
                        opcode: 0,
                        reg_field: 0,
                        has_modrm: false,
                        why: match what {
                            Refusal::DirectSyscall => "直接系统调用",
                            Refusal::FarControl => "远转移/段间控制流",
                            Refusal::NonGprIsa => "x87/MMX/SSE/AVX 面",
                            Refusal::Privileged => "特权指令",
                        },
                    },
                })
            }
        }
    }

    fn read_op(&self, op: &Operand, next: u64) -> Result<u64, Stop> {
        self.read(op, next).map_err(|f| match op {
            Operand::M { m, .. } => Stop::Memory {
                at: self.addr_of(m, next),
                fault: f,
            },
            _ => Stop::Memory { at: self.rip, fault: f },
        })
    }

    fn jump_target(&self, insn: &Insn, next: u64) -> Result<u64, Stop> {
        if let Some(op) = &insn.src {
            if insn.rel == 0 && !matches!(op, Operand::Imm { .. }) {
                let v = self.read_op(op, next)?;
                return Ok(if self.mode.x64() { v } else { v & 0xFFFF_FFFF });
            }
        }
        if let Some(Operand::Imm { v, .. }) = insn.src.as_ref() {
            // call/jmp 的立即数形式（本解码器里只出现在 FF /2 /4 的内存目标之外，防御性处理）
            if insn.rel == 0 {
                return Ok(*v as u64);
            }
        }
        Ok(self.branch_rel(insn, next))
    }

    fn jump_to(&mut self, va: u64) -> Result<Flow, Stop> {
        if va == HALT_MARK {
            return Err(Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                at: va,
            });
        }
        // 跳到动态解析桩上：说明样本拿解出来的地址做了 `push addr; ret` 之类的转移，
        // 没走 `call rax`（那条路在寄存器分支就被 `register_iat_target` 拦下了）。
        // 语义与"经 IAT 尾调用"一致：栈顶已经是返回地址，按普通 API 调用处理即可。
        // 这里**不能**让它真的执行桩页上的 int3 —— 那会把"我们没登记"记成"样本自陷"。
        if self.mem.region_kind_of(va) == Some(RegionKind::Stub) {
            let hit = self.stub_slots.get(&va).cloned();
            if let Some((dll, name)) = hit {
                return self.call_api(&dll, &name);
            }
            return Err(Stop::Api {
                at: self.rip,
                dll: "?".to_string(),
                name: format!("stub@{va:#x}"),
                why: "unregistered-stub",
            });
        }
        if self.mem.region_kind_of(va) == Some(RegionKind::Pool) && !self.oep_seen {
            self.oep_seen = true;
            self.trigger(Trigger::ControlFlowLeftImage {
                from: self.rip,
                to: va,
            });
        }
        Ok(Flow::To(va))
    }

    // ---- ALU ----
    /// ALU 求值 + 标志。`Cmp` 与 `Test` 只算不改目的，由调用方负责不写回。
    fn alu_run(&mut self, a: Alu, dst: u64, src: u64, w: Width) -> u64 {
        let (m, tb) = (w.mask(), w.top_bit());
        let (d, sp) = (dst & m, src & m);
        let borrow_in = if a == Alu::Sbb { 1u64 } else { 0 };
        let carry_in = if a == Alu::Adc { 1u64 } else { 0 };
        let (r, cf, of, af, keep) = match a {
            Alu::Add | Alu::Adc => {
                let t = d as u128 + sp as u128 + carry_in as u128;
                let v = (t as u64) & m;
                (
                    v,
                    t > m as u128,
                    ((d ^ v) & (sp ^ v) & tb) != 0,
                    ((d ^ sp ^ v) & 0x10) != 0,
                    true,
                )
            }
            Alu::Sub | Alu::Sbb | Alu::Cmp => {
                let sub = sp as u128 + borrow_in as u128;
                // 必须 wrapping：`0 - 1` 这种"小数减大数"在真实样本里无处不在，而 u128 相减
                // 在 debug 构建里直接 panic（真实语料扫描就是撞在这条上）。
                //
                // 结果就是 t 的低 64 位：负数形态下 t = 2^128 - k，其低 64 位是 2^64 - k，
                // 正好是补码意义下的答案。这里原来另写了一个"取反加一"的分支，它只在 k == 1
                // 时凑对（`dec 0` 那种），k == 2 就变成 0 —— `sub eax, 7`（5 减 7）被算成 0，
                // 是算术夹具的独立模型抓出来的。
                let t = (d as u128).wrapping_sub(sub);
                let v = (t as u64) & m;
                (
                    v,
                    (d as u128) < sub,
                    ((d ^ sp) & (d ^ v) & tb) != 0,
                    ((d ^ sp ^ v) & 0x10) != 0,
                    a != Alu::Cmp,
                )
            }
            Alu::And => (d & sp, false, false, false, true),
            Alu::Or => (d | sp, false, false, false, true),
            Alu::Xor => (d ^ sp, false, false, false, true),
        };
        // AND/OR/XOR 清 CF/OF；SUB/CMP/ADC/SBB 按上面的进位/借位与溢出置位。
        // 这条区分不是洁癖：一次 `and` 之后紧跟 `jc` 的真机行为是"不跳"，
        // 若我们留着旧的 CF，控制流就在我们这里改道，而现实中不会。
        self.f.cf = cf;
        self.f.of = of;
        self.f.af = af;
        self.f.zf = r == 0;
        self.f.sf = (r & tb) != 0;
        self.f.pf = parity8(r as u8);
        let _ = keep;
        r
    }

    fn do_shift(&mut self, insn: &Insn, next: u64) -> Result<Flow, Stop> {
        let w = insn.w;
        let m = w.mask();
        let bits = w.bits();
        let d_raw = self.read_op(insn.dst.as_ref().unwrap(), next)?;
        // 计数来源三种：立即数、CL（cond=1）、移位双精度族的 src2
        let mut count: u32 = match insn.cond {
            1 => self.gpr(RCX, Width::W8) as u32,
            _ => match insn.src2.as_ref().or(insn.src.as_ref()) {
                Some(Operand::Imm { v, .. }) => *v as u32,
                _ => 1,
            },
        };
        count &= if bits == 64 { 63 } else { 31 };
        let d = d_raw & m;
        let n = count;
        let shld_shrd = matches!(insn.op, Op::Shift(ShiftKind::Shld | ShiftKind::Shrd));
        if n == 0 && !shld_shrd {
            // 计数为 0 时**什么都不改，包括标志**（Intel 明说保留），很多壳拿它做一致性检查
            return Ok(Flow::Next);
        }
        let n = if n == 0 { 0 } else { n };
        // count 掩到 5/6 位后，16 位操作数的 n 可达 17..31 > bits(16)。
        // 直接的 `bits - n` 是 u32 下溢：debug 触发 panic、release(panic="abort") 直接杀进程
        // —— 扫描不可信文件时这是 DoS。SDM 把 n>bits 定义为未定义区；此处不试图复刻
        // 跨 CPU 不保证的行为，只取确定值 0。n<=bits 的已定义区逐位不变。
        let back = bits.saturating_sub(n);
        let r: u64 = match insn.op {
            Op::Shift(ShiftKind::Shl) => {
                // 用 back 而非 bits-n：n<=bits 时 back==bits-n（语义不变）；n>bits 时
                // wrapping_shl 已把低 bits 位清零，CF 取 0 而不是 panic。
                self.f.cf = if n == 0 { self.f.cf } else { (d >> back) & 1 != 0 };
                self.f.of = if n == 1 { ((d >> (bits - 1)) & 1) != self.f.cf as u64 } else { false };
                d.wrapping_shl(n) & m
            }
            Op::Shift(ShiftKind::Shr) => {
                self.f.cf = if n == 0 { self.f.cf } else { (d >> (n - 1)) & 1 != 0 };
                self.f.of = (d & self.f.cf as u64) << (bits - 1) != 0;
                d.wrapping_shr(n)
            }
            Op::Shift(ShiftKind::Sar) => {
                let sv = w.signed(d);
                self.f.cf = if n == 0 { self.f.cf } else { ((sv >> (n - 1)) & 1) != 0 };
                self.f.of = false;
                (sv >> n) as u64 & m
            }
            Op::Shift(ShiftKind::Rol) => {
                self.f.cf = if n == 0 { self.f.cf } else { (d >> (n - 1)) & 1 != 0 };
                self.f.of = if n == 1 { ((d >> (bits - 1)) & 1) != self.f.cf as u64 } else { false };
                d.rotate_left(n) & m
            }
            Op::Shift(ShiftKind::Ror) => {
                self.f.cf = if n == 0 { self.f.cf } else { (d >> (n - 1)) & 1 != 0 };
                self.f.of = if n == 1 { ((d >> (bits - 1)) & 1) != ((d >> (bits - 2)) & 1) } else { false };
                d.rotate_right(n) & m
            }
            Op::Shift(ShiftKind::Rcl) | Op::Shift(ShiftKind::Rcr) => {
                // 带进位的旋转：把 CF 接成第 `bits` 位，在 **宽度+1** 的那一圈里旋转。
                // 用 u128 承载（64+1 位放得下），因此不需要任何"两个半截拼起来"的技巧 ——
                // 那种技巧是这类实现最常见的安静出错点。
                let left = matches!(insn.op, Op::Shift(ShiftKind::Rcl));
                let w1 = bits + 1;
                let mask1 = if w1 >= 128 { u128::MAX } else { (1u128 << w1) - 1 };
                let v = (((self.f.cf as u128) << bits) | (d as u128)) & mask1;
                let n = n % w1;
                if n == 0 {
                    v as u64 & m
                } else {
                    let rot = if left {
                        ((v << n) | (v >> (w1 - n))) & mask1
                    } else {
                        ((v >> n) | (v << (w1 - n))) & mask1
                    };
                    self.f.cf = (rot >> bits) & 1 != 0;
                    // OF 只在计数为 1 时有定义：RCL = 结果最高位 XOR 新 CF；RCR = 两位最高位相异
                    self.f.of = if n == 1 {
                        if left {
                            ((rot >> (bits - 1)) & 1) != ((rot >> bits) & 1)
                        } else {
                            ((rot >> (bits - 1)) & 1) != ((rot >> (bits - 2)) & 1)
                        }
                    } else {
                        false
                    };
                    (rot as u64) & m
                }
            }
            Op::Shift(ShiftKind::Shld) => {
                let sp = self.read_op(insn.src.as_ref().unwrap(), next)? & m;
                self.f.cf = if n == 0 { self.f.cf } else { (d >> back) & 1 != 0 };
                // n>bits 时 back=0 ⇒ 结果退化为 sp（确定值，不 panic）。
                // n<=bits 时 back==bits-n，与修复前逐位一致。
                ((d.wrapping_shl(n)) | (sp.wrapping_shr(back))) & m
            }
            Op::Shift(ShiftKind::Shrd) => {
                let sp = self.read_op(insn.src.as_ref().unwrap(), next)? & m;
                self.f.cf = if n == 0 { self.f.cf } else { (sp >> (n - 1)) & 1 != 0 };
                ((d >> n) | (sp.wrapping_shl(back))) & m
            }
            _ => return Err(Stop::Decode {
                at: self.rip,
                err: DecodeError::Unsupported {
                    two_byte: false,
                    opcode: 0,
                    reg_field: 0,
                    has_modrm: false,
                    why: "内部错误：非移位指令进了移位路径",
                },
            }),
        };
        self.f.zf = r == 0;
        self.f.sf = (r & w.top_bit()) != 0;
        self.f.pf = parity8(r as u8);
        self.write(insn.dst.as_ref().unwrap(), r, next).map(|_| Flow::Next)
    }

    /// 相对分支的目标：位移**相对下一条指令**，i386 下截到 32 位。
    fn branch_rel(&self, insn: &Insn, next: u64) -> u64 {
        let v = next.wrapping_add(insn.rel as u64);
        if self.mode.x64() {
            v
        } else {
            v & 0xFFFF_FFFF
        }
    }

    fn do_muldiv(&mut self, insn: &Insn, next: u64) -> Result<Flow, Stop> {
        let w = insn.w;
        let m = w.mask();
        let src = self.read_op(insn.dst.as_ref().unwrap(), next)? & m;
        let acc = self.gpr(RAX, w) & m;
        match insn.op {
            Op::Mul => {
                let p = (acc as u128) * (src as u128);
                let hi = ((p >> w.bits()) & (m as u128)) as u64;
                self.set_gpr(RAX, w, (p as u64) & m);
                self.set_gpr(RDX, w, hi);
                self.f.cf = hi != 0;
                self.f.of = hi != 0;
            }
            Op::Imul => {
                let a = w.signed(acc);
                let b = w.signed(src);
                let p = (a as i128) * (b as i128);
                let lo = w.wrap(p as u64);
                let hi = if p < 0 { !0u64 } else { 0 };
                self.set_gpr(RAX, w, lo);
                self.set_gpr(RDX, w, if p < -(1i128 << (w.bits() - 1)) || p >= (1i128 << w.bits()) {
                    w.wrap(hi)
                } else {
                    w.wrap((p >> w.bits()) as u64)
                });
                let ne = (lo as i128) != p;
                self.f.cf = ne;
                self.f.of = ne;
            }
            Op::Div => {
                let dw = ((self.gpr(RDX, w) as u128) << w.bits()) | (acc as u128);
                if src == 0 {
                    return Err(Stop::Decode {
                        at: self.rip,
                        err: DecodeError::Unsupported {
                            two_byte: false,
                            opcode: 0xF7,
                            reg_field: 6,
                            has_modrm: true,
                            why: "除零：真机上是 #DE + SEH，仿真不模拟异常派发",
                        },
                    });
                }
                let q: u64 = if w == Width::W64 {
                    match dw.checked_div(src as u128) {
                        Some(x) if x <= (m as u128) => x as u64,
                        _ => {
                            return Err(Stop::Decode {
                                at: self.rip,
                                err: DecodeError::Unsupported {
                                    two_byte: false,
                                    opcode: 0xF7,
                                    reg_field: 6,
                                    has_modrm: true,
                                    why: "商溢出：真机上是 #DE",
                                },
                            })
                        }
                    }
                } else {
                    ((dw / (src as u128)) & (m as u128)) as u64
                };
                self.set_gpr(RAX, w, q);
                let rem = (dw.wrapping_sub((q as u128).wrapping_mul(src as u128))) & (m as u128);
                self.set_gpr(RDX, w, rem as u64);
            }
            Op::Idiv => {
                // **有符号**除法。被除数是 RDX:RAX 拼成的双倍宽有符号数，
                // 商向零取整、余数与被除数同号（Intel SDM）。
                // 不能复用上面 DIV 的 u128 路径：那样负数会当成极大的正数，
                // 商差得离谱；而壳的自校验常拿除法余数做指纹。
                let bits = w.bits();
                let raw = ((self.gpr(RDX, w) as u128) << bits) | (acc as u128);
                // **符号扩展宽度是 2*bits，不是 128**：32 位 IDIV 的被除数是 EDX:EAX 这
                // 64 位有符号数。直接用 `raw as i128` 只会按 128 位重解释 ——
                // `cdq` 之后 EDX=0xFFFFFFFF、EAX=0xFFFFFFF9 会变成 +1.8e19 而不是 -7，
                // 于是第一组除法就撞"商溢出"。这正是夹具当场抓到的。
                let n: i128 = if w == Width::W64 {
                    raw as i128
                } else {
                    (raw as u64) as i64 as i128
                };
                let d = w.signed(src) as i128;
                if d == 0 {
                    return Err(Stop::Decode {
                        at: self.rip,
                        err: DecodeError::Unsupported {
                            two_byte: false,
                            opcode: 0xF7,
                            reg_field: 7,
                            has_modrm: true,
                            why: "IDIV 除零：真机是 #DE + SEH，仿真不派发异常",
                        },
                    });
                }
                let q = n / d;
                let r = n % d;
                // 商必须落在目的宽度的有符号范围内，否则真机 #DE（商溢出）
                let max = (m >> 1) as i128;
                let min = -max - 1;
                if q < min || q > max {
                    return Err(Stop::Decode {
                        at: self.rip,
                        err: DecodeError::Unsupported {
                            two_byte: false,
                            opcode: 0xF7,
                            reg_field: 7,
                            has_modrm: true,
                            why: "IDIV 商溢出：真机是 #DE",
                        },
                    });
                }
                self.set_gpr(RAX, w, w.wrap(q as u64));
                self.set_gpr(RDX, w, w.wrap(r as u64));
            }
            _ => {}
        }
        Ok(Flow::Next)
    }

    /// 绝对地址的内存引用（字符串指令用 SI/DI 的当前值，不需要 ModRM）。
    /// `a32` 跟着模式走：把 x64 地址截成 32 位会让一次 `rep movsq` 落到样本根本没碰过的地址上
    /// —— 池区基址在 4 GiB 之上，截断后必然错位。
    fn abs(&self, va: u64) -> MemRef {
        MemRef {
            base: None,
            index: None,
            scale: 1,
            disp: va as i64,
            rip: false,
            a32: !self.mode.x64(),
            seg: None,
        }
    }

    /// 从 `va` 起沿 `df` 方向**连续**还能走多少次（每步 `n` 字节），最多数到 `limit` 次。
    ///
    /// 关键在于"连续"要跨 region 走：地址空间是一串 region，相邻两块首尾相接时
    /// （PE 的多个节、连着两次 `VirtualAlloc`）真机上这一段访问是**通的**。
    /// 只看起始那一块会算少 —— 而算少的后果不是"多走几步"，是"拷了 448 字节就把
    /// ecx 丢掉接着跑"，交出一份被我们截短的产物：复扫看着完全正常，谁也发现不了。
    ///
    /// 返回值上限是 `limit`；`limit` 取声明的计次，所以循环最多数到 `c` 就停，
    /// 不会因为 `ecx = -1` 而去遍历整个地址空间。
    fn contiguous_steps(&self, va: u64, n: u64, limit: u64) -> u64 {
        let mut got = 0u64;
        let mut cur = va;
        while got < limit {
            let Some(r) = self.mem.region_at(cur) else {
                break;
            };
            let here = if self.df {
                // 递减：从 cur 往下，本块内可用次数是 (cur - r.va)/n + 1（含 cur 本身）
                (cur - r.va) / n + 1
            } else {
                (r.end() - cur) / n
            };
            if here == 0 {
                break;
            }
            let take = here.min(limit - got);
            got += take;
            if got >= limit {
                break;
            }
            // 走到下一块的第一个地址：再往前/往后 take 步。下一轮 `region_at` 会告诉我们
            // 它是不是紧邻的另一块 —— 中间有空隙就自然 break。
            let advance = take.saturating_mul(n);
            cur = if self.df {
                match cur.checked_sub(advance) {
                    Some(v) => v,
                    None => break,
                }
            } else {
                match cur.checked_add(advance) {
                    Some(v) => v,
                    None => break,
                }
            };
        }
        got
    }

    /// 这一条 REP 在**当前地址空间**里还能连续走多少次（上限 = 声明计次 `c`）。
    ///
    /// 真机上 REP 是逐次访存、逐次可能缺页的：`rep stosd` 计 0x3FFFFFFF 不会先检查
    /// "总共 4 GiB"，它在写到第一个不可写页时就 #PF 崩掉。要复现的正是那个停止点，
    /// 但不能真的跑 40 亿次 —— 所以先把撞墙点算出来，再多走一次让那次访存自然失败。
    fn rep_room(&self, s: StrOp, w: Width, di: u64, si: u64, c: u64) -> u64 {
        let n = w.bytes() as u64;
        match s {
            StrOp::Stos | StrOp::Scas => self.contiguous_steps(di, n, c),
            StrOp::Lods => self.contiguous_steps(si, n, c),
            StrOp::Movs | StrOp::Cmps => self
                .contiguous_steps(di, n, c)
                .min(self.contiguous_steps(si, n, c)),
        }
    }

    fn do_string(&mut self, insn: &Insn, s: StrOp, next: u64) -> Result<Flow, Stop> {
        let w = insn.str_w;
        let n = w.bytes() as u64;
        let cnt_w = self.stack_width();
        let reps = match insn.rep {
            None => 1u64,
            Some(_) => {
                let c = self.gpr(RCX, cnt_w);
                if c == 0 {
                    return Ok(Flow::Next);
                }
                // REP 的计次**计入步数预算**：一条 `rep movsb` 拷 4 MiB 不该只花 1 步。
                //
                // 但**不能按声明的计数计步，也不能按 max_rep_bytes 一刀切**：
                // 原来这里先算 `bytes = c * n`，超过 4 MiB 就在动手之前停 —— 那是把
                // "我们不敢跑"记成了"样本超预算"。量测里 6 件解壳样本的 rep 计数是
                // 0x3FFFFFFC（`ecx = -1` 的 memset 形态），真机上它们在写到第一个
                // 不可写页时就崩了，我们却在第一条 rep 上停了整场仿真。
                //
                // 现在的口径：先问地址空间"还能连续走多远"（`rep_room`，跨相邻 region 累计），
                // 按那个次数计步；走不完就把那次越界访存留给循环自己去撞 ——
                // 停止点与逐次执行完全一致。**绝不能**把算出来的次数当成循环上限：
                // 那样一旦算少，剩下的 ecx 会被静默丢掉、后面的指令接着跑，产物被截短。
                let di = self.gpr(RDI, cnt_w);
                let si = self.gpr(RSI, cnt_w);
                let room = self.rep_room(s, w, di, si, c);
                // 两条上限的**先后顺序**是关键：
                //
                // 1) 地址空间就走不完（room < c）⇒ 真机在越界那一次缺页崩溃。
                //    这时**不看字节预算**：把 `max_rep_bytes` 用在这里，等于把
                //    "样本要写 4 GiB、真机第一页就崩"记成"样本超了我们的预算"。
                //    量测里 6 件解壳样本正是这个形态（`ecx = -1` 的 memset）。
                //    所以只走到 room + 1 次，让那一次越界访存自己报 Fault。
                // 2) 地址空间**够**走完声明的次数 ⇒ 这时才轮到字节预算。
                //    超了就**在动手之前**停：少拷一部分然后接着跑会交出一份被截短的
                //    产物，复扫看着完全正常 —— 那是这一层最难发现的错法。
                let cap = if room < c {
                    room.saturating_add(1)
                } else {
                    let bytes = c.saturating_mul(n);
                    if bytes > self.budget.max_rep_bytes {
                        return Err(Stop::Budget {
                            kind: "rep_bytes",
                            used: bytes,
                            limit: self.budget.max_rep_bytes,
                            at: self.rip,
                        });
                    }
                    c
                };
                let after = self.steps.saturating_add(cap.max(1));
                if after > self.budget.max_steps {
                    return Err(Stop::Budget {
                        kind: "steps",
                        used: after,
                        limit: self.budget.max_steps,
                        at: self.rip,
                    });
                }
                self.steps = after;
                cap
            }
        };
        for _ in 0..reps {
            let si = self.gpr(RSI, cnt_w);
            let di = self.gpr(RDI, cnt_w);
            match s {
                StrOp::Movs => {
                    let v = self.read(
                        &Operand::M { w, m: self.abs(si) },
                        next,
                    )
                    .map_err(|f| Stop::Memory { at: si, fault: f })?;
                    self.write(&Operand::M { w, m: self.abs(di) }, v, next)?;
                }
                StrOp::Stos => {
                    let v = self.gpr(RAX, w);
                    self.write(&Operand::M { w, m: self.abs(di) }, v, next)?;
                }
                StrOp::Lods => {
                    let v = self
                        .read(&Operand::M { w, m: self.abs(si) }, next)
                        .map_err(|f| Stop::Memory { at: si, fault: f })?;
                    self.set_gpr(RAX, w, v);
                }
                StrOp::Cmps => {
                    // CMPS 的两个操作数都是内存（[SI] 与 [DI]），EAX 完全不参与 ——
                    // 把第二个操作数读成累加器是把它当成了 SCAS，于是 repne cmpsb 永远找不到匹配。
                    let a = self
                        .read(&Operand::M { w, m: self.abs(si) }, next)
                        .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
                    let b = self
                        .read(&Operand::M { w, m: self.abs(di) }, next)
                        .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
                    self.alu_run(Alu::Sub, a, b, w);
                }
                StrOp::Scas => {
                    // SCAS 是 累加器 减 [EDI]：顺序反了 SF/OF 就是反的。
                    let mem = self
                        .read(&Operand::M { w, m: self.abs(di) }, next)
                        .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
                    let acc = self.gpr(RAX, w);
                    self.alu_run(Alu::Sub, acc, mem, w);
                }
            }
            let step = if self.df { -(n as i64) } else { n as i64 };
            // 移动哪个指针由指令族决定：LODS 只动 ESI，STOS/SCAS 只动 EDI，MOVS/CMPS 两个都动。
            // 一律动两个会把 `lodsb / stosb` 这种逐字节解码循环的目标指针走成步长 2 ——
            // 取回的块就成了"隔一个位置才是明文"的畸形数据，而不是报错。
            match s {
                StrOp::Lods => self.set_gpr(RSI, cnt_w, (si as i64 + step) as u64),
                StrOp::Stos | StrOp::Scas => self.set_gpr(RDI, cnt_w, (di as i64 + step) as u64),
                StrOp::Movs | StrOp::Cmps => {
                    self.set_gpr(RSI, cnt_w, (si as i64 + step) as u64);
                    self.set_gpr(RDI, cnt_w, (di as i64 + step) as u64);
                }
            }
            if insn.rep.is_some() {
                let c = self.gpr(RCX, cnt_w).wrapping_sub(1);
                self.set_gpr(RCX, cnt_w, c);
                if c == 0 {
                    break;
                }
                // F3 = REPE/REPZ（只对 cmps/scas 有条件意义）；F2 = REPNE。
                // movs/stos 带 F3 就是无条件重复 —— 把"重复到 ECX 为 0"错写成"直到相等"
                // 会让一次解壳拷贝只搬一个字节然后安静结束。
                match (insn.rep, s) {
                    (Some(RepKind::Rep), StrOp::Cmps | StrOp::Scas) if self.f.zf => break,
                    (Some(RepKind::Repnz), StrOp::Cmps | StrOp::Scas) if !self.f.zf => break,
                    _ => {}
                }
            }
        }
        Ok(Flow::Next)
    }

    fn flags_packed(&self) -> u64 {
        let bit = |b: bool| b as u64;
        // bits: CF=0 PF=2 AF=4 ZF=6 SF=7 TF=8 IF=9 DF=10 OF=11；保留位 1 恒 1
        bit(self.f.cf)
            | (bit(self.f.pf) << 2)
            | (bit(self.f.af) << 4)
            | (bit(self.f.zf) << 6)
            | (bit(self.f.sf) << 7)
            | (1 << 1)
            | (bit(self.df) << 10)
            | (bit(self.f.of) << 11)
    }

    fn flags_unpack(&mut self, v: u64) {
        self.f.cf = v & (1 << 0) != 0;
        self.f.pf = v & (1 << 2) != 0;
        self.f.af = v & (1 << 4) != 0;
        self.f.zf = v & (1 << 6) != 0;
        self.f.sf = v & (1 << 7) != 0;
        self.df = v & (1 << 10) != 0;
        self.f.of = v & (1 << 11) != 0;
    }
}

fn idx_of(op: &Operand) -> u8 {
    match op {
        Operand::Rn { idx, .. } | Operand::R8 { idx, .. } => *idx,
        _ => 0,
    }
}

include!("emu_api.rs");
