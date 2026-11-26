//! 方法体与 IL 指令流。
//!
//! **不解码指令语义，只走字节。** 目标是把每条指令的长度算准，从而找到
//! `call/callvirt/newobj/ldftn/ldstr` 的 4 字节令牌；不做栈机、不执行、不猜分支。
//! 所以这里的正确性标准只有一条：走完整个方法体后指针必须**正好落在末尾**。
//! 多一字节少一字节都说明操作数表错了 —— 那会把后面的字节当成令牌，编出一条假调用。

/// 操作数形状。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    None,
    U8,
    U16,
    U32,
    I32,
    I64,
    R4,
    R8,
    Token,
    Switch,
}

/// 取一条指令的操作数形状。`None` = 非法 opcode（IL 里出现就说明解错了或样本在对抗）。
pub fn operand(op: u8, prefixed: bool) -> Option<Operand> {
    use Operand::*;
    if prefixed {
        return Some(match op {
            0x00..=0x05 => None,
            0x06 | 0x07 => Token,
            0x09..=0x0E => U16,
            0x0F => None,
            0x11 => None,
            0x12 => Token,
            0x13 | 0x14 => None,
            0x15 | 0x16 => Token,
            0x17 | 0x18 => None,
            0x19 => U8,
            0x1A => None,
            0x1C => Token,
            0x1D | 0x1E => None,
            _ => return Option::None,
        });
    }
    Some(match op {
        0x00 | 0x01 => None,
        0x02..=0x0D => None,
        0x0E..=0x13 => U8,
        0x14..=0x1E => None,
        0x1F => U8,
        0x20 => I32,
        0x21 => I64,
        0x22 => R4,
        0x23 => R8,
        0x25 | 0x26 => None,
        0x27..=0x29 => Token,
        0x2A => None,
        0x2B..=0x37 => U8,
        0x38..=0x44 => U32,
        0x45 => Switch,
        0x46..=0x6E => None,
        0x6F..=0x75 => Token,
        0x76 => None,
        0x79 => Token,
        0x7A => None,
        0x7B..=0x81 => Token,
        0x82..=0x8B => None,
        0x8C | 0x8D => Token,
        0x8E => None,
        0x8F => Token,
        0x90..=0x9A => None,
        0x9B..=0xA2 => None,
        0xA3..=0xA5 => Token,
        0xB3..=0xBA => None,
        0xC2 => Token,
        0xC3 => None,
        0xC6 => Token,
        0xD0 => Token,
        0xD1..=0xDC => None,
        0xDD => U32,
        0xDE => U8,
        0xDF | 0xE0 => None,
        _ => return Option::None,
    })
}

/// 调用族：只有这些令牌会进 call 图。
pub fn is_call(op: u8, prefixed: bool) -> bool {
    if prefixed {
        matches!(op, 0x06 | 0x07)
    } else {
        matches!(op, 0x27 | 0x28 | 0x29 | 0x6F | 0x73)
    }
}

/// 一次方法体走查的产物。
#[derive(Debug, Default, Clone)]
pub struct Walked {
    /// 调用族令牌（含 `jmp`/`calli`），保持出现顺序。
    pub calls: Vec<u32>,
    /// `ldstr` 的 `#US` 令牌。
    pub strings: Vec<u32>,
    /// 走完的指令条数。
    pub instructions: u32,
}

/// 走一个方法体。返回 `None` = 字节流不合法（非法 opcode / 越界 / 没走到末尾）。
///
/// `max_instructions` 是硬预算：防止构造出的"超长直线代码"把扫描拖住。
pub fn walk(body: &[u8], max_instructions: u32) -> Option<Walked> {
    let mut out = Walked::default();
    let mut p = 0usize;
    while p < body.len() {
        if out.instructions >= max_instructions {
            return None;
        }
        let op = *body.get(p)?;
        p += 1;
        let (op, prefixed) = if op == 0xFE {
            let op2 = *body.get(p)?;
            p += 1;
            (op2, true)
        } else {
            (op, false)
        };
        let kind = operand(op, prefixed)?;
        let start = p;
        let end = match kind {
            Operand::None => p,
            Operand::U8 => p + 1,
            Operand::U16 => p + 2,
            Operand::U32 | Operand::I32 | Operand::R4 | Operand::Token => p + 4,
            Operand::I64 | Operand::R8 => p + 8,
            Operand::Switch => {
                let n = u32::from_le_bytes(body.get(p..p + 4)?.try_into().ok()?) as usize;
                // n 是跳转表项数；上界检查防止 n*4 溢出
                if n > 0x10_0000 {
                    return None;
                }
                p + 4 + n * 4
            }
        };
        if end > body.len() {
            return None;
        }
        if kind == Operand::Token {
            let tok = u32::from_le_bytes(body[start..end].try_into().ok()?);
            if is_call(op, prefixed) {
                out.calls.push(tok);
            } else if !prefixed && op == 0x72 {
                out.strings.push(tok);
            }
        }
        p = end;
        out.instructions += 1;
    }
    Some(out)
}

/// 取方法体 IL 字节。`RVA == 0` 的方法没有方法体（abstract / P/Invoke），由调用方区分。
pub fn body<'a>(
    data: &'a [u8],
    pe: &r6_pe::PeView<'_>,
    rva: u32,
) -> Result<&'a [u8], crate::Error> {
    if rva == 0 {
        return Err(crate::Error("方法无 RVA"));
    }
    let off = pe
        .rva_to_offset(rva)
        .ok_or(crate::Error("方法体 RVA 无法映射到文件"))?;
    let head = *data.get(off).ok_or(crate::Error("方法体头越界"))?;
    match head & 3 {
        2 => {
            let size = usize::from(head >> 2);
            data.get(off + 1..off + 1 + size)
                .ok_or(crate::Error("tiny 方法体越界"))
        }
        3 => {
            let flags = u16::from_le_bytes(
                data.get(off..off + 2)
                    .ok_or(crate::Error("fat 方法头越界"))?
                    .try_into()
                    .unwrap(),
            );
            let hdr = usize::from(flags >> 12) * 4;
            if hdr < 12 {
                return Err(crate::Error("fat 方法头长度非法"));
            }
            let size = u32::from_le_bytes(
                data.get(off + 4..off + 8)
                    .ok_or(crate::Error("fat 方法体长度越界"))?
                    .try_into()
                    .unwrap(),
            ) as usize;
            data.get(off + hdr..off + hdr + size)
                .ok_or(crate::Error("fat 方法体越界"))
        }
        _ => Err(crate::Error("方法体不是 IL")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_and_ldstr_have_tokens() {
        // call 0x06000001 ; ldstr 0x70000001 ; ret
        let body = [0x28, 1, 0, 0, 0x06, 0x72, 1, 0, 0, 0x70, 0x2A];
        let w = walk(&body, 100).expect("walk");
        assert_eq!(w.calls, vec![0x0600_0001]);
        assert_eq!(w.strings, vec![0x7000_0001]);
        assert_eq!(w.instructions, 3);
    }

    #[test]
    fn truncated_operand_is_rejected() {
        // call 少了 2 个字节
        assert!(walk(&[0x28, 1, 0], 100).is_none());
    }

    #[test]
    fn switch_length_is_counted() {
        // switch (2) + 2*4 偏移 + ret
        let body = [0x45, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2A];
        let w = walk(&body, 100).expect("walk");
        assert_eq!(w.instructions, 2);
    }

    #[test]
    fn invalid_opcode_is_rejected() {
        assert!(walk(&[0xFF], 100).is_none());
    }

    #[test]
    fn prefixed_ldarg_operand() {
        // fe 09 01 00 (ldarg 1) ; ret
        let w = walk(&[0xFE, 0x09, 1, 0, 0x2A], 100).expect("walk");
        assert_eq!(w.instructions, 2);
    }
}
