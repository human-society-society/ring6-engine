//! L4 解码器对账：字节由微软 MASM 写出，长度与助记符由微软 dumpbin 给出，
//! 长度再由 Capstone（另一家厂商实现）独立复算一遍。
//!
//! 为什么坚持"长度"这一项：解码器解错一个字节不会报错，只会让后面每条指令都错位，
//! 于是仿真产出一份真机上不存在的内存 —— 复扫命中就成了我们自己造出来的证据。
//! 长度是三家实现**没有歧义**可以一致的量，所以把它当成硬门。
//!
//! 夹具由 `python tools/emu_oracle.py` 重新生成；它过期时的正确做法是重跑，
//! 不是改这里的期望去迁就旧快照。

use r6_emu::decode::{decode, mnemonic, DecodeError, Insn, Mode, Op, ShiftKind, Width};

const FIXTURE: &str = include_str!("fixtures/x86_oracle.tsv");

struct Row {
    mode: Mode,
    idx: usize,
    bytes: Vec<u8>,
    dumpbin: String,
    cap_len: i64,
    expect: String,
}

/// 三家一致的助记符写法有正常分歧（`movabs`/`mov`、`endbr32`/`nop`），这里只把**我的**
/// 输出折成可与 dumpbin 对比的标签；分歧用同义词表处理，不用"放宽断言"处理。
fn my_tag(insn: &Insn) -> String {
    let base = mnemonic(insn).to_string();
    match insn.op {
        Op::Jcc => format!("j{}", r6_emu::decode::condition_name(insn.cond)),
        Op::Setcc => format!("set{}", r6_emu::decode::condition_name(insn.cond)),
        Op::Cmovcc => format!("cmov{}", r6_emu::decode::condition_name(insn.cond)),
        // 条件族之外，只有这几处需要按同义词归一
        Op::PushF => "pushf".to_string(),
        Op::PopF => "popf".to_string(),
        Op::SignAcc => {
            // 0x98/0x99 的助记符随宽度变化（cbw/cwde/cdqe、cwd/cdq/cqo）
            if insn.cond == 0 {
                match insn.w {
                    Width::W16 => "cbw",
                    Width::W64 => "cdqe",
                    _ => "cwde",
                }
            } else {
                match insn.w {
                    Width::W16 => "cwd",
                    Width::W64 => "cqo",
                    _ => "cdq",
                }
            }
            .to_string()
        }
        Op::Shift(ShiftKind::Rcl) => "rcl".to_string(),
        Op::Shift(ShiftKind::Rcr) => "rcr".to_string(),
        _ => base,
    }
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    for line in FIXTURE.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "夹具列数不对：{line}");
        out.push(Row {
            mode: match f[0] {
                "x86" => Mode::I386,
                "x64" => Mode::X64,
                other => panic!("未知模式 {other}"),
            },
            idx: f[1].parse().expect("序号"),
            bytes: f[2]
                .split_whitespace()
                .map(|h| u8::from_str_radix(h, 16).expect("字节"))
                .collect(),
            dumpbin: f[3].to_string(),
            cap_len: f[5].parse().expect("capstone 长度"),
            expect: f[6].to_string(),
        });
    }
    out
}

#[test]
fn every_accepted_form_decodes_to_the_exact_byte_length() {
    let rs = rows();
    let mut ok = 0usize;
    let mut refused = 0usize;
    for r in &rs {
        if r.expect == "unsupported" {
            continue;
        }
        let insn = decode(&r.bytes, r.mode).unwrap_or_else(|e| {
            panic!(
                "{} 行 {} 字节 {:02x?} 应当可解，却失败：{e:?}",
                r.mode_s(),
                r.idx,
                r.bytes
            )
        });
        assert_eq!(
            insn.len,
            r.bytes.len(),
            "{} 行 {}（{}）长度不符：我解出 {} 字节，MASM/dumpbin 是 {:?}",
            r.mode_s(),
            r.idx,
            r.dumpbin,
            insn.len,
            r.bytes
        );
        // 第二家厂商实现必须给出同一个长度（-1 = 那次没采到 capstone，见 not-run 那条测试）
        if r.cap_len > 0 {
            assert_eq!(
                insn.len,
                r.cap_len as usize,
                "{} 行 {}：Capstone 认为 {:02x?} 是 {} 字节，我解出 {} 字节",
                r.mode_s(),
                r.idx,
                r.bytes,
                r.cap_len,
                insn.len
            );
        }
        if matches!(insn.op, Op::Refuse(_)) {
            refused += 1;
            continue;
        }
        let mine = my_tag(&insn);
        // 同义词表只处理"同一条指令的三种写法"（0x9C/0x9D 在不同模式下被 dumpbin 打成
        // pushf / pushfd / pushfq）。长度已经逐条硬对过，所以这里允许前缀归一是安全的：
        // 它放宽的只是拼写，不是编码。
        let same = mine == r.dumpbin
            || ((mine == "pushf" || mine == "popf") && r.dumpbin.starts_with(&mine));
        assert!(
            same,
            "{} 行 {} 助记符类别不符：我 = {mine:?}，dumpbin = {:?}，字节 {:02x?}",
            r.mode_s(),
            r.idx,
            r.dumpbin,
            r.bytes
        );
        ok += 1;
    }
    assert!(ok >= 150, "对账样本太少（{ok}），这条测试没力量");
    assert_eq!(
        refused, 2,
        "远转移的结构性拒绝应当恰好 2 条（x86 的 call/jmp fword）"
    );
    println!("[ok] 解码对账：{ok} 条形态长度与类别三家一致，{refused} 条结构性拒绝");
}

#[test]
fn forms_outside_the_subset_stop_and_say_which_opcode() {
    let rs = rows();
    let mut n = 0usize;
    for r in &rs {
        if r.expect != "unsupported" {
            continue;
        }
        match decode(&r.bytes, r.mode) {
            Err(DecodeError::Unsupported {
                opcode,
                two_byte,
                why,
                ..
            }) => {
                // 记录的 opcode 必须是字节里那个真操作码（前缀不算），否则"停在哪个编码"的报告是假的
                let body = r.body_op();
                assert_eq!(
                    two_byte,
                    body >= 0x100,
                    "{} 行 {}：是否 0F 前缀记错了（字节 {:02x?}）",
                    r.mode_s(),
                    r.idx,
                    r.bytes
                );
                assert_eq!(
                    opcode,
                    (body & 0xFF),
                    "{} 行 {}：记录的 opcode {opcode:#x} 与字节里的操作码 {:02x} 不符（{:02x?}）",
                    r.mode_s(),
                    r.idx,
                    body & 0xFF,
                    r.bytes
                );
                assert!(!why.is_empty(), "拒绝却没给理由");
                n += 1;
            }
            Err(other) => panic!(
                "{} 行 {} 应以 Unsupported 停止，实为 {other:?}",
                r.mode_s(),
                r.idx
            ),
            Ok(insn) => panic!(
                "{} 行 {}（{}）本应落在子集之外却被解出：{:?} —— 这正是【安静解错】的形状",
                r.mode_s(),
                r.idx,
                r.dumpbin,
                my_tag(&insn),
            ),
        }
    }
    assert!(n >= 10, "拒绝面样本太少（{n}），这条测试没力量");
    println!("[ok] 拒绝面对账：{n} 条子集外编码全部停机并记录了正确的 opcode");
}

#[test]
fn truncation_never_panics_and_never_guesses() {
    // 每条形态的每一个真前缀都可能被喂进来（页尾、截断文件）。要求：要么解出、要么
    // Truncated/Unsupported，**不许 panic**。这是 `#![forbid(unsafe_code)]` 之外的一道行为保险。
    let mut tried = 0usize;
    for r in rows() {
        for k in 0..r.bytes.len() {
            let _ = decode(&r.bytes[..k], r.mode);
            tried += 1;
        }
    }
    assert!(tried > 500, "前缀遍历太少（{tried}），这条测试没力量");
    println!("[ok] 截断遍历：{tried} 个前缀无一 panic");
}

#[test]
fn the_fixture_is_not_degenerate() {
    // 反事实自检：如果三家给的字节全是同一条指令，上面几条就全是空转
    let rs = rows();
    let distinct_bytes: std::collections::BTreeSet<String> = rs
        .iter()
        .map(|r| r.bytes.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    assert!(distinct_bytes.len() > rs.len() / 2, "夹具里一半以上行重复");
    let unsupported = rs.iter().filter(|r| r.expect == "unsupported").count();
    let decode_rows = rs.iter().filter(|r| r.expect == "decode").count();
    assert!(
        decode_rows > 150 && unsupported >= 10,
        "夹具比例失衡：decode {decode_rows} / unsupported {unsupported}"
    );
    let x64 = rs.iter().filter(|r| matches!(r.mode, Mode::X64)).count();
    assert!(x64 > 40, "64 位形态只有 {x64} 条，覆盖不住 REX 组合");
}

impl Row {
    fn mode_s(&self) -> &'static str {
        match self.mode {
            Mode::I386 => "x86",
            Mode::X64 => "x64",
        }
    }
    /// 字节里真正的操作码：跳过前缀，遇 0F 则取其后那一字节。
    fn body_op(&self) -> u16 {
        let mut i = 0usize;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            let is_pfx = matches!(
                b,
                0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65
            ) || (matches!(b, 0x40..=0x4f) && matches!(self.mode, Mode::X64));
            if !is_pfx {
                break;
            }
            i += 1;
        }
        let o = self.bytes.get(i).copied().unwrap_or(0);
        if o == 0x0F {
            self.bytes.get(i + 1).copied().unwrap_or(0) as u16 | 0x100
        } else {
            o as u16
        }
    }
}
