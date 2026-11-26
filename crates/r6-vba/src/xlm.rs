//! Excel 4.0 宏表（XLM）：从 BIFF5/BIFF8 的 `Book`/`Workbook` 流里把宏表与公式令牌解出来（M6-10）。
//!
//! 为什么需要它：XLM 不是 VBA，也没有 `VBA/dir` 工程。宏表是工作簿里的一种 **sheet**
//! （BOUNDSHEET 的 `dt = 0x01`），每个宏单元格是一条 `FORMULA`（0x0006）记录，
//! 里面是**二进制令牌流**（ptg）而不是文本。把流读出来扫字面串只能碰运气：
//! 字符串在令牌里、函数名是 16 位索引 —— 不解令牌就不知道它调了 `EXEC` 还是 `HALT`。
//!
//! 本模块只做**静态提取**，不模拟执行：
//! - 枚举 BOUNDSHEET，挑出宏表（含隐藏状态）；
//! - 在宏表子流里解析 FORMULA 的单元格位置与 `rgce`；
//! - 用一张固定表把 ptg 还原成可读公式（字符串、数字、函数名、名字、引用），
//!   并单独收集**函数名**与**字符串字面量**供行为层与规则层使用；
//! - 解析 `NAME` 记录，识别内建 `Auto_Open`/`Auto_Close`（XLM 的自动触发面）。
//!
//! **纪律**：单元格级解析失败只影响那一个单元格，并把 `complete=false` 记下来；
//! 绝不让一个未知 ptg 把整张宏表变成"没有宏"。加密工作簿（FILEPASS）显式报
//! `encrypted`，不假装"里面没有宏"。
//!
//! 外部对账：`tests/xlm_real.rs` 用 oletools 的 `excel4_sample_macro.xls`（BIFF8）与
//! `excel4_sample_macro_excel5_format.xls`（BIFF5）两份真实文件，期望公式由
//! **oletools 的 plugin_biff** 与同源的 .xlsm 孪生文件给出。

// `as_chunks::<N>()`（clippy 1.99 的建议）对不整除的长度会 panic；XLM 记录流是不可信输入。
#![allow(clippy::chunks_exact_to_as_chunks)]

use std::fmt::Write as _;

/// 一次最多看多少张 sheet（敌意 BOUNDSHEET 数可控）。
pub const MAX_SHEETS: usize = 256;
/// 一次最多解析多少个公式单元格。
pub const MAX_CELLS: usize = 16_384;
/// 单个字符串字面量的字符上限。
pub const MAX_STRING_CHARS: usize = 4_096;
/// 单条公式的令牌上限（防止构造的 rgce 把解析拖死）。
pub const MAX_TOKENS: usize = 4_096;
/// 每个宏表最多保留多少条 note。
const MAX_NOTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XlmWorkbook {
    /// BOF 里的 BIFF 版本（0x0500 / 0x0600）；0 表示没读到有效 BOF。
    pub biff_version: u16,
    pub sheets: Vec<XlmSheet>,
    /// 按 `ptgName` 的下标顺序排列的 NAME 记录（含内建名）。
    pub names: Vec<DefinedName>,
    /// 是否存在内建或用户定义的 `Auto_Open`。
    pub auto_open: bool,
    /// 是否存在内建或用户定义的 `Auto_Close`。
    pub auto_close: bool,
    /// 文件带 FILEPASS：宏内容不可读。
    pub encrypted: bool,
    /// 结构层面的记账（截断、未知版本、单元格解析失败数量…）。
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XlmSheet {
    pub name: String,
    /// BOUNDSHEET.hsState：0 可见、1 隐藏、2 极深隐藏。
    pub hidden: u8,
    pub cells: Vec<XlmCell>,
    /// 本表有多少个 FORMULA 没能完整解析（令牌未知/截断）。
    pub incomplete_cells: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XlmCell {
    pub row: u16,
    pub col: u16,
    /// 还原出来的公式文本（不带前导 `=`）。
    pub formula: String,
    /// 公式里出现的函数名（去重、保持出现顺序）。
    pub functions: Vec<String>,
    /// 公式里的字符串字面量（保持出现顺序；**原文**，用于规则/行为层）。
    pub strings: Vec<String>,
    /// 令牌流是否完整解析到末尾。
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefinedName {
    pub name: String,
    /// 内建名 id（0x01 = Auto_Open，0x02 = Auto_Close）；用户名为 0。
    pub builtin: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XlmError {
    NotBiff,
    UnsupportedVersion(u16),
    Truncated { what: &'static str, at: usize },
    BadRecord { at: usize, why: &'static str },
    TooMany(&'static str),
}

impl std::fmt::Display for XlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XlmError::NotBiff => write!(f, "不是 BIFF 工作簿（没有 BOF 0x0809）"),
            XlmError::UnsupportedVersion(v) => write!(f, "不支持的 BIFF 版本 {v:#06x}"),
            XlmError::Truncated { what, at } => write!(f, "{what} 在字节 {at} 处越界"),
            XlmError::BadRecord { at, why } => write!(f, "记录在字节 {at} 处非法：{why}"),
            XlmError::TooMany(w) => write!(f, "{w}超过上限"),
        }
    }
}

impl std::error::Error for XlmError {}

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(at)?,
        *d.get(at + 1)?,
        *d.get(at + 2)?,
        *d.get(at + 3)?,
    ]))
}

/// BIFF 记录迭代：id(2) + len(2) + payload。返回 `(偏移, id, payload)`。
fn next_record<'a>(d: &'a [u8], pos: &mut usize) -> Option<(usize, u16, &'a [u8])> {
    let at = *pos;
    if at.checked_add(4)? > d.len() {
        return None;
    }
    let id = u16le(d, at)?;
    let len = u16le(d, at + 2)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    *pos = end;
    Some((at, id, &d[start..end]))
}

fn push_note(notes: &mut Vec<String>, s: String) {
    if notes.len() < MAX_NOTES {
        notes.push(s);
    }
}

/// 解一段 `Book`/`Workbook` 流。**不 panic**：坏记录进 notes，能解多少解多少。
pub fn extract(stream: &[u8]) -> XlmWorkbook {
    let mut wb = XlmWorkbook::default();
    let mut pos = 0usize;
    let Some((at, id, bof)) = next_record(stream, &mut pos) else {
        push_note(&mut wb.notes, "工作簿流太短，读不出 BOF".into());
        return wb;
    };
    if id != 0x0809 || bof.len() < 4 {
        push_note(
            &mut wb.notes,
            format!("首条记录不是 BOF（id={id:#06x} @ {at}）"),
        );
        return wb;
    }
    let version = u16le(bof, 0).unwrap_or(0);
    let dt = u16le(bof, 2).unwrap_or(0);
    wb.biff_version = version;
    if version != 0x0500 && version != 0x0600 {
        push_note(
            &mut wb.notes,
            format!("不支持的 BIFF 版本 {version:#06x}（只做 5.0/8.0）"),
        );
        return wb;
    }
    if dt != 0x0005 {
        push_note(
            &mut wb.notes,
            format!("首条 BOF 不是工作簿全局（dt={dt:#06x}）"),
        );
        return wb;
    }

    // —— 全局区：BOUNDSHEET + NAME，直到第一个 EOF ——
    let mut sheets: Vec<(u32, u8, u8, String)> = Vec::new();
    let mut p = pos;
    let mut stop = false;
    while !stop {
        let Some((at, rid, data)) = next_record(stream, &mut p) else {
            push_note(&mut wb.notes, "全局区在记录边界处截断".into());
            break;
        };
        match rid {
            0x0085 => {
                if sheets.len() >= MAX_SHEETS {
                    push_note(&mut wb.notes, format!("BOUNDSHEET 超过 {MAX_SHEETS} 张"));
                    stop = true;
                    continue;
                }
                if data.len() < 8 {
                    push_note(&mut wb.notes, format!("BOUNDSHEET 太短 @ {at}"));
                    continue;
                }
                let sheet_pos = u32le(data, 0).unwrap_or(0);
                let hidden = data[4];
                let sheet_type = data[5];
                let name = match read_short_name(data, 6, version) {
                    Some(n) => n,
                    None => {
                        push_note(&mut wb.notes, format!("BOUNDSHEET 名字越界 @ {at}"));
                        continue;
                    }
                };
                sheets.push((sheet_pos, hidden, sheet_type, name));
            }
            0x0018 => match parse_name(data, version) {
                Some(n) => {
                    if n.builtin == 0x01 || n.name.eq_ignore_ascii_case("Auto_Open") {
                        wb.auto_open = true;
                    }
                    if n.builtin == 0x02 || n.name.eq_ignore_ascii_case("Auto_Close") {
                        wb.auto_close = true;
                    }
                    wb.names.push(n);
                }
                None => push_note(&mut wb.notes, format!("NAME 记录太短 @ {at}")),
            },
            0x002F => {
                wb.encrypted = true;
                push_note(
                    &mut wb.notes,
                    "工作簿带 FILEPASS（加密）：宏表内容不可读".into(),
                );
                stop = true;
            }
            0x000A => stop = true,
            _ => {}
        }
    }
    if wb.encrypted {
        return wb;
    }

    // —— 每张宏表：BOUNDSHEET.dt 的低 4 位为 1 ——
    let mut total_cells = 0usize;
    for (sheet_pos, hidden, sheet_type, name) in sheets {
        if sheet_type & 0x0F != 0x01 {
            continue;
        }
        if total_cells >= MAX_CELLS {
            push_note(
                &mut wb.notes,
                format!("公式单元格超过 {MAX_CELLS} 个，后面的宏表不再解析"),
            );
            break;
        }
        match parse_macro_sheet(
            stream,
            sheet_pos as usize,
            hidden,
            &name,
            version,
            &mut total_cells,
        ) {
            Ok(sheet) => wb.sheets.push(sheet),
            Err(e) => push_note(&mut wb.notes, format!("宏表 {name:?} 解析失败：{e}")),
        }
    }
    wb
}

/// BOUNDSHEET 的 `stName`：BIFF8 是 cch + flags + rgch，BIFF5 是 cch + rgch。
fn read_short_name(data: &[u8], at: usize, version: u16) -> Option<String> {
    let cch = *data.get(at)? as usize;
    if cch > MAX_STRING_CHARS {
        return None;
    }
    if version == 0x0600 {
        let flags = *data.get(at + 1)?;
        let start = at + 2;
        if flags & 0x01 != 0 {
            let end = start.checked_add(cch.checked_mul(2)?)?;
            let raw = data.get(start..end)?;
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        } else {
            let raw = data.get(start..start.checked_add(cch)?)?;
            Some(raw.iter().map(|&b| b as char).collect())
        }
    } else {
        let raw = data.get(at + 1..(at + 1).checked_add(cch)?)?;
        Some(raw.iter().map(|&b| b as char).collect())
    }
}

/// NAME（0x0018）：前 14 字节是定长头，随后是 `cch` 字节的名字，再后面是 rgce。
/// 内建名的名字是一个 1 字节 id（0x01 = Auto_Open、0x02 = Auto_Close）。
fn parse_name(data: &[u8], version: u16) -> Option<DefinedName> {
    if data.len() < 15 {
        return None;
    }
    let grbit = u16le(data, 0)?;
    let cch = data[3] as usize;
    if cch == 0 || cch > MAX_STRING_CHARS {
        return None;
    }
    // BIFF8 在名字前多一个 flags 字节（bit0 = 双字节字符）；BIFF5 没有。
    // 真实样本：BIFF8 的 `[14..]` 是 `00 01 3a...`（flags + 内建 id），
    // BIFF5 是 `01 3a...`（直接就是 id）——按 14 读会把两者都读错。
    let (raw, high) = if version == 0x0600 {
        let flags = *data.get(14)?;
        let high = flags & 0x01 != 0;
        let n = cch.checked_mul(if high { 2 } else { 1 })?;
        (data.get(15..15usize.checked_add(n)?)?, high)
    } else {
        (data.get(14..14usize.checked_add(cch)?)?, false)
    };
    let builtin = if grbit & 0x0020 != 0 && cch == 1 {
        raw[0]
    } else {
        0
    };
    let name = if builtin != 0 {
        builtin_name(builtin).unwrap_or("BUILTIN").to_string()
    } else if high {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        raw.iter().map(|&b| b as char).collect()
    };
    Some(DefinedName { name, builtin })
}

fn builtin_name(id: u8) -> Option<&'static str> {
    Some(match id {
        0x01 => "Auto_Open",
        0x02 => "Auto_Close",
        0x03 => "Extract",
        0x04 => "Database",
        0x05 => "Criteria",
        0x06 => "Print_Area",
        0x07 => "Print_Titles",
        0x08 => "Recorder",
        0x09 => "Data_Form",
        0x0A => "Auto_Activate",
        0x0B => "Auto_Deactivate",
        0x0C => "Sheet_Title",
        0x0D => "_FilterDatabase",
        _ => return None,
    })
}

fn parse_macro_sheet(
    stream: &[u8],
    start: usize,
    hidden: u8,
    name: &str,
    version: u16,
    total_cells: &mut usize,
) -> Result<XlmSheet, XlmError> {
    if start >= stream.len() {
        return Err(XlmError::Truncated {
            what: "宏表起点",
            at: start,
        });
    }
    let mut sheet = XlmSheet {
        name: name.to_string(),
        hidden,
        cells: Vec::new(),
        incomplete_cells: 0,
    };
    let mut pos = start;
    let Some((_, bof, body)) = next_record(stream, &mut pos) else {
        return Err(XlmError::BadRecord {
            at: start,
            why: "宏表 BOF 越界",
        });
    };
    if bof != 0x0809 || body.len() < 4 {
        return Err(XlmError::BadRecord {
            at: start,
            why: "宏表起点不是 BOF",
        });
    }
    let dt = u16le(body, 2).unwrap_or(0);
    if dt != 0x0040 && dt != 0x0010 {
        return Err(XlmError::BadRecord {
            at: start,
            why: "BOF 的 dt 不是宏表/工作表",
        });
    }
    let mut p = pos;
    loop {
        let Some((at, rid, data)) = next_record(stream, &mut p) else {
            sheet.incomplete_cells += 1;
            break;
        };
        match rid {
            0x0006 => {
                if *total_cells >= MAX_CELLS {
                    break;
                }
                *total_cells += 1;
                match parse_formula(data, version) {
                    Ok(mut cell) => {
                        if !cell.complete {
                            sheet.incomplete_cells += 1;
                        }
                        // 完全空白的公式（只有 MissArg 等）没有内容，不进结果
                        if !cell.formula.trim().is_empty() || !cell.functions.is_empty() {
                            cell.formula = cell.formula.trim().to_string();
                            sheet.cells.push(cell);
                        }
                    }
                    Err(_) => {
                        sheet.incomplete_cells += 1;
                        // 位置可读时至少保留一个占位，证明这个单元格有公式但没解开
                        if data.len() >= 4 {
                            let row = u16le(data, 0).unwrap_or(0);
                            let col = u16le(data, 2).unwrap_or(0);
                            sheet.cells.push(XlmCell {
                                row,
                                col,
                                formula: String::new(),
                                functions: Vec::new(),
                                strings: Vec::new(),
                                complete: false,
                            });
                        }
                    }
                }
                let _ = at;
            }
            0x000A => break,
            0x0809 => break,
            _ => {}
        }
    }
    Ok(sheet)
}

fn parse_formula(data: &[u8], version: u16) -> Result<XlmCell, XlmError> {
    if data.len() < 22 {
        return Err(XlmError::Truncated {
            what: "FORMULA 头",
            at: 0,
        });
    }
    let row = u16le(data, 0).unwrap_or(0);
    let col = u16le(data, 2).unwrap_or(0);
    let cce = u16le(data, 20).unwrap_or(0) as usize;
    let rgce = data.get(22..22 + cce).ok_or(XlmError::Truncated {
        what: "FORMULA 的 rgce",
        at: 22,
    })?;
    let mut tokens = TokenParser {
        d: rgce,
        pos: 0,
        version,
        wide_str: false,
        stack: Vec::new(),
        functions: Vec::new(),
        strings: Vec::new(),
        count: 0,
        complete: true,
    };
    tokens.run()?;
    let formula = tokens.stack.pop().unwrap_or_default();
    Ok(XlmCell {
        row,
        col,
        formula,
        functions: tokens.functions,
        strings: tokens.strings,
        complete: tokens.complete,
    })
}

struct TokenParser<'a> {
    d: &'a [u8],
    pos: usize,
    version: u16,
    /// XLSB 的 ptgStr 是 `cch + flags + UTF-16`（没有 BIFF8 的“压缩单字节”形态）。
    wide_str: bool,
    stack: Vec<String>,
    functions: Vec<String>,
    strings: Vec<String>,
    count: usize,
    complete: bool,
}

impl TokenParser<'_> {
    fn run(&mut self) -> Result<(), XlmError> {
        while self.pos < self.d.len() {
            if self.count >= MAX_TOKENS {
                self.complete = false;
                break;
            }
            self.count += 1;
            let ptg = self.u8()?;
            // 0x40–0x5D / 0x60–0x7D 是 0x20–0x3D 的“类变体”（同一令牌，iftab 类不同）：
            // 真实宏表里 `ptgFuncVar` 常是 0x42（不是 0x22）。不归一化会把整个公式判成未知。
            let base = match ptg {
                0x40..=0x5D => ptg - 0x20,
                0x60..=0x7D => ptg - 0x40,
                _ => ptg,
            };
            match base {
                0x03..=0x14 => self.operator(ptg),
                0x15 => {
                    if let Some(top) = self.stack.pop() {
                        self.stack.push(format!("({top})"));
                    }
                }
                0x16 => self.stack.push(String::new()),
                0x17 => {
                    let s = self.ptg_str()?;
                    let quoted = quote(&s);
                    self.strings.push(s);
                    self.stack.push(quoted);
                }
                0x1C => {
                    let e = self.u8()?;
                    self.stack.push(format!("#ERR{e}"));
                }
                0x1D => {
                    let b = self.u8()?;
                    self.stack
                        .push(if b != 0 { "TRUE" } else { "FALSE" }.to_string());
                }
                0x1E => {
                    let v = self.u16()?;
                    self.stack.push(v.to_string());
                }
                0x1F => {
                    let v = self.f64()?;
                    self.stack.push(fmt_num(v));
                }
                0x20 => {
                    // ptgArray：7 字节保留区
                    self.skip(7)?;
                    self.stack.push("<array>".into());
                }
                0x21 => {
                    let index = self.u16()?;
                    let name = fn_name(index);
                    self.note_fn(&name);
                    self.stack.push(format!("{name}()"));
                }
                0x22 => {
                    let n = self.u8()? as usize;
                    let index = self.u16()?;
                    let name = fn_name(index);
                    self.note_fn(&name);
                    self.call(&name, n);
                }
                0x23 => {
                    let index = self.u32()? as usize;
                    self.stack.push(self.name_of(index));
                }
                0x24 => {
                    let row = self.u16()? & 0x3FFF;
                    let col = self.u16()? & 0x3FFF;
                    self.stack.push(a1(row, col));
                }
                0x25 => {
                    let r1 = self.u16()? & 0x3FFF;
                    let r2 = self.u16()? & 0x3FFF;
                    let c1 = self.u16()? & 0x3FFF;
                    let c2 = self.u16()? & 0x3FFF;
                    self.stack.push(format!("{}:{}", a1(r1, c1), a1(r2, c2)));
                }
                0x26..=0x28 => {
                    // ptgMemArea/ptgMemErr/ptgMemNoMem：4 字节保留区
                    self.skip(4)?;
                    self.stack.push("<mem>".into());
                }
                0x29 => {
                    // ptgMemFunc：cce(2)
                    self.skip(2)?;
                    self.stack.push("<mem>".into());
                }
                0x2A => {
                    self.skip(4)?;
                    self.stack.push("#REF!".into());
                }
                0x2B => {
                    self.skip(8)?;
                    self.stack.push("#REF!".into());
                }
                0x2C => {
                    let row = self.u16()? & 0x3FFF;
                    let col = self.u16()? & 0x3FFF;
                    self.stack.push(a1(row, col));
                }
                0x2D => {
                    let r1 = self.u16()? & 0x3FFF;
                    let r2 = self.u16()? & 0x3FFF;
                    let c1 = self.u16()? & 0x3FFF;
                    let c2 = self.u16()? & 0x3FFF;
                    self.stack.push(format!("{}:{}", a1(r1, c1), a1(r2, c2)));
                }
                0x39 => {
                    let _ixti = self.u16()?;
                    let index = self.u32()? as usize;
                    self.stack.push(format!("EXTERNAL.{}", self.name_of(index)));
                }
                0x3A => {
                    let _ixti = self.u16()?;
                    let row = self.u16()? & 0x3FFF;
                    let col = self.u16()? & 0x3FFF;
                    self.stack.push(a1(row, col));
                }
                0x3B => {
                    let _ixti = self.u16()?;
                    let r1 = self.u16()? & 0x3FFF;
                    let r2 = self.u16()? & 0x3FFF;
                    let c1 = self.u16()? & 0x3FFF;
                    let c2 = self.u16()? & 0x3FFF;
                    self.stack.push(format!("{}:{}", a1(r1, c1), a1(r2, c2)));
                }
                0x3C => {
                    self.skip(6)?;
                    self.stack.push("#REF!".into());
                }
                0x3D => {
                    self.skip(10)?;
                    self.stack.push("#REF!".into());
                }
                0x01 => {
                    let row = self.u16()? & 0x3FFF;
                    let col = self.u16()? & 0x3FFF;
                    self.stack.push(format!("EXPR[{}]", a1(row, col)));
                }
                0x02 => {
                    // ptgTbl：罕见；结构没把握就不猜，保留已解内容并标记不完整。
                    self.complete = false;
                    break;
                }
                0x19 => {
                    let grbit = self.u8()?;
                    let data = self.u16()?;
                    if grbit & 0x04 != 0 {
                        // tAttrChoose：data = cparams，随后 (cparams+1) 个 2 字节跳转偏移
                        let n = data as usize;
                        self.skip(n.saturating_add(1).saturating_mul(2))?;
                    }
                }
                _ => {
                    // ptgExtend/未来令牌：不猜长度，保留已解内容。
                    self.complete = false;
                    break;
                }
            }
        }
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, XlmError> {
        let v = *self.d.get(self.pos).ok_or(XlmError::Truncated {
            what: "ptg 操作数",
            at: self.pos,
        })?;
        self.pos += 1;
        Ok(v)
    }

    fn u16(&mut self) -> Result<u16, XlmError> {
        let v = u16le(self.d, self.pos).ok_or(XlmError::Truncated {
            what: "ptg u16",
            at: self.pos,
        })?;
        self.pos += 2;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, XlmError> {
        let v = u32le(self.d, self.pos).ok_or(XlmError::Truncated {
            what: "ptg u32",
            at: self.pos,
        })?;
        self.pos += 4;
        Ok(v)
    }

    fn f64(&mut self) -> Result<f64, XlmError> {
        let end = self.pos.checked_add(8).ok_or(XlmError::Truncated {
            what: "ptg f64",
            at: self.pos,
        })?;
        let raw = self.d.get(self.pos..end).ok_or(XlmError::Truncated {
            what: "ptg f64",
            at: self.pos,
        })?;
        self.pos = end;
        Ok(f64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn skip(&mut self, n: usize) -> Result<(), XlmError> {
        let end = self.pos.checked_add(n).ok_or(XlmError::Truncated {
            what: "ptg 保留区",
            at: self.pos,
        })?;
        if end > self.d.len() {
            return Err(XlmError::Truncated {
                what: "ptg 保留区",
                at: self.pos,
            });
        }
        self.pos = end;
        Ok(())
    }

    /// BIFF8 的 ptgStr：cch + flags + 字符 + 可选 rich/ext 数据；BIFF5 没有 flags。
    fn ptg_str(&mut self) -> Result<String, XlmError> {
        let cch = self.u8()? as usize;
        if cch > MAX_STRING_CHARS {
            return Err(XlmError::TooMany("字符串字面量"));
        }
        if self.version == 0x0600 {
            let flags = self.u8()?;
            // MS-XLS 2.5.198.72：bit0 fHighByte、bit1 fExtString、bit2 fRichSt；
            // XLSB 的字符**恒为 UTF-16**（flags 只带 rich/ext 位）。
            let high = self.wide_str || flags & 0x01 != 0;
            let ext = flags & 0x02 != 0;
            let rich = flags & 0x04 != 0;
            let bytes = cch * if high { 2 } else { 1 };
            let end = self.pos.checked_add(bytes).ok_or(XlmError::Truncated {
                what: "ptgStr 字符",
                at: self.pos,
            })?;
            let raw = self.d.get(self.pos..end).ok_or(XlmError::Truncated {
                what: "ptgStr 字符",
                at: self.pos,
            })?;
            self.pos = end;
            let s = if high {
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                raw.iter().map(|&b| b as char).collect()
            };
            if rich {
                let runs = self.u16()? as usize;
                self.skip(runs.saturating_mul(4))?;
            }
            if ext {
                let n = self.u32()? as usize;
                self.skip(n)?;
            }
            Ok(s)
        } else {
            let end = self.pos.checked_add(cch).ok_or(XlmError::Truncated {
                what: "ptgStr 字符",
                at: self.pos,
            })?;
            let raw = self.d.get(self.pos..end).ok_or(XlmError::Truncated {
                what: "ptgStr 字符",
                at: self.pos,
            })?;
            self.pos = end;
            Ok(raw.iter().map(|&b| b as char).collect())
        }
    }

    fn operator(&mut self, ptg: u8) {
        let (sym, arity) = match ptg {
            0x03 => ("+", 2),
            0x04 => ("-", 2),
            0x05 => ("*", 2),
            0x06 => ("/", 2),
            0x07 => ("^", 2),
            0x08 => ("&", 2),
            0x09 => ("<", 2),
            0x0A => ("<=", 2),
            0x0B => ("=", 2),
            0x0C => (">=", 2),
            0x0D => (">", 2),
            0x0E => ("<>", 2),
            0x0F => (" ", 2), // intersection
            0x10 => (",", 2), // union
            0x11 => (":", 2), // range
            0x12 => ("+", 1),
            0x13 => ("-", 1),
            0x14 => ("%", 1),
            _ => ("?", 2),
        };
        let mut args = Vec::with_capacity(arity);
        for _ in 0..arity {
            args.push(self.stack.pop().unwrap_or_default());
        }
        args.reverse();
        if arity == 1 {
            self.stack.push(format!("{sym}{}", args[0]));
        } else {
            self.stack.push(format!("({}{sym}{})", args[0], args[1]));
        }
    }

    fn call(&mut self, name: &str, n: usize) {
        let take = n.min(self.stack.len());
        let args = self.stack.split_off(self.stack.len() - take);
        self.stack.push(format!("{name}({})", args.join(",")));
    }

    fn note_fn(&mut self, name: &str) {
        if !self.functions.iter().any(|f| f == name) {
            self.functions.push(name.to_string());
        }
    }

    fn name_of(&self, index: usize) -> String {
        // parser 不持有 NAME 表：下标先原样给出来；上层用 wb.names 解析显示。
        format!("NAME[{index}]")
    }
}

/// 函数索引表（只收 XLM 宏/高风险子集；完整 iftab 是几百项的表，不在这里抄）。
/// 未知索引用 `FUNC_xxxx` 表示：**仍然进证据**，只是名字未知。
fn fn_name(index: u16) -> String {
    let s = match index {
        0x0036 => "HALT",
        0x0037 => "RETURN",
        0x0058 => "SET.NAME",
        0x006E => "EXEC",
        0x006F => "CHAR",
        0x0084 => "FOPEN",
        0x0085 => "FCLOSE",
        0x0088 => "FREAD",
        0x008A => "FWRITE",
        0x0095 => "REGISTER",
        0x0096 => "CALL",
        0x00B2 => "EXECUTE",
        0x00BA => "GET.WORKSPACE",
        0x0150 => "CONCATENATE",
        0x8011 => "RUN",
        0x8061 => "FORMULA.FILL",
        0x8076 => "ALERT",
        0x807D => "APP.ACTIVATE",
        0x8082 => "FORMULA.REPLACE",
        0x8083 => "SEND.KEYS",
        0x8094 => "ON.TIME",
        _ => return format!("FUNC_{index:04X}"),
    };
    s.to_string()
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn fmt_num(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn a1(row: u16, col: u16) -> String {
    let mut c = col as u32 + 1;
    let mut letters = String::new();
    while c > 0 {
        let r = ((c - 1) % 26) as u8;
        letters.insert(0, (b'A' + r) as char);
        c = (c - 1) / 26;
    }
    format!("{letters}{}", row as u32 + 1)
}

/// XLSB（BIFF12）宏表：`xl/macrosheets/sheetN.bin`。
///
/// 记录头是 **varint 的 type + varint 的 length**；公式记录（BrtFmlaBool/Num/String/Error）
/// 的布局是 `cell(8) + 缓存值 + grbitFlags(2) + CellParsedFormula(cce u4 + rgce)`，
/// 行号不在这条记录里 —— 它来自之前的 `BrtRowHdr`（记录类型 0）。公式令牌与 BIFF8
/// 基本同形，只有 ptgStr 的字符**恒为 UTF-16**。
pub fn extract_xlsb_sheet(data: &[u8], name: &str) -> XlmSheet {
    let mut sheet = XlmSheet {
        name: name.to_string(),
        hidden: 0,
        cells: Vec::new(),
        incomplete_cells: 0,
    };
    let mut p = 0usize;
    let mut row = 0u16;
    while p < data.len() {
        let Some(typ) = read_varint(data, &mut p) else {
            sheet.incomplete_cells += 1;
            break;
        };
        let Some(len) = read_varint(data, &mut p) else {
            sheet.incomplete_cells += 1;
            break;
        };
        let Some(end) = p.checked_add(len as usize).filter(|end| *end <= data.len()) else {
            sheet.incomplete_cells += 1;
            break;
        };
        let payload = &data[p..end];
        p = end;
        match typ {
            // BrtRowHdr：rw (4 bytes)
            0x0000 => {
                if let Some(v) = u32le(payload, 0) {
                    row = (v & 0x3FFF) as u16;
                }
            }
            // BrtFmlaString / BrtFmlaNum / BrtFmlaBool / BrtFmlaError
            0x0008..=0x000B => {
                if sheet.cells.len() >= MAX_CELLS {
                    break;
                }
                let Some((col, rgce)) = xlsb_formula_parts(typ, payload) else {
                    sheet.incomplete_cells += 1;
                    continue;
                };
                let col = (col & 0x3FFF) as u16;
                let mut tokens = TokenParser {
                    d: rgce,
                    pos: 0,
                    version: 0x0600,
                    wide_str: true,
                    stack: Vec::new(),
                    functions: Vec::new(),
                    strings: Vec::new(),
                    count: 0,
                    complete: true,
                };
                match tokens.run() {
                    Ok(()) => {
                        let formula = tokens.stack.pop().unwrap_or_default().trim().to_string();
                        if !formula.is_empty() || !tokens.functions.is_empty() {
                            if !tokens.complete {
                                sheet.incomplete_cells += 1;
                            }
                            sheet.cells.push(XlmCell {
                                row,
                                col,
                                formula,
                                functions: tokens.functions,
                                strings: tokens.strings,
                                complete: tokens.complete,
                            });
                        }
                    }
                    Err(_) => {
                        sheet.incomplete_cells += 1;
                        sheet.cells.push(XlmCell {
                            row,
                            col,
                            formula: String::new(),
                            functions: Vec::new(),
                            strings: Vec::new(),
                            complete: false,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    sheet
}

/// 返回 `(column, rgce)`；偏移按记录类型跳过缓存值（bool/error=1、num=8、string=XLWideString）。
fn xlsb_formula_parts(typ: u32, d: &[u8]) -> Option<(u32, &[u8])> {
    let col = u32le(d, 0)?;
    let cce_at = match typ {
        0x0008 => {
            let cch = u32le(d, 8)? as usize;
            let chars = cch.checked_mul(2)?;
            // 8(cell) + 4(cch) + chars + 2(grbitFlags)
            8usize.checked_add(4)?.checked_add(chars)?.checked_add(2)?
        }
        0x0009 => 8 + 8 + 2,
        0x000A | 0x000B => 8 + 1 + 2,
        _ => return None,
    };
    let cce = u32le(d, cce_at)? as usize;
    let start = cce_at.checked_add(4)?;
    let rgce = d.get(start..start.checked_add(cce)?)?;
    Some((col, rgce))
}

/// BIFF12 的 varint（7 位一组，低字节在前，最高位是延续位）。
fn read_varint(d: &[u8], pos: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *d.get(*pos)?;
        *pos += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
    }
    None
}

/// `xl/workbook.bin` 里的 XLM 触发面：XLSB 字符串是 UTF-16LE，`Auto_Open` 不带 `_xlnm.` 前缀。
pub fn xlsb_auto_triggers(workbook_bin: &[u8]) -> (bool, bool) {
    fn has_utf16(hay: &[u8], needle: &str) -> bool {
        let pat: Vec<u8> = needle
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        pat.len() <= hay.len() && hay.windows(pat.len()).any(|w| w == pat)
    }
    let has_ascii = |needle: &str| {
        let pat = needle.as_bytes();
        pat.len() <= workbook_bin.len() && workbook_bin.windows(pat.len()).any(|w| w == pat)
    };
    (
        has_utf16(workbook_bin, "Auto_Open") || has_ascii("Auto_Open"),
        has_utf16(workbook_bin, "Auto_Close") || has_ascii("Auto_Close"),
    )
}

/// SYLK（`.slk`）里的 XLM 宏表：文本格式，公式在 `C` 记录的 `E` 字段里
/// （`C;Y1;X1;EALERT("...")`），触发面是 `NN;NAuto_Open`。
///
/// 返回 `(伪源码, Auto_Open, Auto_Close)`；不是 SLK 时返回空源码。
/// 字段用 `;` 分隔，**引号内的分号不是分隔符**（否则带逗号/分号的命令会被切断）。
pub fn slk_source(data: &[u8]) -> (String, bool, bool) {
    if !data.starts_with(b"ID;") {
        return (String::new(), false, false);
    }
    let text = String::from_utf8_lossy(data);
    let mut out = String::from("XLM macro sheet \"SLK\"\n");
    let mut auto_open = false;
    let mut auto_close = false;
    let mut cells = 0usize;
    for line in text.lines().take(65_536) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.len() > 1024 * 1024 {
            continue;
        }
        let fields = split_slk(line);
        match fields.first().copied().unwrap_or("") {
            "C" => {
                if cells >= MAX_CELLS {
                    break;
                }
                let mut row = 0u16;
                let mut col = 0u16;
                let mut formula: Option<&str> = None;
                for f in fields.iter().skip(1) {
                    if let Some(v) = f.strip_prefix('Y') {
                        row = v.parse::<u16>().unwrap_or(0).saturating_sub(1);
                    } else if let Some(v) = f.strip_prefix('X') {
                        col = v.parse::<u16>().unwrap_or(0).saturating_sub(1);
                    } else if let Some(v) = f.strip_prefix('E') {
                        if !v.is_empty() {
                            formula = Some(v);
                        }
                    }
                }
                if let Some(f) = formula {
                    cells += 1;
                    let _ = writeln!(out, "{}: ={}", a1(row, col), f);
                }
            }
            "NN" => {
                for f in fields.iter().skip(1) {
                    if let Some(name) = f.strip_prefix('N') {
                        if name.eq_ignore_ascii_case("Auto_Open") {
                            auto_open = true;
                        } else if name.eq_ignore_ascii_case("Auto_Close") {
                            auto_close = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if cells == 0 {
        out.clear();
    }
    (out, auto_open, auto_close)
}

/// SLK 行按 `;` 切字段，跳过双引号内的分号（`""` 是引号转义）。
fn split_slk(line: &str) -> Vec<&str> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_q = false;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                if in_q && i + 1 < b.len() && b[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_q = !in_q;
                i += 1;
            }
            b';' if !in_q => {
                out.push(&line[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push(&line[start..]);
    out
}

/// OOXML 宏表（`xl/macrosheets/sheetN.xml`）：公式已经是**明文 XML**，不需要令牌解析。
/// 这里只做一件事：把 `<c r="A1"><f>EXEC("...")</f></c>` 还原成
/// `A1: =EXEC("...")`，并解开 XML 实体。返回的文本交给行为层/规则层。
pub fn xml_formula_source(xml: &[u8]) -> String {
    let text = String::from_utf8_lossy(xml);
    let mut out = String::new();
    let mut pos = 0usize;
    let mut cells = 0usize;
    while let Some(rel) = text[pos..].find("<c ") {
        let cell_start = pos + rel;
        let tag_end = match text[cell_start..].find('>') {
            Some(n) => cell_start + n,
            None => break,
        };
        let tag = &text[cell_start..tag_end];
        let cell_ref = tag
            .find("r=\"")
            .and_then(|i| {
                let start = cell_start + i + 3;
                text[start..].find('"').map(|n| &text[start..start + n])
            })
            .unwrap_or("");
        pos = tag_end + 1;
        let next_cell = text[pos..].find("<c ").map(|n| pos + n);
        let Some(f_rel) = text[pos..].find("<f") else {
            break;
        };
        let f_start = pos + f_rel;
        // 这个 <f> 必须属于当前 <c>：否则当前单元格只是缓存值，跳过它继续下一个。
        if let Some(next) = next_cell {
            if f_start > next {
                pos = next;
                continue;
            }
        }
        // `<f>` 可能带属性（t="..."、ref="..."）；跳过标签本身。
        let Some(gt_rel) = text[f_start..].find('>') else {
            break;
        };
        let f_tag_end = f_start + gt_rel;
        if text[f_start..=f_tag_end].trim_end().ends_with("/>") {
            pos = f_tag_end + 1;
            continue;
        }
        let Some(end_rel) = text[f_tag_end + 1..].find("</f>") else {
            break;
        };
        let raw = &text[f_tag_end + 1..f_tag_end + 1 + end_rel];
        let formula = unescape_xml(raw.trim());
        if !formula.is_empty() && cells < MAX_CELLS {
            cells += 1;
            if cell_ref.is_empty() {
                let _ = writeln!(out, "cell{}: ={}", cells, formula);
            } else {
                let _ = writeln!(out, "{}: ={}", cell_ref, formula);
            }
        }
        pos = f_tag_end + 1 + end_rel + 4;
    }
    if out.is_empty() {
        // 没有单元格结构（或格式不同）：退化成“所有 <f> 文本”，仍然不丢内容。
        let mut p = 0usize;
        let mut n = 0usize;
        while let Some(r) = text[p..].find("<f") {
            let s = p + r;
            let Some(g) = text[s..].find('>') else { break };
            let body = s + g + 1;
            let Some(e) = text[body..].find("</f>") else {
                break;
            };
            let f = unescape_xml(text[body..body + e].trim());
            if !f.is_empty() {
                n += 1;
                let _ = writeln!(out, "cell{}: ={f}", n);
            }
            p = body + e + 4;
        }
    }
    out
}

/// 从 `xl/workbook.xml` 里读 XLM 的自动触发面（`_xlnm.Auto_Open` / `_xlnm.Auto_Close`）。
/// 只看这**一条**定义名；不做完整 XML 解析（宏表本身的内容另走公式提取）。
pub fn xml_auto_triggers(workbook_xml: &[u8]) -> (bool, bool) {
    let s = String::from_utf8_lossy(workbook_xml);
    let open = s.contains("_xlnm.Auto_Open") || s.contains("name=\"Auto_Open\"");
    let close = s.contains("_xlnm.Auto_Close") || s.contains("name=\"Auto_Close\"");
    (open, close)
}

fn unescape_xml(s: &str) -> String {
    // 按**字节**取实体边界（`&...;` 是 ASCII），但普通字符必须原样保留 UTF-8 字节 ——
    // 逐字节 `as char` 会把中文/非拉丁字符串变成乱码，规则与证据都跟着错。
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != b'&' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let Some(end) = s[i..].find(';').map(|n| i + n) else {
            out.push(b'&');
            i += 1;
            continue;
        };
        let ent = &s[i + 1..end];
        let rep = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(c) = rep {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            i = end + 1;
        } else {
            out.push(b'&');
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 把一张宏表写成可读的“伪源码”，交给已有的内容通道（字面串/规则/行为层）。
pub fn sheet_source(sheet: &XlmSheet) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "XLM macro sheet \"{}\" hidden={} cells={}",
        sheet.name,
        sheet.hidden,
        sheet.cells.len()
    );
    for c in &sheet.cells {
        let _ = writeln!(s, "{}: ={}", a1(c.row, c.col), c.formula);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }

    fn rec(typ: u32, data: &[u8]) -> Vec<u8> {
        let mut out = varint(typ);
        out.extend_from_slice(&varint(data.len() as u32));
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn xlsb_formula_records_are_decoded_with_row_and_utf16_strings() {
        // BrtRowHdr row=1
        let mut stream = rec(0x0000, &1u32.to_le_bytes());
        // rgce: ptgStr("calc!") + ptgFuncVar(EXEC, 1)
        let mut rgce = vec![0x17, 5, 0];
        for u in "calc!".encode_utf16() {
            rgce.extend_from_slice(&u.to_le_bytes());
        }
        // ptgFuncVar 0x42 + cparams 1 + index 0x006E
        rgce.extend_from_slice(&[0x42, 1, 0x6E, 0x00]);
        // BrtFmlaBool: cell(8) + bBool(1) + grbit(2) + cce(4) + rgce + rgcb
        let mut rec_data = vec![0u8; 8];
        rec_data.push(0); // bBool
        rec_data.extend_from_slice(&[0, 0]); // grbitFlags
        rec_data.extend_from_slice(&(rgce.len() as u32).to_le_bytes());
        rec_data.extend_from_slice(&rgce);
        rec_data.extend_from_slice(&[0, 0]); // rgcb (ignored)
        stream.extend_from_slice(&rec(0x000A, &rec_data));

        let sheet = extract_xlsb_sheet(&stream, "Macro1");
        assert_eq!(sheet.cells.len(), 1, "{sheet:?}");
        let c = &sheet.cells[0];
        assert_eq!((c.row, c.col), (1, 0));
        assert_eq!(c.formula, "EXEC(\"calc!\")");
        assert_eq!(c.functions, vec!["EXEC"]);
        assert_eq!(c.strings, vec!["calc!"]);
        assert!(c.complete);
    }

    #[test]
    fn xlsb_formula_string_skips_the_cached_xlwidestring() {
        // BrtFmlaString = cell(8) + XLWideString(cch u4 + chars) + grbit(2) + cce + rgce
        let mut rgce = vec![0x17, 5, 0];
        for u in "calc!".encode_utf16() {
            rgce.extend_from_slice(&u.to_le_bytes());
        }
        rgce.extend_from_slice(&[0x42, 1, 0x6E, 0x00]);
        let mut rec_data = vec![0u8; 8];
        rec_data.extend_from_slice(&2u32.to_le_bytes()); // cached string cch=2
        rec_data.extend_from_slice(&[b'k', 0, b'!', 0]);
        rec_data.extend_from_slice(&[0, 0]); // grbitFlags
        rec_data.extend_from_slice(&(rgce.len() as u32).to_le_bytes());
        rec_data.extend_from_slice(&rgce);
        let stream = rec(0x0008, &rec_data);
        let sheet = extract_xlsb_sheet(&stream, "s");
        assert_eq!(sheet.cells.len(), 1, "{sheet:?}");
        assert_eq!(sheet.cells[0].formula, "EXEC(\"calc!\")");
        assert_eq!(sheet.cells[0].functions, vec!["EXEC"]);
    }

    #[test]
    fn slk_cells_and_auto_open_are_recovered() {
        let slk = b"ID;PWXL;N;E\nNN;NAuto_Open;ER1C1\n\
                    C;Y1;X1;EEXEC(\"cmd.exe /c calc.exe\")\n\
                    C;Y2;X1;EHALT()\n";
        let (src, open, close) = slk_source(slk);
        assert!(open && !close);
        assert!(src.contains("A1: =EXEC(\"cmd.exe /c calc.exe\")"), "{src}");
        assert!(src.contains("A2: =HALT()"), "{src}");
        // 引号内的分号不能被当字段分隔符
        let (src, _, _) = slk_source(b"ID;P\nC;Y1;X1;EEXEC(\"cmd /c a;b\")\n");
        assert!(src.contains("EXEC(\"cmd /c a;b\")"), "{src}");
        let sig = crate::behavior::analyze_xlm(&src, true, false);
        assert_eq!(crate::behavior::total(&sig), 350);
    }

    #[test]
    fn a_non_slk_file_is_not_parsed() {
        let (src, open, close) = slk_source(b"ID,not-slk\n");
        assert!(src.is_empty() && !open && !close);
        let (src, _, _) = slk_source(b"PK\x03\x04");
        assert!(src.is_empty());
    }

    #[test]
    fn xml_macrosheet_formulas_are_unescaped_and_attributed_to_cells() {
        let xml = br#"<xm:macrosheet><sheetData>
            <row r="1"><c r="A1" t="b"><f>ALERT(&quot;hi&quot;)</f><v>0</v></c></row>
            <row r="2"><c r="A2" t="b"><f>EXEC(&quot;cmd &amp; calc&quot;)</f><v>0</v></c></row>
            <row r="3"><c r="A3"><v>7</v></c></row>
        </sheetData></xm:macrosheet>"#;
        let src = xml_formula_source(xml);
        assert!(src.contains("A1: =ALERT(\"hi\")"), "{src}");
        assert!(src.contains("A2: =EXEC(\"cmd & calc\")"), "{src}");
        assert!(!src.contains("A3"), "没有公式的单元格不该出现：{src}");
        let (open, close) =
            xml_auto_triggers(br#"<definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName>"#);
        assert!(open && !close);
    }

    #[test]
    fn xlsb_auto_open_is_found_in_utf16_or_ascii() {
        let mut wb = b"junk".to_vec();
        for u in "Auto_Open".encode_utf16() {
            wb.extend_from_slice(&u.to_le_bytes());
        }
        let (open, close) = xlsb_auto_triggers(&wb);
        assert!(open && !close);
        assert_eq!(xlsb_auto_triggers(b"Auto_Close"), (false, true));
    }
}
