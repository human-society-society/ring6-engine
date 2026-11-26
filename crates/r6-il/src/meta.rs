//! 元数据根、流与表行的读取。
//!
//! 所有读取都是**带边界检查的 Option**：畸形/截断的元数据只会让解析失败并给出原因，
//! 不会读出越界字节再把它当成"事实"。这是 L5 与 L4 同一条纪律 —— 读不出来就停，
//! 不许用默认值把洞补平。

use crate::{tables, Error};

/// 解析好的元数据。只借用，不复制。
pub struct Metadata<'a> {
    pub runtime: String,
    pub tables: Tables<'a>,
    strings: &'a [u8],
    user_strings: &'a [u8],
    blobs: &'a [u8],
}

impl<'a> Metadata<'a> {
    /// `data` 是从 CLI 头 `MetaData.rva` 指向的偏移开始的切片，长度取 `MetaData.size`。
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < 0x18 || &data[0..4] != b"BSJB" {
            return Err(Error("元数据根签名不是 BSJB"));
        }
        let version_len = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
        let ver_start = 16usize;
        let ver_end = ver_start
            .checked_add(version_len)
            .filter(|e| *e + 4 <= data.len())
            .ok_or(Error("元数据版本串越界"))?;
        let runtime = String::from_utf8_lossy(&data[ver_start..ver_end])
            .trim_end_matches('\0')
            .to_string();
        let streams =
            u16::from_le_bytes(data[ver_end + 2..ver_end + 4].try_into().unwrap()) as usize;
        if streams == 0 || streams > 32 {
            return Err(Error("元数据流数量异常"));
        }

        let mut pos = ver_end + 4;
        let mut table_off = None;
        let mut table_size = 0usize;
        let mut strings = None;
        let mut user_strings = None;
        let mut blobs = None;
        for _ in 0..streams {
            if pos + 8 > data.len() {
                return Err(Error("流头越界"));
            }
            let off = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let name_start = pos + 8;
            let mut name_end = name_start;
            while name_end < data.len() && data[name_end] != 0 {
                name_end += 1;
            }
            if name_end >= data.len() {
                return Err(Error("流名未终止"));
            }
            let name = &data[name_start..name_end];
            let raw_len = name_end - name_start + 1;
            let padded = (raw_len + 3) & !3;
            pos = name_start + padded;
            let end = off.checked_add(size).filter(|e| *e <= data.len());
            let end = end.ok_or(Error("流范围越界"))?;
            let slice = &data[off..end];
            match name {
                b"#~" => {
                    table_off = Some(off);
                    table_size = size;
                }
                b"#-" => return Err(Error("#- 未压缩元数据表暂不支持")),
                b"#Strings" => strings = Some(slice),
                b"#US" => user_strings = Some(slice),
                b"#Blob" => blobs = Some(slice),
                _ => {}
            }
        }
        let table_off = table_off.ok_or(Error("缺少 #~ 流"))?;
        let tables = Tables::parse(&data[table_off..table_off + table_size])?;
        Ok(Self {
            runtime,
            tables,
            strings: strings.unwrap_or(&[]),
            user_strings: user_strings.unwrap_or(&[]),
            blobs: blobs.unwrap_or(&[]),
        })
    }

    /// `#Strings` 堆：NUL 结尾的 UTF-8。越界或非 UTF-8 返回 None，不猜。
    pub fn string(&self, idx: u32) -> Option<&'a str> {
        let start = idx as usize;
        if start == 0 || start >= self.strings.len() {
            return None;
        }
        let rest = &self.strings[start..];
        let end = rest.iter().position(|b| *b == 0)?;
        std::str::from_utf8(&rest[..end]).ok()
    }

    /// `#Blob` 堆：压缩长度前缀后的原始字节。越界返回 None。
    pub fn blob(&self, idx: u32) -> Option<&'a [u8]> {
        let mut p = idx as usize;
        let len = compressed(self.blobs, &mut p)? as usize;
        let start = p;
        let end = start.checked_add(len).filter(|e| *e <= self.blobs.len())?;
        Some(&self.blobs[start..end])
    }

    /// `#US` 堆：压缩长度（含 1 字节标志）+ UTF-16LE。返回去掉末尾标志位的字符串。
    pub fn user_string(&self, idx: u32) -> Option<String> {
        let mut p = idx as usize;
        let b0 = *self.user_strings.get(p)?;
        let (len, skip) = if b0 & 0x80 == 0 {
            (usize::from(b0), 1)
        } else if b0 & 0xC0 == 0x80 {
            (
                usize::from(b0 & 0x3F) << 8 | usize::from(*self.user_strings.get(p + 1)?),
                2,
            )
        } else if b0 & 0xE0 == 0xC0 {
            (
                usize::from(b0 & 0x1F) << 24
                    | usize::from(*self.user_strings.get(p + 1)?) << 16
                    | usize::from(*self.user_strings.get(p + 2)?) << 8
                    | usize::from(*self.user_strings.get(p + 3)?),
                4,
            )
        } else {
            return None;
        };
        p += skip;
        if len == 0 || p + len > self.user_strings.len() {
            return None;
        }
        let bytes = &self.user_strings[p..p + len - 1]; // 末尾 1 字节是标志位
        if bytes.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    // —— 名字解析 ——

    /// TypeDef 全名（Namespace.Name）。嵌套类型也按平名输出，不做 `+` 拼接。
    pub fn type_def_name(&self, row: u32) -> Option<String> {
        let ns = self.tables.field(MetaTables::TYPE_DEF, row, 2)?;
        let name = self.tables.field(MetaTables::TYPE_DEF, row, 1)?;
        Some(join_ns(
            self.string(ns).unwrap_or(""),
            self.string(name).unwrap_or(""),
        ))
    }

    /// TypeRef 全名与它所在的程序集（ResolutionScope = AssemblyRef 时）。
    pub fn type_ref_name(&self, row: u32) -> Option<(String, Option<String>)> {
        let ns_idx = self.tables.field(MetaTables::TYPE_REF, row, 2)?;
        let name_idx = self.tables.field(MetaTables::TYPE_REF, row, 1)?;
        let name = join_ns(
            self.string(ns_idx).unwrap_or(""),
            self.string(name_idx).unwrap_or(""),
        );
        let scope = self.tables.field(MetaTables::TYPE_REF, row, 0)?;
        let asm = tables::decode_coded(tables::Coded::ResolutionScope, scope).and_then(|(t, r)| {
            if t != tables::ASSEMBLY_REF {
                return None;
            }
            let idx = self.tables.field(tables::ASSEMBLY_REF, r, 6)?;
            self.string(idx).map(str::to_string)
        });
        Some((name, asm))
    }

    /// MemberRef：`[Asm]Type::Name`。Class 是 TypeSpec 时只写 `<TypeSpec>`。
    pub fn member_ref_name(&self, row: u32) -> Option<String> {
        let class = self.tables.field(tables::MEMBER_REF, row, 0)?;
        let name_idx = self.tables.field(tables::MEMBER_REF, row, 1)?;
        let name = self.string(name_idx)?;
        let owner = match tables::decode_coded(tables::Coded::MemberRefParent, class) {
            Some((t, r)) if t == tables::TYPE_REF => {
                let (n, asm) = self.type_ref_name(r)?;
                match asm {
                    Some(a) => format!("[{a}]{n}"),
                    None => n,
                }
            }
            Some((t, r)) if t == tables::TYPE_DEF => self.type_def_name(r)?,
            Some((t, r)) if t == tables::MODULE_REF => {
                let idx = self.tables.field(tables::MODULE_REF, r, 0)?;
                self.string(idx).unwrap_or("<ModuleRef>").to_string()
            }
            Some((t, _)) if t == tables::METHOD_DEF => "<MethodDef>".to_string(),
            _ => "<TypeSpec>".to_string(),
        };
        Some(format!("{owner}::{name}"))
    }

    /// MethodDef 的名字（不含类型）。
    pub fn method_def_name(&self, row: u32) -> Option<&'a str> {
        let idx = self.tables.field(tables::METHOD_DEF, row, 3)?;
        self.string(idx)
    }

    /// Assembly / AssemblyRef 的名字。
    pub fn assembly_name(&self) -> Option<String> {
        let row = 1;
        if self.tables.rows(tables::ASSEMBLY) == 0 {
            return None;
        }
        let idx = self.tables.field(tables::ASSEMBLY, row, 7)?;
        self.string(idx).map(str::to_string)
    }
}

/// 压缩整数（ECMA-335 II.23.2）。`*p` 前移，返回值。
pub fn compressed(data: &[u8], p: &mut usize) -> Option<u32> {
    let b0 = *data.get(*p)?;
    if b0 & 0x80 == 0 {
        *p += 1;
        Some(u32::from(b0))
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *data.get(*p + 1)?;
        *p += 2;
        Some((u32::from(b0 & 0x3F) << 8) | u32::from(b1))
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *data.get(*p + 1)?;
        let b2 = *data.get(*p + 2)?;
        let b3 = *data.get(*p + 3)?;
        *p += 4;
        Some(u32::from(b0 & 0x1F) << 24 | u32::from(b1) << 16 | u32::from(b2) << 8 | u32::from(b3))
    } else {
        None
    }
}

fn join_ns(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        ns.to_string()
    } else {
        format!("{ns}.{name}")
    }
}

/// 表行访问器。行号是 **1 基**（ECMA-335 的行号习惯）。
pub struct Tables<'a> {
    data: &'a [u8],
    rows: [u32; tables::TABLE_SLOTS],
    starts: [u32; tables::TABLE_SLOTS],
    widths: [u16; tables::TABLE_SLOTS],
    str4: bool,
    guid4: bool,
    blob4: bool,
}

// 给 MetaTables 一个短别名，避免每处都写 tables::。
use tables as MetaTables;

impl<'a> Tables<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < 24 {
            return Err(Error("#~ 头截断"));
        }
        let heap = data[6];
        let str4 = heap & 0x01 != 0;
        let guid4 = heap & 0x02 != 0;
        let blob4 = heap & 0x04 != 0;
        let valid = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let mut rows = [0u32; tables::TABLE_SLOTS];
        let mut pos = 24usize;
        for (t, slot) in rows.iter_mut().enumerate() {
            if valid & (1u64 << t) != 0 {
                if pos + 4 > data.len() {
                    return Err(Error("表行数越界"));
                }
                *slot = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
            }
        }
        let mut starts = [0u32; tables::TABLE_SLOTS];
        let mut widths = [0u16; tables::TABLE_SLOTS];
        let mut cursor = pos;
        for t in 0..tables::TABLE_SLOTS {
            if rows[t] == 0 {
                continue;
            }
            let w = tables::row_width(t, &rows, str4, guid4, blob4);
            if w == 0 {
                return Err(Error("未知表有行数，行宽无法计算"));
            }
            let span = (rows[t] as usize)
                .checked_mul(w)
                .filter(|s| cursor.checked_add(*s).is_some_and(|e| e <= data.len()))
                .ok_or(Error("表数据越界"))?;
            starts[t] = cursor as u32;
            widths[t] = w as u16;
            cursor += span;
        }
        Ok(Self {
            data,
            rows,
            starts,
            widths,
            str4,
            guid4,
            blob4,
        })
    }

    pub fn rows(&self, t: usize) -> u32 {
        self.rows[t]
    }

    pub fn row(&self, t: usize, row: u32) -> Option<&'a [u8]> {
        if row == 0 || row > self.rows[t] {
            return None;
        }
        let start = self.starts[t] as usize + (row as usize - 1) * usize::from(self.widths[t]);
        let end = start + usize::from(self.widths[t]);
        self.data.get(start..end)
    }

    /// 读第 `col` 列（0 基）的无符号值。列宽由 schema 决定。
    pub fn field(&self, t: usize, row: u32, col: usize) -> Option<u32> {
        let bytes = self.row(t, row)?;
        let off = tables::column_offset(t, col, &self.rows, self.str4, self.guid4, self.blob4)?;
        let w = self.column_width(t, col)?;
        match w {
            1 => bytes.get(off).copied().map(u32::from),
            2 => Some(u32::from(u16::from_le_bytes(
                bytes.get(off..off + 2)?.try_into().ok()?,
            ))),
            4 => Some(u32::from_le_bytes(
                bytes.get(off..off + 4)?.try_into().ok()?,
            )),
            _ => None,
        }
    }

    fn column_width(&self, t: usize, col: usize) -> Option<usize> {
        let c = *tables::schema(t).get(col)?;
        Some(match c {
            MetaTables::Col::U8 => 1,
            MetaTables::Col::U16 => 2,
            MetaTables::Col::U32 => 4,
            MetaTables::Col::Str => {
                if self.str4 {
                    4
                } else {
                    2
                }
            }
            MetaTables::Col::Guid => {
                if self.guid4 {
                    4
                } else {
                    2
                }
            }
            MetaTables::Col::Blob => {
                if self.blob4 {
                    4
                } else {
                    2
                }
            }
            MetaTables::Col::Tab(i) => {
                if self.rows[usize::from(i)] > 0xFFFF {
                    4
                } else {
                    2
                }
            }
            MetaTables::Col::Coded(c) => tables::coded_width(c, &self.rows),
        })
    }
}
