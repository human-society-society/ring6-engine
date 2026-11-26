// 表号常量按 ECMA-335 全量列出：既是 schema 的一部分，也是"读到这张表要叫什么"的通信格式。
// 有些常量只在 spec 里出现（`*_PTR` 系列），留着是为了行宽计算时能逐张表对上号。
#![allow(dead_code)]

//! ECMA-335 II.22 表结构。
//!
//! 这一层只做一件事：**算出每张表每一行有多宽**。听起来像样板代码，但它是整个 L5 的地基 ——
//! `#~` 里的表是紧挨着排的，任何一张表的行宽算错，后面所有表的行号就全部移位，
//! 于是"没有注册表"这种结论会变成编出来的。所以这里宁可把 45 张表全列出来，
//! 也不做"只解析用到的那几张"的优化。

/// 表号。0x00–0x2C 是 ECMA-335 定义的 45 张表；其余保留。
pub const MODULE: usize = 0x00;
pub const TYPE_REF: usize = 0x01;
pub const TYPE_DEF: usize = 0x02;
pub const FIELD_PTR: usize = 0x03;
pub const FIELD: usize = 0x04;
pub const METHOD_PTR: usize = 0x05;
pub const METHOD_DEF: usize = 0x06;
pub const PARAM_PTR: usize = 0x07;
pub const PARAM: usize = 0x08;
pub const INTERFACE_IMPL: usize = 0x09;
pub const MEMBER_REF: usize = 0x0A;
pub const CONSTANT: usize = 0x0B;
pub const CUSTOM_ATTRIBUTE: usize = 0x0C;
pub const FIELD_MARSHAL: usize = 0x0D;
pub const DECL_SECURITY: usize = 0x0E;
pub const CLASS_LAYOUT: usize = 0x0F;
pub const FIELD_LAYOUT: usize = 0x10;
pub const STANDALONE_SIG: usize = 0x11;
pub const EVENT_MAP: usize = 0x12;
pub const EVENT_PTR: usize = 0x13;
pub const EVENT: usize = 0x14;
pub const PROPERTY_MAP: usize = 0x15;
pub const PROPERTY_PTR: usize = 0x16;
pub const PROPERTY: usize = 0x17;
pub const METHOD_SEMANTICS: usize = 0x18;
pub const METHOD_IMPL: usize = 0x19;
pub const MODULE_REF: usize = 0x1A;
pub const TYPE_SPEC: usize = 0x1B;
pub const IMPL_MAP: usize = 0x1C;
pub const FIELD_RVA: usize = 0x1D;
pub const ENC_LOG: usize = 0x1E;
pub const ENC_MAP: usize = 0x1F;
pub const ASSEMBLY: usize = 0x20;
pub const ASSEMBLY_PROCESSOR: usize = 0x21;
pub const ASSEMBLY_OS: usize = 0x22;
pub const ASSEMBLY_REF: usize = 0x23;
pub const ASSEMBLY_REF_PROCESSOR: usize = 0x24;
pub const ASSEMBLY_REF_OS: usize = 0x25;
pub const FILE: usize = 0x26;
pub const EXPORTED_TYPE: usize = 0x27;
pub const MANIFEST_RESOURCE: usize = 0x28;
pub const NESTED_CLASS: usize = 0x29;
pub const GENERIC_PARAM: usize = 0x2A;
pub const METHOD_SPEC: usize = 0x2B;
pub const GENERIC_PARAM_CONSTRAINT: usize = 0x2C;

/// 表总数上限（`#~` 的 Valid 位图是 u64）。
pub const TABLE_SLOTS: usize = 64;

/// 编码索引（coded index）：值是 `(row << tag_bits) | tag`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coded {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

impl Coded {
    /// tag 占几位 —— 决定 2 字节还是 4 字节编码。
    pub const fn bits(self) -> u32 {
        match self {
            Coded::TypeDefOrRef | Coded::HasConstant | Coded::HasDeclSecurity => 2,
            Coded::HasCustomAttribute => 5,
            Coded::HasFieldMarshal
            | Coded::HasSemantics
            | Coded::MethodDefOrRef
            | Coded::MemberForwarded
            | Coded::ResolutionScope
            | Coded::TypeOrMethodDef => 1,
            Coded::MemberRefParent | Coded::Implementation | Coded::CustomAttributeType => 3,
        }
    }

    /// 这一列可能指向哪些表（用于算最大行号）。`None` = 该 tag 位保留不用。
    pub const fn targets(self) -> &'static [Option<usize>] {
        match self {
            Coded::TypeDefOrRef => &[Some(TYPE_DEF), Some(TYPE_REF), Some(TYPE_SPEC)],
            Coded::HasConstant => &[Some(FIELD), Some(PARAM), Some(PROPERTY)],
            Coded::HasCustomAttribute => &[
                Some(METHOD_DEF),
                Some(FIELD),
                Some(TYPE_REF),
                Some(TYPE_DEF),
                Some(PARAM),
                Some(INTERFACE_IMPL),
                Some(MEMBER_REF),
                Some(MODULE),
                Some(DECL_SECURITY),
                Some(PROPERTY),
                Some(EVENT),
                Some(STANDALONE_SIG),
                Some(MODULE_REF),
                Some(TYPE_SPEC),
                Some(ASSEMBLY),
                Some(ASSEMBLY_REF),
                Some(FILE),
                Some(EXPORTED_TYPE),
                Some(MANIFEST_RESOURCE),
                Some(GENERIC_PARAM),
                Some(GENERIC_PARAM_CONSTRAINT),
                Some(METHOD_SPEC),
            ],
            Coded::HasFieldMarshal => &[Some(FIELD), Some(PARAM)],
            Coded::HasDeclSecurity => &[Some(TYPE_DEF), Some(METHOD_DEF), Some(ASSEMBLY)],
            Coded::MemberRefParent => &[
                Some(TYPE_DEF),
                Some(TYPE_REF),
                Some(MODULE_REF),
                Some(METHOD_DEF),
                Some(TYPE_SPEC),
            ],
            Coded::HasSemantics => &[Some(EVENT), Some(PROPERTY)],
            Coded::MethodDefOrRef => &[Some(METHOD_DEF), Some(MEMBER_REF)],
            Coded::MemberForwarded => &[Some(FIELD), Some(METHOD_DEF)],
            Coded::Implementation => &[Some(FILE), Some(ASSEMBLY_REF), Some(EXPORTED_TYPE)],
            Coded::CustomAttributeType => &[None, None, Some(METHOD_DEF), Some(MEMBER_REF), None],
            Coded::ResolutionScope => &[
                Some(MODULE),
                Some(MODULE_REF),
                Some(ASSEMBLY_REF),
                Some(TYPE_REF),
            ],
            Coded::TypeOrMethodDef => &[Some(TYPE_DEF), Some(METHOD_DEF)],
        }
    }
}

/// 列类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Col {
    U8,
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Tab(u8),
    Coded(Coded),
}

use Col::{Blob, Coded as C, Guid, Str, Tab, U16, U32, U8};

/// 45 张表的列定义。顺序即行内顺序，**不可调换**。
pub fn schema(t: usize) -> &'static [Col] {
    match t {
        0x00 => &[U16, Str, Guid, Guid, Guid],
        0x01 => &[C(Coded::ResolutionScope), Str, Str],
        0x02 => &[
            U32,
            Str,
            Str,
            C(Coded::TypeDefOrRef),
            Tab(FIELD as u8),
            Tab(METHOD_DEF as u8),
        ],
        0x03 => &[Tab(FIELD as u8)],
        0x04 => &[U16, Str, Blob],
        0x05 => &[Tab(METHOD_DEF as u8)],
        0x06 => &[U32, U16, U16, Str, Blob, Tab(PARAM as u8)],
        0x07 => &[Tab(PARAM as u8)],
        0x08 => &[U16, U16, Str],
        0x09 => &[Tab(TYPE_DEF as u8), C(Coded::TypeDefOrRef)],
        0x0A => &[C(Coded::MemberRefParent), Str, Blob],
        0x0B => &[U8, U8, C(Coded::HasConstant), Blob],
        0x0C => &[
            C(Coded::HasCustomAttribute),
            C(Coded::CustomAttributeType),
            Blob,
        ],
        0x0D => &[C(Coded::HasFieldMarshal), Blob],
        0x0E => &[U16, C(Coded::HasDeclSecurity), Blob],
        0x0F => &[U16, U32, Tab(TYPE_DEF as u8)],
        0x10 => &[U32, Tab(FIELD as u8)],
        0x11 => &[Blob],
        0x12 => &[Tab(TYPE_DEF as u8), Tab(EVENT as u8)],
        0x13 => &[Tab(EVENT as u8)],
        0x14 => &[U16, Str, C(Coded::TypeDefOrRef)],
        0x15 => &[Tab(TYPE_DEF as u8), Tab(PROPERTY as u8)],
        0x16 => &[Tab(PROPERTY as u8)],
        0x17 => &[U16, Str, Blob],
        0x18 => &[U16, Tab(METHOD_DEF as u8), C(Coded::HasSemantics)],
        0x19 => &[
            Tab(TYPE_DEF as u8),
            C(Coded::MethodDefOrRef),
            C(Coded::MethodDefOrRef),
        ],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[U16, C(Coded::MemberForwarded), Str, Tab(MODULE_REF as u8)],
        0x1D => &[U32, Tab(FIELD as u8)],
        0x1E => &[U32, U32],
        0x1F => &[U32],
        0x20 => &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
        0x21 => &[U32],
        0x22 => &[U32, U32, U32],
        0x23 => &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        0x24 => &[U32, Tab(ASSEMBLY_REF as u8)],
        0x25 => &[U32, U32, U32, Tab(ASSEMBLY_REF as u8)],
        0x26 => &[U32, Str, Blob],
        0x27 => &[U32, U32, Str, Str, C(Coded::Implementation)],
        0x28 => &[U32, U32, Str, C(Coded::Implementation)],
        0x29 => &[Tab(TYPE_DEF as u8), Tab(TYPE_DEF as u8)],
        0x2A => &[U16, U16, C(Coded::TypeOrMethodDef), Str],
        0x2B => &[C(Coded::MethodDefOrRef), Blob],
        0x2C => &[Tab(GENERIC_PARAM as u8), C(Coded::TypeDefOrRef)],
        _ => &[],
    }
}

/// 一张表的行宽（字节）。
pub fn row_width(
    t: usize,
    rows: &[u32; TABLE_SLOTS],
    str4: bool,
    guid4: bool,
    blob4: bool,
) -> usize {
    let mut w = 0usize;
    for c in schema(t) {
        w += match *c {
            U8 => 1,
            U16 => 2,
            U32 => 4,
            Str => {
                if str4 {
                    4
                } else {
                    2
                }
            }
            Guid => {
                if guid4 {
                    4
                } else {
                    2
                }
            }
            Blob => {
                if blob4 {
                    4
                } else {
                    2
                }
            }
            Tab(i) => {
                if rows[usize::from(i)] > 0xFFFF {
                    4
                } else {
                    2
                }
            }
            C(c) => {
                if coded_width(c, rows) == 4 {
                    4
                } else {
                    2
                }
            }
        };
    }
    w
}

/// 编码索引宽度：`max(目标表行数) < 1 << (16 - tag_bits)` 时 2 字节。
pub fn coded_width(c: Coded, rows: &[u32; TABLE_SLOTS]) -> usize {
    let mut max = 0u32;
    for t in c.targets().iter().flatten() {
        max = max.max(rows[*t]);
    }
    if u64::from(max) < (1u64 << (16 - c.bits())) {
        2
    } else {
        4
    }
}

/// 列在行内的字节偏移。
pub fn column_offset(
    t: usize,
    col: usize,
    rows: &[u32; TABLE_SLOTS],
    str4: bool,
    guid4: bool,
    blob4: bool,
) -> Option<usize> {
    let sch = schema(t);
    if col >= sch.len() {
        return None;
    }
    let mut off = 0usize;
    for c in &sch[..col] {
        off += match *c {
            U8 => 1,
            U16 => 2,
            U32 => 4,
            Str => {
                if str4 {
                    4
                } else {
                    2
                }
            }
            Guid => {
                if guid4 {
                    4
                } else {
                    2
                }
            }
            Blob => {
                if blob4 {
                    4
                } else {
                    2
                }
            }
            Tab(i) => {
                if rows[usize::from(i)] > 0xFFFF {
                    4
                } else {
                    2
                }
            }
            C(c) => coded_width(c, rows),
        }
    }
    Some(off)
}

/// 解码编码索引：返回 `(table, row_1based)`；保留 tag 返回 `None`。
pub fn decode_coded(c: Coded, value: u32) -> Option<(usize, u32)> {
    let tag = (value & ((1 << c.bits()) - 1)) as usize;
    let row = value >> c.bits();
    let t = *c.targets().get(tag)?;
    t.map(|t| (t, row))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_match_known_small_table() {
        let mut rows = [0u32; TABLE_SLOTS];
        rows[METHOD_DEF] = 10;
        // MethodDef: RVA(4) + ImplFlags(2) + Flags(2) + Name(2) + Signature(2) + ParamList(2) = 14
        assert_eq!(row_width(METHOD_DEF, &rows, false, false, false), 14);
        // TypeDef: Flags(4)+Name(2)+Namespace(2)+Extends(2)+FieldList(2)+MethodList(2)
        rows[TYPE_DEF] = 3;
        assert_eq!(row_width(TYPE_DEF, &rows, false, false, false), 14);
    }

    #[test]
    fn coded_index_switches_at_16_bits() {
        let mut rows = [0u32; TABLE_SLOTS];
        rows[METHOD_DEF] = 0x7FFF;
        rows[MEMBER_REF] = 0x7FFF;
        // MethodDefOrRef：1 tag bit ⇒ 阈值 2^15 = 32768
        assert_eq!(coded_width(Coded::MethodDefOrRef, &rows), 2);
        rows[MEMBER_REF] = 0x8000;
        assert_eq!(coded_width(Coded::MethodDefOrRef, &rows), 4);
    }

    #[test]
    fn decode_coded_roundtrip() {
        // TypeDefOrRef tag=1（TypeRef），row=7
        assert_eq!(
            decode_coded(Coded::TypeDefOrRef, (7 << 2) | 1),
            Some((TYPE_REF, 7))
        );
        // CustomAttributeType：tag 2 = MethodDef
        assert_eq!(
            decode_coded(Coded::CustomAttributeType, (3 << 3) | 2),
            Some((METHOD_DEF, 3))
        );
    }
}
