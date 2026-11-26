//! PPT（PowerPoint 97-2003）里的 VBA 工程（M6-3）。
//!
//! 与 Word/Excel 的区别：`.ppt` **不把 VBA 工程当 CFB 里的存储**，而是把它当**一条记录**
//! 塞进 `PowerPoint Document` 流里：
//!
//! ```text
//! 记录头：version_instance u16（低 4 位版本、高 12 位实例号）| recType u16 | recLen u32
//! ExOleObjStg（0x1011）：
//!   instance == 0 → 未压缩：载荷就是内嵌的 CFB（一个完整 vbaProject.bin）
//!   instance == 1 → 压缩：  载荷 = 解压后长度 u32 + **zlib** 数据
//! ```
//!
//! 所以这一层要做两件事：**按记录头找 0x1011**、**解开 zlib**（`r6-inflate` 解 deflate 主体，
//! 这里跳过 2 字节 zlib 头；尾部 4 字节 adler32 不校验 —— DEFLATE 自己就会在损坏时报错，
//! 而校验和只多一层，不改变判定）。
//!
//! 定位方式与 oletools 一致：**在整条流里搜索记录签名**，而不是逐层解析记录树 ——
//! 记录可以埋在任意层容器里（PPT 的容器记录没有统一长度规则），搜签名对"找载荷"这件事
//! 更直接；代价是可能误命中（用 `recLen` 的边界检查与后续 CFB 解析来兜底）。
//!
//! 真实样本：oletools 的 `sample_with_vba.ppt`（见 §8.1m 的实测）。

use crate::VbaError;

/// 单条内嵌对象的解压上限（与 `decompress` 的上限同源思路：敌意文件不能靠一条记录撑爆内存）。
pub const MAX_OBJECT: usize = 256 * 1024 * 1024;

const REC_TYPE_EX_OLE_OBJ_STG: u16 = 0x1011;

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// 解开一个 zlib 流（2 字节头 + deflate 主体 + 4 字节 adler32）。
///
/// 头两字节要过基本检查（CM=8、窗口 ≤ 32K、FCHECK 整除 31）—— 这些是**格式约束**，
/// 不是可选项：一个"看起来能解"的错位头会让 deflate 解出一堆看似合理的垃圾。
pub fn zlib_inflate(
    data: &[u8],
    max_output: usize,
    expected: Option<usize>,
) -> Result<Vec<u8>, VbaError> {
    if data.len() < 6 {
        return Err(VbaError::Truncated {
            what: "zlib 流",
            at: data.len(),
        });
    }
    let cmf = data[0];
    let flg = data[1];
    let cm = cmf & 0x0F;
    if cm != 8 {
        return Err(VbaError::BadZlibHeader { cmf, flg });
    }
    if !((cmf as u16) << 8 | flg as u16).is_multiple_of(31) {
        return Err(VbaError::BadZlibHeader { cmf, flg });
    }
    // **真实 PowerPoint 的流尾不规范**：oletools 的样本里 zlib.decompressobj 报 eof=False，
    // 但解出的字节数正好等于记录头声明的长度（10240/10240）。所以规则是：
    // **只接受"达到声明长度"的输出**，半截一律失败（半截 CFB 会变成下游的垃圾输入）。
    let mut out = Vec::new();
    match r6_inflate::inflate_into(&data[2..], &mut out, max_output) {
        Ok(_) => Ok(out),
        Err(e) => match expected {
            Some(n) if out.len() == n => Ok(out),
            _ => Err(VbaError::Inflate(e.to_string())),
        },
    }
}

/// 从 `PowerPoint Document` 流里取出所有内嵌存储（解压后的 CFB 字节）。
///
/// 返回的每一项要么是 CFB 字节，要么是错误（记录越界/zlib 失败）——
/// **调用方逐条记账**：一条坏记录不该让整份文档变成不可判。
pub fn extract_objects(stream: &[u8]) -> Vec<Result<Vec<u8>, VbaError>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= stream.len() {
        let Some(vi) = u16le(stream, i) else { break };
        let Some(rt) = u16le(stream, i + 2) else {
            break;
        };
        if rt != REC_TYPE_EX_OLE_OBJ_STG {
            i += 1;
            continue;
        }
        let Some(len) = u32le(stream, i + 4) else {
            break;
        };
        let len = len as usize;
        let payload_at = i + 8;
        let Some(end) = payload_at.checked_add(len) else {
            out.push(Err(VbaError::Truncated {
                what: "PPT 记录载荷",
                at: i,
            }));
            i += 8;
            continue;
        };
        if end > stream.len() {
            out.push(Err(VbaError::Truncated {
                what: "PPT 记录载荷",
                at: i,
            }));
            i += 8;
            continue;
        }
        let payload = &stream[payload_at..end];
        let instance = vi >> 4;
        let version = vi & 0x0F;
        if version != 0 {
            out.push(Err(VbaError::BadPptRecord {
                at: i,
                why: "ver != 0（不是原子记录）",
            }));
            i += 8;
            continue;
        }
        if instance == 0 {
            // 未压缩：载荷就是内嵌 CFB
            out.push(Ok(payload.to_vec()));
        } else if instance == 1 {
            // 压缩：`解压后长度 u32` + zlib
            if payload.len() < 4 {
                out.push(Err(VbaError::Truncated {
                    what: "压缩记录头",
                    at: payload_at,
                }));
                i = end;
                continue;
            }
            let expected = u32le(payload, 0).unwrap_or(0) as usize;
            match zlib_inflate(&payload[4..], MAX_OBJECT, Some(expected)) {
                Ok(v) if expected == 0 || v.len() == expected => out.push(Ok(v)),
                // 长度不符：**不把可疑字节喂给下游**，只记账
                Ok(v) => out.push(Err(VbaError::PptSizeMismatch {
                    declared: expected,
                    got: v.len(),
                })),
                Err(e) => out.push(Err(e)),
            }
            i = end;
            continue;
        } else {
            out.push(Err(VbaError::BadPptRecord {
                at: i,
                why: "instance 不是 0/1（不是外部对象存储）",
            }));
        }
        i = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用 deflate 的**存储块**造一个 zlib 流（不解压器自带压缩器：这里只需要合规的字节）。
    /// 结构与真实 zlib 一致：`78 01` + stored 块 + adler32（解压器不校验 adler）。
    fn zlib_store(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        let mut rest = payload;
        loop {
            let take = rest.len().min(65535);
            let last = take == rest.len();
            out.push(if last { 0x01 } else { 0x00 });
            out.extend_from_slice(&(take as u16).to_le_bytes());
            out.extend_from_slice(&(!(take as u16)).to_le_bytes());
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if last {
                break;
            }
        }
        // adler32（解压器不校验，但写成合规的值）
        let (mut a, mut b) = (1u32, 0u32);
        for x in payload {
            a = (a + *x as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16) | a).to_be_bytes());
        out
    }

    /// 造一条压缩记录：记录头 + 解压长度 + zlib 数据。
    fn make_compressed(payload: &[u8]) -> Vec<u8> {
        let z = zlib_store(payload);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0010u16.to_le_bytes()); // ver=0, instance=1
        out.extend_from_slice(&REC_TYPE_EX_OLE_OBJ_STG.to_le_bytes());
        out.extend_from_slice(&((z.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&z);
        out
    }

    #[test]
    fn a_compressed_record_round_trips() {
        let payload = b"CFB-bytes-here".repeat(20);
        let rec = make_compressed(&payload);
        let got = extract_objects(&rec);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref().unwrap(), &payload);
    }

    #[test]
    fn an_uncompressed_record_is_the_cfb_as_is() {
        let payload = b"raw-cfb".to_vec();
        let mut rec = Vec::new();
        rec.extend_from_slice(&0x0000u16.to_le_bytes());
        rec.extend_from_slice(&REC_TYPE_EX_OLE_OBJ_STG.to_le_bytes());
        rec.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        rec.extend_from_slice(&payload);
        let got = extract_objects(&rec);
        assert_eq!(got[0].as_ref().unwrap(), &payload);
    }

    #[test]
    fn a_record_pointing_past_the_stream_is_an_accounted_error() {
        let mut rec = Vec::new();
        rec.extend_from_slice(&0x0010u16.to_le_bytes());
        rec.extend_from_slice(&REC_TYPE_EX_OLE_OBJ_STG.to_le_bytes());
        rec.extend_from_slice(&9999u32.to_le_bytes());
        let got = extract_objects(&rec);
        assert_eq!(got.len(), 1);
        assert!(got[0].is_err());
    }

    #[test]
    fn a_bad_zlib_header_is_rejected() {
        assert!(matches!(
            zlib_inflate(&[0x00, 0x00, 1, 2, 3, 4], 1024, None).unwrap_err(),
            VbaError::BadZlibHeader { .. }
        ));
    }
}
