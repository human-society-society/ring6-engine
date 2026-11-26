//! tar 容器（POSIX ustar + GNU 扩展）。
//!
//! tar 不压缩，只做**分块封装**：512 字节头 + 数据（补齐到 512）。所以它是所有壳里
//! 实现成本最低的一个，却同样是 2/43 —— 因为引擎从来没打开过它。
//!
//! 支持的扩展：
//! - `L`（GNU long name）：下一个成员的真名在数据块里
//! - `x` / `X`（pax extended header）：`path=` 覆盖成员名
//! - `K`（GNU long link name）：跳过，不改判
//! - 目录（`5`）、链接（`1`/`2`）、设备（`3`/`4`）、FIFO（`6`）不产生成员
//!
//! 不认识的头一律记账，不当成"空包"。

use crate::{ArchiveError, Member, Unpacked};

const BLOCK: usize = 512;
/// 一个 tar 里最多展开多少个成员（防线，不是规格）。
const MAX_MEMBERS: usize = 4096;

/// 解析 tar 的数字字段：八进制 ASCII，或 GNU 的 base-256（首字节最高位置位）。
fn number(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = 0;
        for (i, b) in field.iter().enumerate() {
            let b = if i == 0 { b & 0x7f } else { *b };
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    let s = std::str::from_utf8(field).ok()?;
    let t = s.trim_matches(|c: char| c == '\0' || c == ' ').trim();
    if t.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(t, 8).ok()
}

/// ustar 头校验和：`chksum` 字段本身按 8 个空格参与求和。
fn checksum_ok(block: &[u8]) -> bool {
    let Some(declared) = number(&block[148..156]) else {
        return false;
    };
    let mut sum: u64 = 0;
    for (i, b) in block.iter().enumerate() {
        sum += if (148..156).contains(&i) { 0x20 } else { *b as u64 };
    }
    // 有些老 tar 把 chksum 写成有符号累加和，两种都认。
    let mut signed: i64 = 0;
    for (i, b) in block.iter().enumerate() {
        signed += if (148..156).contains(&i) {
            0x20
        } else {
            *b as i8 as i64
        };
    }
    declared == sum || declared as i64 == signed
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// pax 扩展头：形如 `<len> key=value\n` 的重复记录。
fn pax_path(payload: &[u8]) -> Option<String> {
    let mut at = 0usize;
    let mut path = None;
    while at < payload.len() {
        let space = payload[at..].iter().position(|b| *b == b' ')? + at;
        let len: usize = std::str::from_utf8(&payload[at..space]).ok()?.trim().parse().ok()?;
        if len == 0 || at + len > payload.len() {
            break;
        }
        let rec = &payload[space + 1..at + len];
        // 去掉结尾换行
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|b| *b == b'=') {
            let key = &rec[..eq];
            let val = &rec[eq + 1..];
            if key == b"path" {
                path = Some(String::from_utf8_lossy(val).into_owned());
            }
        }
        at += len;
    }
    path
}

/// 解 tar。`limit` 是全部成员累计输出上限。
pub fn untar(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    let mut out = Unpacked::default();
    let mut at = 0usize;
    let mut budget = limit;
    // GNU long name / pax path 只为"下一个成员"服务
    let mut pending_name: Option<String> = None;
    let mut zero_blocks = 0usize;

    while at + BLOCK <= data.len() {
        let block = &data[at..at + BLOCK];
        if block.iter().all(|b| *b == 0) {
            zero_blocks += 1;
            at += BLOCK;
            // 规范是连续两个全零块结束；很多样本只写一个，见到一个就够了。
            if zero_blocks >= 1 {
                break;
            }
            continue;
        }
        zero_blocks = 0;

        if !checksum_ok(block) {
            out.note(format!(
                "偏移 {at} 的块校验和不符：不是合法 tar 头，其后内容未展开"
            ));
            break;
        }

        let name = cstr(&block[0..100]);
        let prefix = cstr(&block[345..500]);
        let size = number(&block[124..136]).unwrap_or(0) as usize;
        let typeflag = block[156];
        let data_at = at + BLOCK;
        let data_end = data_at.saturating_add(size);
        if data_end > data.len() {
            out.note(format!(
                "成员 {name} 声明 {size} 字节，实际只剩 {} 字节：按截断处理",
                data.len().saturating_sub(data_at)
            ));
        }
        let body = data.get(data_at..data_end.min(data.len())).unwrap_or(&[]);

        match typeflag {
            b'L' => {
                let n = cstr(body);
                if !n.is_empty() {
                    pending_name = Some(n);
                }
            }
            b'x' | b'X' => {
                if let Some(p) = pax_path(body) {
                    pending_name = Some(p);
                }
            }
            b'K' => { /* GNU long link name：不改判，跳过 */ }
            b'0' | 0 | b'7' => {
                if out.members.len() >= MAX_MEMBERS {
                    out.note(format!("成员超过 {MAX_MEMBERS} 个，其余未展开"));
                    break;
                }
                if budget == 0 {
                    out.note(format!("展开字节预算 {limit} 用尽，其余成员未展开"));
                    break;
                }
                let shown = body.len().min(budget);
                if shown < body.len() {
                    out.note(format!(
                        "成员 {name} 只展开前 {shown} 字节（预算 {limit}）"
                    ));
                }
                let full = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                let real = pending_name.take().unwrap_or(full);
                budget = budget.saturating_sub(shown);
                out.members.push(Member {
                    name: real,
                    data: body[..shown].to_vec(),
                    encrypted: false,
                });
            }
            b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => {
                // 目录、链接、设备不产出成员：它们没有"内容"可扫。
                pending_name = None;
            }
            other => {
                out.note(format!(
                    "成员 {name} 的 typeflag 是 {:#04x}，不属于任何已知形态：跳过",
                    other
                ));
                pending_name = None;
            }
        }

        // 数据区补齐到 512
        let padded = size.div_ceil(BLOCK) * BLOCK;
        at = data_at.saturating_add(padded);
        if size == 0 {
            at = data_at;
        }
    }

    if out.members.is_empty() && out.notes.is_empty() {
        return Err(ArchiveError::Corrupt("tar 头链走完没有成员也没有记账"));
    }
    Ok(out)
}
