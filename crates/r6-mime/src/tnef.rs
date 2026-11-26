//! TNEF / winmail.dat 解码（P1-3）：把 Outlook 专有附件封装里的内嵌附件解出来。
//!
//! 二进制格式（MS-TNEF）：
//!   header = signature u32 LE (0x223E9F78) + key u16 LE
//!   object = level u8 + name u16 LE + type u16 LE + size u32 LE + payload[size] + checksum u16 LE
//!            对象总长 = 11 + size；checksum = sum(payload) & 0xffff（仅记账，不拒绝）
//!   附件相关属性：
//!   - ATTATTACHRENDDATA 0x9002：开一个新附件槽
//!   - ATTATTACHTITLE    0x8010：附件文件名（NUL 结尾 ASCII）
//!   - ATTATTACHDATA     0x800F：附件裸字节
//!
//! 纪律：所有 size 都校验不越界、offset 单调前进（防恶意 size 造成 OOB/死循环）；
//! 上限是错误/记账不是 OOM；只做"附件字节提取"这一可对账子集，不做 MAPI/RTF 语义。

use super::{is_traversal, sanitize_name, EmailPart, MAX_DECODED};

/// TNEF signature 字节序：0x223E9F78 在小端机器上是 78 9f 3e 22。
const TNEF_SIG: [u8; 4] = [0x78, 0x9F, 0x3E, 0x22];
/// 最多解多少个内嵌附件（防附件数爆炸）。
const MAX_TNEF_ATTACHMENTS: usize = 256;

const LVL_ATTACHMENT: u8 = 0x02;
const ATT_TITLE: u16 = 0x8010;
const ATT_DATA: u16 = 0x800F;
const ATT_RENDDATA: u16 = 0x9002;

/// 这份数据看起来是不是 TNEF（只看 signature）。
pub fn is_tnef(data: &[u8]) -> bool {
    data.len() >= 6 && data[..4] == TNEF_SIG
}

struct Slot {
    name: Option<String>,
    data: Option<Vec<u8>>,
}

/// 解码结果：`(附件列表, notes, truncated)`。
pub fn decode_tnef(data: &[u8]) -> (Vec<EmailPart>, Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut parts = Vec::new();
    let mut truncated = false;
    if !is_tnef(data) {
        notes.push("TNEF signature 不匹配".into());
        return (parts, notes, false);
    }
    let mut slots: Vec<Slot> = Vec::new();
    let mut total = 0usize;
    let mut off = 6usize; // 跳过 signature(4) + key(2)
    // 对象最小长度 = 11（header 9 + checksum 2）
    while off + 11 <= data.len() {
        let level = data[off];
        let name = u16::from_le_bytes([data[off + 1], data[off + 2]]);
        let size = u32::from_le_bytes([
            data[off + 5],
            data[off + 6],
            data[off + 7],
            data[off + 8],
        ]) as usize;
        let obj_total = 11usize.saturating_add(size);
        if size > MAX_DECODED || off.saturating_add(obj_total) > data.len() {
            notes.push(format!("TNEF 对象 size={size} 越界，停止解析"));
            truncated = true;
            break;
        }
        let payload = &data[off + 9..off + 9 + size];
        // checksum 记账（坏 checksum 只记 note，不拒绝整个文件）
        let want = u16::from_le_bytes([data[off + 9 + size], data[off + 10 + size]]);
        let got = payload.iter().fold(0u32, |a, &b| a + b as u32) & 0xFFFF;
        if got != want as u32 && notes.len() < 16 {
            notes.push("TNEF 对象 checksum 不符（按字节继续）".into());
        }

        if name == ATT_RENDDATA {
            if slots.len() < MAX_TNEF_ATTACHMENTS {
                slots.push(Slot {
                    name: None,
                    data: None,
                });
            } else {
                truncated = true;
            }
        } else if level == LVL_ATTACHMENT || name == ATT_TITLE || name == ATT_DATA {
            if slots.is_empty() {
                // 没有 RENDDATA 的畸形 TNEF：宽容地开一个槽
                slots.push(Slot {
                    name: None,
                    data: None,
                });
            }
            let cur = slots.last_mut().expect("槽存在");
            if name == ATT_TITLE {
                let raw = payload.split(|&b| b == 0).next().unwrap_or(payload);
                let n = String::from_utf8_lossy(raw).into_owned();
                if !n.is_empty() {
                    cur.name = Some(n);
                }
            } else if name == ATT_DATA {
                if total.saturating_add(payload.len()) > super::MAX_TOTAL {
                    notes.push("TNEF 附件总字节超限，后面的附件没看".into());
                    truncated = true;
                    break;
                }
                total += payload.len();
                cur.data = Some(payload.to_vec());
            }
        }
        off += obj_total;
    }
    if off < data.len() {
        notes.push(format!("TNEF 尾部 {} 字节未解析（残片）", data.len() - off));
        truncated = true;
    }
    for (i, slot) in slots.into_iter().enumerate() {
        let Some(d) = slot.data else { continue };
        let raw_name = slot.name.unwrap_or_else(|| format!("tnef-{}", i + 1));
        let traversal = is_traversal(&raw_name);
        parts.push(EmailPart {
            name: sanitize_name(&raw_name),
            content_type: "application/octet-stream".into(),
            data: d,
            attachment: true,
            path_traversal: traversal,
            depth: 0,
        });
    }
    notes.push(format!(
        "TNEF：解出 {} 个内嵌附件，截断={}",
        parts.len(),
        truncated
    ));
    (parts, notes, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tnef_sig_and_bad_input() {
        assert!(is_tnef(&[0x78, 0x9F, 0x3E, 0x22, 0, 0]));
        assert!(!is_tnef(&[0x78, 0x9F, 0x3E, 0x23, 0, 0]));
        let (p, n, _) = decode_tnef(b"not tnef");
        assert!(p.is_empty());
        assert!(n.iter().any(|x| x.contains("signature")));
    }
}
