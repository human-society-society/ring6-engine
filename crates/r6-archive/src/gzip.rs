//! gzip 容器（RFC 1952 / RFC 1951）。
//!
//! ## 为什么单独立这一块
//! 引擎在 M6 之前只把 gzip 当"一种识别结果"：`Kind::ArkGzip` 认出来了，但 `is_container()`
//! 里没有它，于是连展开分派都进不去 —— 扫的是压缩后的熵接近随机的那层字节，
//! 内容规则一条也命中不了。实测 43 件真实恶意 PE 各自压成 `.gz`，
//! **检出 0/43**；同样 43 件压成 `.zip`（store 或 deflate）检出 43/43。
//! 差距全部来自"没解压"，不是来自"没特征"。
//!
//! ## 口径
//! 解出来的字节原样交给上层递归扫描，本模块**不判断恶意**（I1）。
//! 截断、CRC 不符、多余尾字节一律如实记账，不当成"没有成员"。

use crate::{ArchiveError, Member, Unpacked};

const MAGIC: [u8; 2] = [0x1f, 0x8b];
const CM_DEFLATE: u8 = 8;

const FTEXT: u8 = 0x01;
const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;

/// 单个 gzip 文件里最多认多少个串联成员（RFC 1952 允许无限拼接，这里是防线不是规格）。
const MAX_MEMBERS: usize = 64;

/// 一条以零结尾的 ISO-8859-1 串，返回 `(字符串, 起点之后的位置)`。
fn zero_terminated(data: &[u8], at: usize) -> Result<(String, usize), ArchiveError> {
    let rest = data.get(at..).ok_or(ArchiveError::Truncated)?;
    let end = rest
        .iter()
        .position(|b| *b == 0)
        .ok_or(ArchiveError::Truncated)?;
    // RFC 1952 规定 FNAME/FCOMMENT 是 ISO-8859-1；这里按字节直通再 lossy 解码，
    // 因为真实样本里这两字段经常塞 UTF-8 或 GBK，严格按 Latin-1 转只会把名字弄乱。
    let s = String::from_utf8_lossy(&rest[..end]).into_owned();
    Ok((s, at + end + 1))
}

/// 解 gzip。返回解出的成员（每个串联段算一个）与记账。
///
/// `limit` 是**全部成员累计**的输出上限（解压炸弹防线），由上层按展开预算传入。
pub fn gunzip(data: &[u8], limit: usize) -> Result<Unpacked, ArchiveError> {
    if data.len() < 10 || data[..2] != MAGIC {
        return Err(ArchiveError::BadMagic);
    }
    let mut out = Unpacked::default();
    let mut pos = 0usize;
    let mut budget = limit;

    while pos + 10 <= data.len() && data[pos..pos + 2] == MAGIC {
        if out.members.len() >= MAX_MEMBERS {
            out.note(format!("串联成员超过 {MAX_MEMBERS} 个，其余未展开"));
            break;
        }
        let cm = data[pos + 2];
        let flg = data[pos + 3];
        if cm != CM_DEFLATE {
            return Err(ArchiveError::UnsupportedMethod(format!("gzip CM={cm}")));
        }
        if flg & 0xe0 != 0 {
            out.note(format!(
                "gzip FLG 保留位非零（{:#04x}）：按 RFC 1952 属非法，仍按已知字段尝试解析",
                flg
            ));
        }
        let mut p = pos + 10;

        if flg & FEXTRA != 0 {
            let xlen = data
                .get(p..p + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
                .ok_or(ArchiveError::Truncated)?;
            p += 2 + xlen;
            if p > data.len() {
                return Err(ArchiveError::Truncated);
            }
        }
        let mut name = None;
        if flg & FNAME != 0 {
            let (s, next) = zero_terminated(data, p)?;
            if !s.is_empty() {
                name = Some(s);
            }
            p = next;
        }
        if flg & FCOMMENT != 0 {
            let (_, next) = zero_terminated(data, p)?;
            p = next;
        }
        if flg & FHCRC != 0 {
            p += 2;
            if p > data.len() {
                return Err(ArchiveError::Truncated);
            }
        }
        if flg & FTEXT != 0 {
            // 只是"内容大概是文本"的提示，不影响解码。
        }

        let mut plain = Vec::new();
        let took = match r6_inflate::inflate_stream(
            data.get(p..).ok_or(ArchiveError::Truncated)?,
            &mut plain,
            budget,
        ) {
            Ok((used, produced)) => {
                budget = budget.saturating_sub(produced);
                Some(used)
            }
            Err(e) => {
                // 截断的样本在前面的块里已经有可扫的内容：**不丢**，记一笔继续。
                out.note(format!(
                    "第 {} 段 deflate 解压中断：{e}；已解出的 {} 字节仍参与扫描",
                    out.members.len() + 1,
                    plain.len()
                ));
                None
            }
        };

        if plain.is_empty() && took.is_none() {
            break;
        }
        let idx = out.members.len() + 1;
        out.members.push(Member {
            name: name.unwrap_or_else(|| format!("gunzip-{idx}")),
            data: plain,
            encrypted: false,
        });

        let Some(used) = took else { break };
        // 尾部 CRC32 + ISIZE
        let tail = p + used;
        match data.get(tail..tail + 8) {
            Some(t) => {
                let want = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
                let isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
                let got = r6_hash::crc32(&out.members[idx - 1].data);
                let real = (out.members[idx - 1].data.len() as u32) & 0xffff_ffff;
                if want != 0 && want != got {
                    out.note(format!(
                        "第 {idx} 段 CRC32 不符（声明 {want:08x}，实算 {got:08x}）：数据不改，照常扫描"
                    ));
                }
                if isize != real {
                    out.note(format!(
                        "第 {idx} 段 ISIZE 不符（声明 {isize}，实为 {real}）"
                    ));
                }
                pos = tail + 8;
            }
            None => {
                out.note(format!("第 {idx} 段尾部 CRC32/ISIZE 缺失（文件截断）"));
                break;
            }
        }
        if budget == 0 {
            out.note(format!("展开字节预算 {limit} 用尽，其余成员未展开"));
            break;
        }
    }

    if out.members.is_empty() {
        return Err(ArchiveError::Corrupt("gzip 头部存在但没有任何成员解出来"));
    }
    Ok(out)
}
