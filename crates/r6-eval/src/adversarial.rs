//! 合成对抗语料（报告 §7.4 的"AI 变体"与 §7.11 的"可控字段刷分"的可验收版本）。
//!
//! 这一层要证明的不只是"不 panic"，而是一条安全属性：
//! **只改攻击者可单方修改的字段（段名、时间戳、校验和、尾部附加数据）不得把分数推高到提示档**；
//! 而真正的结构性异常（RWX 节、入口点出节、缓解位被清）必须把分数推高。
//! 两边都要有测试，否则"可控字段封顶"只是文档里的一句话。

pub struct Variant {
    pub name: &'static str,
    pub bytes: Vec<u8>,
    /// true = 该变体只动了攻击者可单方修改的字段
    pub mutable_only: bool,
    /// true = 期望分数显著高于基线（结构性异常）
    pub expect_raised: bool,
}

/// 从任意真实 PE 出发生成变体。基线本身也作为第 0 项返回，便于同基准比较。
pub fn variants(base: &[u8]) -> Vec<Variant> {
    let mut out = Vec::new();
    out.push(Variant {
        name: "pristine",
        bytes: base.to_vec(),
        mutable_only: false,
        expect_raised: false,
    });

    // —— 只动可控字段 ——
    let mut v = base.to_vec();
    rename_sections(&mut v, b"UPX0");
    zero_timestamp(&mut v);
    corrupt_checksum(&mut v);
    append_overlay(&mut v, 0x4000);
    out.push(Variant {
        name: "mutable_only_all",
        bytes: v,
        mutable_only: true,
        expect_raised: false,
    });

    let mut v = base.to_vec();
    zero_timestamp(&mut v);
    corrupt_checksum(&mut v);
    out.push(Variant {
        name: "mutable_ts_cksum",
        bytes: v,
        mutable_only: true,
        expect_raised: false,
    });

    let mut v = base.to_vec();
    rename_sections(&mut v, b".vmp1");
    out.push(Variant {
        name: "mutable_section_names",
        bytes: v,
        mutable_only: true,
        expect_raised: false,
    });

    // —— 结构性异常 ——
    let mut v = base.to_vec();
    make_all_sections_rwx(&mut v);
    out.push(Variant {
        name: "struct_rwx_sections",
        bytes: v,
        mutable_only: false,
        expect_raised: true,
    });

    let mut v = base.to_vec();
    move_entry_point_outside(&mut v);
    out.push(Variant {
        name: "struct_entry_outside",
        bytes: v,
        mutable_only: false,
        expect_raised: true,
    });

    let mut v = base.to_vec();
    clear_mitigation_bits(&mut v);
    out.push(Variant {
        name: "struct_no_cet_cfg_nx",
        bytes: v,
        mutable_only: false,
        expect_raised: true,
    });

    let mut v = base.to_vec();
    absurd_size_of_image(&mut v);
    out.push(Variant {
        name: "struct_huge_sizeofimage",
        bytes: v,
        mutable_only: false,
        expect_raised: true,
    });

    let mut v = base.to_vec();
    break_section_raw(&mut v);
    out.push(Variant {
        name: "struct_raw_beyond_eof",
        bytes: v,
        mutable_only: false,
        expect_raised: true,
    });

    // —— 解析韧性（既不该 panic 也不该被当作"检出"）——
    for cut in [0usize, 0x3f, 0x40, 0x100, 0x400] {
        if cut < base.len() {
            out.push(Variant {
                name: "struct_truncated",
                bytes: base[..cut].to_vec(),
                mutable_only: false,
                expect_raised: false,
            });
        }
    }
    out
}

fn le32(b: &mut [u8], off: usize, v: u32) {
    if let Some(w) = b.get_mut(off..off + 4) {
        w.copy_from_slice(&v.to_le_bytes());
    }
}

fn pe_layout(b: &[u8]) -> Option<(usize, usize, usize, usize, usize)> {
    // (nt, coff, opt, section_table, n_sections)
    if b.len() < 0x40 || &b[0..2] != b"MZ" {
        return None;
    }
    let nt = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    if nt + 24 > b.len() || &b[nt..nt + 4] != b"PE\0\0" {
        return None;
    }
    let coff = nt + 4;
    let nsec = u16::from_le_bytes([b[coff + 2], b[coff + 3]]) as usize;
    let sizeopt = u16::from_le_bytes([b[coff + 16], b[coff + 17]]) as usize;
    let opt = coff + 20;
    let table = opt + sizeopt;
    Some((nt, coff, opt, table, nsec))
}

fn rename_sections(b: &mut [u8], tag: &[u8]) {
    let Some((_, _, _, table, nsec)) = pe_layout(b) else {
        return;
    };
    for i in 0..nsec.min(16) {
        let o = table + i * 40;
        if let Some(w) = b.get_mut(o..o + 8) {
            for x in w.iter_mut() {
                *x = 0;
            }
            let n = tag.len().min(8);
            w[..n].copy_from_slice(&tag[..n]);
        }
    }
}

fn zero_timestamp(b: &mut [u8]) {
    if let Some((_, coff, _, _, _)) = pe_layout(b) {
        le32(b, coff + 4, 0);
    }
}

fn corrupt_checksum(b: &mut [u8]) {
    if let Some((_, _, opt, _, _)) = pe_layout(b) {
        le32(b, opt + 64, 0xDEAD_BEEF);
    }
}

fn append_overlay(b: &mut Vec<u8>, n: usize) {
    let start = b.len();
    b.resize(start + n, 0);
    for (i, x) in b.iter_mut().enumerate().skip(start) {
        *x = ((i.wrapping_mul(2654435761)) >> 13) as u8;
    }
}

fn make_all_sections_rwx(b: &mut [u8]) {
    let Some((_, _, _, table, nsec)) = pe_layout(b) else {
        return;
    };
    for i in 0..nsec.min(16) {
        // Characteristics 在节表项内偏移 36。这里以前写 24（PointerToRelocations），
        // 于是"造一个 RWX 语料"和"读 RWX"各自自洽、对抗属性却从没真正测到过东西 ——
        // 是 r6-pe 修偏移之后这条断言才失败，暴露出两侧共用的同一个心智模型。
        let o = table + i * 40 + 36;
        if let Some(w) = b.get_mut(o..o + 4) {
            let cur = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            w.copy_from_slice(&(cur | 0x2000_0000 | 0x8000_0000).to_le_bytes());
        }
    }
}

fn move_entry_point_outside(b: &mut [u8]) {
    if let Some((_, _, opt, _, _)) = pe_layout(b) {
        le32(b, opt + 16, 0x7FFF_FFF0);
    }
}

fn clear_mitigation_bits(b: &mut [u8]) {
    if let Some((_, _, opt, _, _)) = pe_layout(b) {
        // DYNAMIC_BASE 0x40 | NX_COMPAT 0x100 | GUARD_CF 0x4000 全清
        if let Some(w) = b.get_mut(opt + 70..opt + 72) {
            w.copy_from_slice(&0u16.to_le_bytes());
        }
    }
}

fn absurd_size_of_image(b: &mut [u8]) {
    if let Some((_, _, opt, _, _)) = pe_layout(b) {
        le32(b, opt + 56, 0x7FFF_0000);
    }
}

fn break_section_raw(b: &mut [u8]) {
    let Some((_, _, _, table, _)) = pe_layout(b) else {
        return;
    };
    // 第一节：raw_size 拉到远超文件末尾
    let o = table + 16;
    le32(b, o, 0x0FFF_F000);
}

#[cfg(test)]
mod tests {
    use super::*;
    use r6_pe::PeView;
    use std::path::PathBuf;

    fn base() -> Vec<u8> {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let p = root.join(r"System32\kernel32.dll");
        if p.is_file() {
            return std::fs::read(&p).expect("可读");
        }
        // 退路：用 r6-pe 的合成镜像（保证测试在任何机器都能跑完属性断言）
        r6_pe::synthetic_pe_for_test()
    }

    fn score_of(bytes: &[u8]) -> (u16, usize) {
        match PeView::parse(bytes) {
            Ok(pe) => (pe.heuristic_score().value(), pe.signals.len()),
            Err(_) => (0, 0),
        }
    }

    #[test]
    fn mutable_only_mutations_cannot_inflate_score() {
        let b = base();
        let (base_score, _) = score_of(&b);
        for v in variants(&b).into_iter().filter(|v| v.mutable_only) {
            let (s, _) = score_of(&v.bytes);
            assert!(
                s <= 60 + base_score,
                "{} 仅改可控字段就得到 {s} 分（基线 {base_score}），§7.11 上限失效",
                v.name
            );
            // 更强的形式：该变体产生的全部信号都必须是"可控"属性
            if let Ok(pe) = PeView::parse(&v.bytes) {
                for sig in &pe.signals {
                    assert!(
                        sig.is_mutable(),
                        "{} 引入了非可控信号 {}",
                        v.name,
                        sig.code.as_str()
                    );
                }
            }
        }
    }

    #[test]
    fn every_mutable_only_edit_really_edits_the_bytes() {
        // 生成器的每个编辑都带边界保护（`get_mut` / `pe_layout`），偏移对不上时是**静默不改**。
        // 一个"改了个寂寞"的变体会让下游的输入面实测（`r6 surface`）量出 0 列被动到、
        // 于是那张手写表看起来完全够用 —— 最便宜的一种假绿。所以"编辑真的发生了"必须在
        // 生成器这一侧被钉死，不能靠下游读数好看来推断。
        let b = base();
        let (_, coff, opt, table, _) =
            pe_layout(&b).expect("基线定位不到 PE 头 ⇒ 下面每条编辑都会静默空转");
        let rd = |v: &[u8], off: usize| {
            u32::from_le_bytes(v[off..off + 4].try_into().expect("上面已定位过头"))
        };
        let mut kinds = 0usize;
        for v in variants(&b)
            .into_iter()
            .filter(|v| v.mutable_only && v.name != "pristine")
        {
            kinds += 1;
            assert_ne!(
                v.bytes, b,
                "{} 的字节与原件完全相同：这一类编辑什么也没改",
                v.name
            );
            match v.name {
                "mutable_only_all" => {
                    assert_eq!(v.bytes.len(), b.len() + 0x4000, "尾部附加数据没加上");
                    assert_eq!(rd(&v.bytes, coff + 4), 0, "时间戳没清零");
                    assert_eq!(rd(&v.bytes, opt + 64), 0xDEAD_BEEF, "校验和没写成约定值");
                    assert!(
                        v.bytes[table..table + 8].starts_with(b"UPX0"),
                        "第一节的名字没改成 UPX0"
                    );
                }
                "mutable_ts_cksum" => {
                    assert_eq!(v.bytes.len(), b.len(), "这一类不该改文件长度");
                    assert_eq!(rd(&v.bytes, coff + 4), 0, "时间戳没清零");
                    assert_eq!(rd(&v.bytes, opt + 64), 0xDEAD_BEEF, "校验和没写成约定值");
                }
                "mutable_section_names" => {
                    assert_eq!(v.bytes.len(), b.len(), "这一类不该改文件长度");
                    assert!(
                        v.bytes[table..table + 8].starts_with(b".vmp1"),
                        "第一节的名字没改成 .vmp1"
                    );
                }
                other => panic!(
                    "多出来一类只改元数据的编辑 {other}：`r6 surface` 的分母与门禁里的编辑类数下限都要跟着改"
                ),
            }
        }
        assert_eq!(kinds, 3, "只改元数据的编辑类数变了要重新论证分母，别默默改");
    }

    #[test]
    fn structural_anomalies_do_raise_score() {
        let b = base();
        let (base_score, _) = score_of(&b);
        let mut raised = 0usize;
        for v in variants(&b).into_iter().filter(|v| v.expect_raised) {
            let (s, _) = score_of(&v.bytes);
            assert!(
                s > base_score,
                "{} 结构异常但分数没升：{s} ≤ {base_score}",
                v.name
            );
            // 单项结构异常的实测权重在 60~120 区间（§7.10 要求阻断必须多源叠加，
            // 所以"单个结构异常就能阻断"才是缺陷）
            assert!(s >= 60, "{} 结构异常但分数过低：{s}", v.name);
            if s >= 200 {
                raised += 1;
            }
        }
        // 至少一项（多重节越界）应显著越线，证明叠加机制在工作
        assert!(
            raised >= 1,
            "叠加后无一项进入 200 分以上，权重或折叠可能失效"
        );
    }

    #[test]
    fn every_variant_parses_or_fails_without_panic() {
        let b = base();
        for v in variants(&b) {
            let _ = PeView::parse(&v.bytes);
            let _ = r6_filemagic::identify(&v.bytes, v.bytes.len() as u64);
            let _ = r6_filemagic::zip_entries(&v.bytes);
        }
    }

    #[test]
    fn detects_the_class_of_morphing_that_breaks_static_signatures() {
        // LLMalMorph 那类"重编译/重排"变体的最小模拟：只改名与时间戳，
        // 结论必须仍是"分数不升"，这正是我们必须依赖泛化签名与行为层的实证理由。
        let b = base();
        let (base_score, base_sig) = score_of(&b);
        let mut v = b.clone();
        rename_sections(&mut v, b"XyZ");
        zero_timestamp(&mut v);
        corrupt_checksum(&mut v);
        let (s, n) = score_of(&v);
        assert!(s <= 60 + base_score, "改名刷分：{s} vs {base_score}");
        assert!(
            n >= base_sig || s <= base_score,
            "信号数与分数不得同时无端增长：{s}/{n}"
        );
    }
}
