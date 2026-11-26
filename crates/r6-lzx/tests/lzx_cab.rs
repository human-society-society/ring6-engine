//! LZX 解码器的**外部验收**：夹具由 makecab 产生（真 LZX 压缩器），期望值是 tar/expand 解出的原文。
//!
//! 这里自带一个**最小 CAB 解析**（只为本测试服务）：读 CFFOLDER 的 window 位数、把
//! cCFData 段载荷拼起来、从 CFFILE 取成员大小。生产侧的 CAB 解析在 `r6-engine`，
//! 它只把"拼好的 LZX 流 + window 位数 + 期望长度"交给本 crate。

use r6_lzx::{decompress, LzxError};

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("夹具 {} 必须在场：{e}", p.display()))
}

struct CabInfo {
    window_bits: u8,
    compressed: Vec<u8>,
    out_len: usize,
    member: String,
    /// CFFILE 的属性位（夹具里为 0x20；保留它是为了让人一眼看到"这份不是可执行文件"）
    #[allow(dead_code)]
    attribs: u16,
}

fn parse_cab(d: &[u8]) -> CabInfo {
    assert_eq!(&d[..4], b"MSCF");
    let coff_files = u32::from_le_bytes([d[0x10], d[0x11], d[0x12], d[0x13]]) as usize;
    let c_folders = u16::from_le_bytes([d[0x1A], d[0x1B]]) as usize;
    assert_eq!(c_folders, 1, "夹具都是单文件夹");
    let folder = 0x24;
    let coff_cab_start =
        u32::from_le_bytes([d[folder], d[folder + 1], d[folder + 2], d[folder + 3]]) as usize;
    let c_cfdata = u16::from_le_bytes([d[folder + 4], d[folder + 5]]) as usize;
    let type_compress = u16::from_le_bytes([d[folder + 6], d[folder + 7]]);
    // 实测（makecab CompressionMemory=15/21）：**高字节就是窗口位数**（0x0F→15，0x15→21），
    // 低字节是压缩级别（LZX 恒为 3）。第一版按"低 5 位 + 15"算，得到 18，解码器在
    // 树长度区间上溢出 —— 这是被 makecab 的真实字节纠正的。
    let window_bits = (type_compress >> 8) as u8;
    assert!(
        (15..=21).contains(&window_bits),
        "不是 LZX 类型：{type_compress:#06x}"
    );
    // CFDATA 链：csum(4) + cbData(2) + cbUncomp(2) + data
    let mut pos = coff_cab_start;
    let mut compressed = Vec::new();
    for _ in 0..c_cfdata {
        let cb_data = u16::from_le_bytes([d[pos + 4], d[pos + 5]]) as usize;
        let body = &d[pos + 8..pos + 8 + cb_data];
        if compressed.is_empty() {
            // 只有第一段需要检查前缀（流水线版本字段等由解码器自己处理）
        }
        compressed.extend_from_slice(body);
        pos += 8 + cb_data;
    }
    // CFFILE：cbFile(4) + uoff(4) + iFolder(2) + date(2) + time(2) + attribs(2) + name\0
    let cb_file = u32::from_le_bytes([
        d[coff_files],
        d[coff_files + 1],
        d[coff_files + 2],
        d[coff_files + 3],
    ]) as usize;
    let attribs = u16::from_le_bytes([d[coff_files + 14], d[coff_files + 15]]);
    let name_end = coff_files + 16 + d[coff_files + 16..].iter().position(|b| *b == 0).unwrap();
    let member = String::from_utf8_lossy(&d[coff_files + 16..name_end]).into_owned();
    CabInfo {
        window_bits,
        compressed,
        out_len: cb_file,
        member,
        attribs,
    }
}

#[test]
fn the_makecab_lzx_fixtures_decode_byte_exactly() {
    let manifest = String::from_utf8(fixture("manifest.tsv")).unwrap();
    let mut checked = 0;
    for line in manifest.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 4 {
            continue;
        }
        let (cab_name, member, usize_, want_sha) =
            (f[0], f[1], f[2].parse::<usize>().unwrap(), f[3]);
        let cab = fixture(cab_name);
        let info = parse_cab(&cab);
        assert_eq!(info.member, member, "{cab_name}");
        assert_eq!(info.out_len, usize_, "{cab_name}");
        let got = decompress(&info.compressed, info.window_bits, info.out_len)
            .unwrap_or_else(|e| panic!("{cab_name} 解码失败：{e}"));
        assert_eq!(got.len(), usize_);
        assert_eq!(
            r6_hash::sha256(&got).hex(),
            want_sha,
            "{cab_name} 解出的字节不等于原文"
        );
        // 非恒等抽检：文本夹具必须真的解出那些字符串（防止"全零也通过"）
        if cab_name.contains("text") {
            let s = String::from_utf8_lossy(&got);
            assert!(s.contains("Document_Open"), "文本夹具内容不对");
        }
        checked += 1;
    }
    assert_eq!(checked, 4, "四个夹具都要对过账");
}

#[test]
fn a_truncated_stream_is_an_error_not_a_short_output() {
    let cab = fixture("lzx_text.cab");
    let info = parse_cab(&cab);
    let cut = &info.compressed[..info.compressed.len() / 2];
    let e = decompress(cut, info.window_bits, info.out_len).unwrap_err();
    assert!(
        matches!(
            e,
            LzxError::Truncated { .. } | LzxError::OutputShort { .. } | LzxError::BadSymbol(_)
        ),
        "{e}"
    );
}

#[test]
fn garbage_does_not_panic() {
    for seed in 0u8..32 {
        let mut v = vec![0u8; 64];
        for (i, b) in v.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        let _ = decompress(&v, 21, 4096);
    }
}
