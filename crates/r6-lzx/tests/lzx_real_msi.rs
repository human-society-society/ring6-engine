//! **真实 MSI**里剥出来的 LZX cab 与 tar 解出的原文逐字节对账。
//!
//! 夹具（`lzx_*.cab`）是 makecab 产物；这一份来自 `C:\Windows\Installer\177fca.msi` 的一条
//! 嵌入 cab 流（370992 字节的单成员），期望值是 Windows `tar.exe` 解出的文件。
//! 它抓到过两个只有真实流才暴露的规则：**块的最后一个匹配允许越界**、以及
//! **每 32KB 帧边界都要把输入位流对齐到 16 位**（少了后者，第一帧之后全错）。
//!
//! 另加一条**前缀**断言：引擎会按成员上限把 out_len 截短，解码器必须允许
//! "最后一块比请求的前缀长"，并返回前缀本身。取 32KB 的整数倍作前缀，
//! 这样 E8 帧边界与全量解码一致。
//!
//! 缺 `.corpus/lzx_real.cab` 时 `[not-run]`（夹具在仓库外，按语料纪律不入库）。
use r6_lzx::decompress;

#[test]
fn the_real_msi_lzx_cab_matches_tar_or_none() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cab = match std::fs::read(root.join(".corpus/lzx_real.cab")) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("[not-run] 缺 .corpus/lzx_real.cab");
            return;
        }
    };
    let oracle = match std::fs::read(
        root.join(".corpus/lzx_real_out/fil7B39EA8C12C0E579FF9C4007D8D40B76"),
    ) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("[not-run] 缺 oracle 解出文件");
            return;
        }
    };
    // 解析最小 CAB（单文件夹、单成员）
    let start = u32::from_le_bytes([cab[0x24], cab[0x25], cab[0x26], cab[0x27]]) as usize;
    let n = u16::from_le_bytes([cab[0x24 + 4], cab[0x24 + 5]]) as usize;
    let win = (u16::from_le_bytes([cab[0x24 + 6], cab[0x24 + 7]]) >> 8) as u8;
    let mut stream = Vec::new();
    let mut p = start;
    for _ in 0..n {
        let cb = u16::from_le_bytes([cab[p + 4], cab[p + 5]]) as usize;
        stream.extend_from_slice(&cab[p + 8..p + 8 + cb]);
        p += 8 + cb;
    }
    match decompress(&stream, win, oracle.len()) {
        Ok(got) => {
            eprintln!(
                "真实 cab 解出 {} 字节，与 tar 一致：{}",
                got.len(),
                got == oracle
            );
            assert_eq!(r6_hash::sha256(&got).hex(), r6_hash::sha256(&oracle).hex());
        }
        Err(e) => {
            eprintln!("真实 cab 解码失败（现状）：{e}");
            panic!("{e}");
        }
    }
    // 前缀：模拟引擎的 max_member_bytes 截短。取整帧长度，E8 的帧处理与全量一致。
    let prefix = (oracle.len() / 2) / 32_768 * 32_768;
    let got = decompress(&stream, win, prefix).expect("前缀解码");
    assert_eq!(got.len(), prefix);
    assert_eq!(
        r6_hash::sha256(&got).hex(),
        r6_hash::sha256(&oracle[..prefix]).hex(),
        "前缀与 tar 的前 {prefix} 字节不一致"
    );
}
