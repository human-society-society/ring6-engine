//! OneNote 魔数与文件类型识别的不变量。
//!
//! 第二个用例需要一份真实的 OneNote 下载器样本；公开仓库不内置，
//! 路径由 `R6_SAMPLE_ONENOTE` 给出，未设置时打印 `[not-run]` 并返回。

#[test]
fn onenote_magic_is_recognized() {
    let m = r6_filemagic::identify(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d" as &[u8], 1000);
    assert_eq!(m.kind, r6_filemagic::Kind::DocOneNote);
    assert_eq!(m.kind.tag(), "onenote");
}

#[test]
fn onenote_sample_is_identified_by_magic() {
    let path = match std::env::var("R6_SAMPLE_ONENOTE") {
        Ok(p) => p,
        Err(_) => {
            eprintln!("[not-run] 未设 R6_SAMPLE_ONENOTE，跳过（真实 OneNote 的魔数路径）");
            return;
        }
    };
    let data = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[not-run] R6_SAMPLE_ONENOTE={path} 读取失败：{e}");
            return;
        }
    };
    let ident = r6_filemagic::identify(&data[..data.len().min(512)], data.len() as u64);
    assert_eq!(ident.kind, r6_filemagic::Kind::DocOneNote);
}
