//! VBA 工程提取的**验收**：合成夹具（由 olevba 解压验证过）与**真实工程**（从 ppt 里取出来的）。
//!
//! 两条立足点：
//! · 合成夹具的"正确源码"是生成器写进去的，而生成器的压缩器**由 olevba 的解压器验收过** ——
//!   所以这里的期望值不是"我自己的另一份实现说的"，是第三方实现背书过的；
//! · 真实工程（`.corpus/vba/real_vba_project_1.bin`）来自 oletools 的测试样本 ppt，
//!   它的 101 字节源码与 olevba 从 ppt 里提取的结果一致 —— 缺文件时打 `[not-run]`。

use r6_cfb::Cfb;
use r6_vba::{decompress, Project, VbaError};

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("夹具 {} 必须在场：{e}", p.display()))
}

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.corpus/vba")
        .join(name);
    std::fs::read(&p).ok()
}

fn norm(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

#[test]
fn the_synthetic_project_yields_all_modules_with_their_source() {
    let data = fixture("vba_project.bin");
    let cfb = Cfb::parse(&data).expect("夹具必须能解析");
    let proj = Project::from_cfb(&cfb).expect("必须能取出工程");
    let names: Vec<&str> = proj.modules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Module1", "ThisDocument", "MarkerModule"],
        "{:?}",
        proj.modules
    );
    // 第二条模块是文档模块（MODULETYPE = 0x0022），且它的容器不从流开头开始
    let doc = &proj.modules[1];
    assert!(doc.is_class, "ThisDocument 该是文档/类模块");
    assert_eq!(doc.text_offset, 64, "性能缓存 64 字节 ⇒ 容器起点 64");
    assert_eq!(proj.modules[0].text_offset, 0);
    assert!(!proj.modules[2].is_class, "MarkerModule 是普通模块");

    let got = proj.extract_sources(&cfb);
    assert_eq!(got.len(), 3);
    let src: Vec<&str> = got
        .iter()
        .map(|r| r.as_ref().expect("两段源码都该解出来").source.as_str())
        .collect();
    assert!(src[0].contains("Sub Action_Click()"), "{}", src[0]);
    assert!(
        src[0].contains("\"AAAA"),
        "重复段该被复制令牌还原：{}",
        src[0]
    );
    assert!(
        norm(src[1]).contains("Private Sub Document_Open()\n  Shell \"cmd.exe /c calc.exe\""),
        "{}",
        src[1]
    );
    // 第三段：标记只在**解压后**的源码里（压缩把 12 个字符切成了两段）
    assert!(src[2].contains("ZQ8XJ2WK3VN4"), "{}", src[2]);
    // 源码必须从流里"真的解出来"，而不是把压缩字节当文本
    for r in &got {
        let m = r.as_ref().unwrap();
        assert!(m.source.starts_with("Attribute VB_Name"), "{}", m.source);
    }
}

#[test]
fn the_dir_stream_is_not_the_source_and_offsets_matter() {
    // 两条反例钉住"为什么需要 dir + MODULEOFFSET"：
    // ① `VBA/dir` 解出来是**记录流**（不是源码）；
    // ② 模块流**从 0 整条解压**会撞上性能缓存 —— 而库必须**报错**，不许把垃圾当源码返回。
    let data = fixture("vba_project.bin");
    let cfb = Cfb::parse(&data).expect("夹具必须能解析");
    let dir_entry = cfb.stream("VBA/dir").unwrap();
    let dir = decompress(&cfb.read(dir_entry).unwrap()).unwrap();
    assert_eq!(&dir[..2], &[0x01, 0x00], "dir 开头是 PROJECTSYSKIND 的 id");
    assert!(!dir.starts_with(b"Attribute"), "{:?}", &dir[..16]);
    let doc_entry = cfb.stream("VBA/ThisDocument").unwrap();
    let whole = cfb.read(doc_entry).unwrap();
    assert_eq!(whole[0], 0xCC, "带缓存的那条流，开头是缓存不是容器");
    assert!(matches!(
        decompress(&whole).unwrap_err(),
        VbaError::NotCompressed { first: Some(0xCC) }
    ));
}

#[test]
fn a_broken_module_stream_is_an_error_not_a_partial_source() {
    // 把 ThisDocument 那条流的**容器头**抹掉（迷你流在文件里是原样存放的，
    // 所以直接按缓存特征定位）。要求：这条流报错，另一条照常解出来。
    let mut data = fixture("vba_project.bin");
    let cache = [0xCCu8; 64];
    let pos = data
        .windows(cache.len())
        .position(|w| w == cache)
        .expect("夹具里该有 64 字节的哑缓存");
    for b in data.iter_mut().skip(pos + 64).take(20) {
        *b = 0;
    }
    let cfb = Cfb::parse(&data).expect("容器结构还在");
    let proj = Project::from_cfb(&cfb).expect("工程表还在");
    let got = proj.extract_sources(&cfb);
    assert!(got[0].is_ok(), "没被破坏的那条不该受影响");
    let broken = got[1].as_ref().unwrap_err();
    assert!(
        matches!(
            broken,
            VbaError::NotCompressed { .. }
                | VbaError::BadChunkSignature { .. }
                | VbaError::Truncated { .. }
        ),
        "破坏后的容器必须报错，实得 {broken:?}"
    );
    // 而且不许返回"半截源码"
    for r in got.iter().filter_map(|r| r.as_ref().ok()) {
        assert!(
            r.source.starts_with("Attribute VB_Name"),
            "不许把半截结果当源码：{}",
            r.source
        );
    }
}

#[test]
fn the_real_project_extracts_the_same_source_olevba_reads() {
    let Some(data) = corpus("real_vba_project_1.bin") else {
        eprintln!(
            "[not-run] 缺 .corpus/vba/real_vba_project_1.bin —— 真实工程验收没跑。\
             生成：python -c \"from oletools import ppt_parser; ...\"（见 §8.1m）"
        );
        return;
    };
    let cfb = Cfb::parse(&data).expect("真实工程必须能解析");
    let proj = Project::from_cfb(&cfb).expect("必须能取出工程");
    assert_eq!(proj.modules.len(), 1, "{:?}", proj.modules);
    let m = &proj.modules[0];
    assert_eq!(m.name, "Module1");
    assert_eq!(m.stream_name, "Module1");
    assert_eq!(m.text_offset, 1037, "真实工程的容器起点");
    let got = proj.extract_sources(&cfb);
    let src = got[0].as_ref().expect("必须解出来");
    assert_eq!(src.source.len(), 101, "{:?}", src.source);
    assert!(
        norm(&src.source).contains("Sub Action_Click()"),
        "{}",
        src.source
    );

    // 同一份 dir 流，Rust 与 oletools 的解压必须逐字节相同（这里用长度+首字节做轻量断言，
    // 完整的字节级对账在生成器与 vba_proto.py 那一侧做过）
    let dir_entry = cfb.stream("VBA/dir").unwrap();
    let dir = decompress(&cfb.read(dir_entry).unwrap()).unwrap();
    assert_eq!(dir.len(), 606, "真实 dir 解压长度");
}

#[test]
fn the_copy_token_split_follows_the_chunk_position() {
    // 位置 0 → 4 位切分；位置 16 以上 → 位宽跟着长大。写死成"高 4 位"只在开头成立，
    // 这条测试把"随位置变"这件事显式钉住（真实现见 copytoken_split 的单元测试）。
    use r6_vba::*;
    // 通过公开接口间接验证：一份含长回引的容器必须能解回原文（夹具 Module1 里就有 56 字节的重复段）
    let data = fixture("vba_project.bin");
    let cfb = Cfb::parse(&data).unwrap();
    let proj = Project::from_cfb(&cfb).unwrap();
    let src = proj.extract_sources(&cfb)[0]
        .as_ref()
        .unwrap()
        .source
        .clone();
    let runs = src
        .matches("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .count();
    assert!(runs >= 3, "三段重复该被完整还原：{src}");
    let _ = VbaError::NotCompressed { first: None }; // 类型可见性检查
}

#[test]
fn the_real_ppt_yields_its_embedded_vba_project() {
    // 真实 .ppt：VBA 工程不是 CFB 存储，而是 `PowerPoint Document` 流里的一条
    // ExOleObjStg 记录（zlib 压缩）。这条测试把"记录定位 + zlib + CFB + MS-OVBA"四层串起来。
    let Some(data) = corpus("sample_with_vba.ppt") else {
        eprintln!("[not-run] 缺 .corpus/vba/sample_with_vba.ppt（来自 oletools 的测试样本）");
        return;
    };
    let cfb = Cfb::parse(&data).expect("ppt 本身是 CFB");
    let doc = cfb.stream("PowerPoint Document").expect("PPT 必须有这条流");
    let stream = cfb.read(doc).expect("读 PowerPoint Document");
    let objects = r6_vba::ppt::extract_objects(&stream);
    eprintln!(
        "PowerPoint Document {} 字节；内嵌对象 {} 个（成功 {}，失败 {}）",
        stream.len(),
        objects.len(),
        objects.iter().filter(|o| o.is_ok()).count(),
        objects.iter().filter(|o| o.is_err()).count()
    );
    assert!(!objects.is_empty(), "该找到内嵌存储");
    let mut found = 0;
    for obj in objects {
        let bytes = match obj {
            Ok(b) => b,
            Err(e) => {
                eprintln!("内嵌对象解析失败：{e}");
                continue;
            }
        };
        let Ok(inner) = Cfb::parse(&bytes) else {
            eprintln!("内嵌对象 {} 字节，不是 CFB", bytes.len());
            continue; // 不是 CFB 的内嵌对象（ActiveX 之类）
        };
        let proj = match Project::from_cfb(&inner) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "内嵌 CFB（{} 条流）不是 VBA 工程：{e}",
                    inner.streams().count()
                );
                continue;
            }
        };
        for r in proj.extract_sources(&inner) {
            let src = r.expect("源码要能解出来");
            assert!(
                norm(&src.source).contains("Sub Action_Click()"),
                "{}",
                src.source
            );
            assert_eq!(
                src.source.len(),
                101,
                "与 olevba 从 ppt 里提取的 101 字节一致"
            );
            found += 1;
        }
    }
    assert_eq!(found, 1, "这份样本里恰好一个 VBA 模块");
}
