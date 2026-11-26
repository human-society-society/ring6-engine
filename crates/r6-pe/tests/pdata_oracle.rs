//! x64 异常目录（`.pdata`）由 **Microsoft 自己的 dumpbin** 认定。
//!
//! 这一层的对账不用我们写的 Python 脚本，原因很具体：本节里最贵的两个错误都是
//! **"两份实现共享同一个误解"**，双实现对账对它完全不设防 ——
//! - 节表 `Characteristics` 的偏移，Rust 与 `tools/pe_oracle.py` 都按"名字、地址、大小、
//!   数据、属性"的顺序排到了 24（那是 `PointerToRelocations`，恒 0），于是
//!   可执行/可写/RWX 三条启发对所有真实镜像静默失效，两边一起绿；
//! - "unwind version 必须是 1" 是规范与资料里的常见说法，而本机 `tcpip.sys` 的
//!   8159 条里 7518 条是 **version 2**。照说法写死就是给内核组件发一片误报。
//!
//! 只有第三方权威能把这类"共同的直觉"撞出来，所以 fixture 由
//! `tools/pdata_oracle.ps1` 调 `dumpbin /UNWINDINFO` 生成，期望值不经过本项目任何代码。
//!
//! 覆盖范围之外的要如实记账：**函数表对可执行字节的覆盖率并集** dumpbin 不输出，
//! 它由 `tables.rs` 的合成样本单元测试钉住，不在这里声称"已实测"。
//!
//! 跑法：`cargo test -p r6-pe --test pdata_oracle -- --nocapture`
//! 重新生成期望值：`powershell -ExecutionPolicy Bypass -File tools/pdata_oracle.ps1`

use std::path::PathBuf;

use r6_pe::tables::ExcShape;
use r6_pe::PeView;

#[test]
#[ignore = "fixture 绑定了生成时的 Windows 系统二进制版本。系统更新（user32/tcpip/afd 换版本）后，\
            dumpbin 的读数与本文件里的期望值就会漂 —— 这不是解析器退化，是期望值过期。\
            用 tools/pdata_oracle.ps1 在当前系统上重新生成 pdata.tsv 后再跑"]
fn rust_exception_summary_matches_dumpbin() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pdata.tsv");
    let text = std::fs::read_to_string(&fixture).unwrap_or_else(|e| {
        panic!(
            "缺 fixture {}：{e}（先跑 tools/pdata_oracle.ps1）",
            fixture.display()
        )
    });
    // PowerShell 5.1 的 `-Encoding UTF8` 必带 BOM，第一个路径会被它污染成"找不到文件"。
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut checked = 0usize;
    let mut diffs: Vec<String> = Vec::new();
    let mut v2_files = 0usize;

    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 10 {
            diffs.push(format!("fixture 行字段数不是 10：{line:?}"));
            continue;
        }
        let path = &cols[0];
        // 列序：entries, eh, uh, chain, v1, v2, other, max_prolog, max_codes
        let parsed: Option<Vec<usize>> =
            cols[1..].iter().map(|s| s.parse::<usize>().ok()).collect();
        let want = match parsed {
            Some(v) if v.len() == 9 => [v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8]],
            _ => {
                diffs.push(format!("fixture 行字段数或内容不对：{line:?}"));
                continue;
            }
        };
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("跳过（本机没有该文件）：{path}");
            continue;
        };
        let pe = PeView::parse(&bytes).unwrap_or_else(|e| panic!("{path}: Rust 解析失败 {e}"));
        let x = pe
            .tables
            .exceptions
            .as_ref()
            .expect("这些真实镜像都该有 x64 函数表");
        assert_eq!(x.shape, ExcShape::RuntimeFunctions, "{path} 形状判错");
        // entries, eh, uh, chain, v1, v2, other, max_prolog, max_codes —— 九个字段逐个对
        let got = [
            x.entries,
            x.ehandler,
            x.uhandler,
            x.chaininfo,
            x.version1,
            x.version2,
            x.bad_version,
            x.max_prolog as usize,
            x.max_codes as usize,
        ];
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            if g != w {
                diffs.push(format!("{path} 第 {i} 项不符：Rust={g} dumpbin={w}"));
            }
        }
        // 真实镜像不该出现"不可映射 / 非升序 / 版本外"
        if x.unmappable != 0 || x.unsorted != 0 {
            diffs.push(format!(
                "{path} 在真实系统文件上出现 unmappable={} unsorted={}，启发层会误报",
                x.unmappable, x.unsorted
            ));
        }
        if x.version2 > 0 {
            v2_files += 1;
        }
        checked += 1;
    }

    println!("异常目录对账：{checked} 个真实镜像（其中 {v2_files} 个带 unwind version 2）");
    assert!(
        checked >= 5,
        "覆盖太少（{checked}）—— 需要 MSVC Build Tools 里的 dumpbin"
    );
    // 只测 version 1 会让"写死 version==1 才算合法"的实现过关，所以这条本身要断言。
    assert!(v2_files >= 2, "语料里竟没有 version 2 的样本，这条门退化了");
    assert!(diffs.is_empty(), "与 dumpbin 不一致：\n{diffs:#?}");
}
