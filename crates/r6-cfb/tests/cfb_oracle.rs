//! CFB 解析器的**外部对账**：Rust 读出来的流清单/大小/内容摘要，必须与 **olefile** 读出来的逐条相同。
//!
//! 为什么这一步不能省：夹具是我手写的，Rust 是我手写的 —— 两边共有同一个误解时，
//! 单元测试会全绿而文件其实是错的（见 `testing-external-oracles-limits` 第 1 条，
//! 那次两个实现把节表头偏移一致地读错，W^X 启发因此死了好几个里程碑）。
//! olefile 是第三方实现（0.47，被 oletools/很多取证工具当下游），它与我的读法互为对照。
//!
//! 缺 olefile 时打 `[not-run]`，不静默跳过：
//!   `.venv-ml/Scripts/python.exe -m pip install olefile`

use std::path::PathBuf;
use std::process::Command;

use r6_cfb::Cfb;

/// 解释器：默认 `python`，可用 `R6_PYTHON` 指定（需要能 `import olefile`）。
fn python() -> String {
    std::env::var("R6_PYTHON").unwrap_or_else(|_| "python".into())
}

/// 用 olefile 把流清单摊平成 `name<TAB>size<TAB>sha256`。
/// 内联在这里而不是调外部脚本：这份对账只需要 olefile 一个依赖，不该再牵扯仓库里的工具链。
///
/// 注意：这里的缩进是 Python 语法的一部分，不要用 `\` 续行折叠 —— Rust 的续行会吃掉
/// 后续行的前导空白，脚本会以 IndentationError 结束（本文件踩过这个坑）。
const DUMP_PY: &str = "\
import sys, hashlib, olefile
o = olefile.OleFileIO(sys.argv[1])
for e in o.listdir(streams=True, storages=False):
    p = '/'.join(e)
    d = o.openstream(e).read()
    print(p + '\t' + str(len(d)) + '\t' + hashlib.sha256(d).hexdigest())
";

/// `name<TAB>size<TAB>sha256` 逐行解析。
fn olefile_dump(path: &PathBuf) -> Option<Vec<(String, u64, String)>> {
    let out = Command::new(python())
        .arg("-c")
        .arg(DUMP_PY)
        .arg(path)
        .output()
        .expect("跑 python 不该失败");
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("No module named 'olefile'") {
            eprintln!(
                "[not-run] 缺 olefile —— 这条对账**没跑**。装：python -m pip install olefile，\
                 或用 R6_PYTHON 指向已装 olefile 的解释器"
            );
            return None;
        }
        panic!("olefile dump 失败：{err}");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() == 3 {
            rows.push((f[0].to_string(), f[1].parse().unwrap(), f[2].to_string()));
        }
    }
    Some(rows)
}

fn rust_dump(path: &PathBuf) -> Vec<(String, u64, String)> {
    let data = std::fs::read(path).expect("夹具必须能读");
    let cfb = Cfb::parse(&data).expect("夹具必须能解析");
    let mut out = Vec::new();
    for e in cfb.streams() {
        let bytes = cfb.read(e).expect("夹具里的流必须能读");
        assert_eq!(
            bytes.len() as u64,
            e.size,
            "{}：读出来的长度与声明不符",
            e.path
        );
        out.push((e.path.clone(), e.size, r6_hash::sha256(&bytes).hex()));
    }
    out.sort();
    out
}

#[test]
fn rust_streams_match_olefile_on_every_fixture() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut checked = 0usize;
    for name in [
        "cfb_basic.bin",
        "cfb_edge.bin",
        "cfb_v4.bin",
        "cfb_marker.bin",
    ] {
        let path = dir.join(name);
        let Some(want) = olefile_dump(&path) else {
            return; // [not-run]，已经在上面记账
        };
        let mut want = want;
        want.sort();
        let got = rust_dump(&path);
        assert_eq!(
            got, want,
            "{name}：Rust 与 olefile 的流清单/大小/摘要不一致"
        );
        checked += 1;
        eprintln!("{name}：{} 条流逐条一致（olefile 对账）", got.len());
    }
    assert!(checked == 4, "四份夹具都要对过账");
}
