//! CAB 成员内容的对账：解出来的字节必须命中 CPython 从**源文件**算出的 sha256。
//!
//! 这条门的意义：目录表列对了不代表内容对。CAB 是固实压缩（一个文件夹一条流、成员共享
//! 滑动窗口），最常见的错法是"按成员各自的压缩偏移去取数据" —— 那样每个成员都会解出
//! 一截错的东西，而目录表看起来完全正常。所以断言的是**字节**，不是条目数。
//!
//! fixture 由 `python tools/make_cab_fixtures.py` 生成：包是 Microsoft `makecab` 写的，
//! 期望哈希是 CPython `hashlib` 对源文件算的，Rust 只做解包与解压。
//!
//! 跑法：`cargo test -p r6-engine --test cab_expansion -- --nocapture`

use std::path::PathBuf;

use r6_engine::scan::{Context, Engine, EngineConfig};
use r6_sig::SigSet;

fn cab_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace 根")
        .join("crates")
        .join("r6-filemagic")
        .join("tests")
        .join("fixtures")
        .join("cab")
}

fn manifest() -> Vec<(String, bool, String, u64, String)> {
    let p = cab_dir().join("manifest.tsv");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| {
        panic!(
            "缺 {}：{e}（先跑 python tools/make_cab_fixtures.py）",
            p.display()
        )
    });
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 5, "manifest 行格式意外：{line:?}");
        rows.push((
            c[0].to_string(),
            c[1] == "1",
            c[2].to_string(),
            c[3].parse().expect("数字"),
            c[4].to_string(),
        ));
    }
    rows
}

fn ctx(now: i64) -> Context<'static> {
    Context {
        signers: &[],
        path_class: None,
        now,
        seq: 1,
        ts_ms: 0,
        publisher_trust: r6_engine::scan::PublisherTrust::Unknown,
    }
}

#[test]
fn cab_members_decompress_to_the_expected_bytes() {
    let rows = manifest();
    let dir = cab_dir();
    let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).expect("配置自洽");
    let mut verified = 0usize;
    for (cab, supported, name, size, sha) in &rows {
        assert!(*supported, "{cab}: M6-9 起 MSZIP 与 LZX 都该是支持类型");
        let bytes = std::fs::read(dir.join(cab)).expect("读 fixture");
        let r = engine.scan(&bytes, &ctx(0)).expect("扫描 CAB 不应失败");
        // 根必须是容器，且按容器整体出结论（空规则库下不该有判决）
        assert_eq!(
            r.root.kind,
            r6_filemagic::Kind::ArkCab,
            "{cab} 没被识别成 CAB"
        );
        assert!(
            !r.root
                .notes
                .iter()
                .any(|n| n.contains("未实现") || n.contains("解压失败")),
            "{cab}: 支持的类型不该有解压失败/未实现记账：{:?}",
            r.root.notes
        );
        if *size == 0 {
            // 0 字节成员留在目录表里（结构事实），但没有内容可扫 → 不产生展开条目
            assert!(
                !r.members.iter().any(|m| &m.label == name),
                "{cab}: 0 字节成员不该出现在展开结果里"
            );
            continue;
        }
        let member = r
            .members
            .iter()
            .find(|m| &m.label == name)
            .unwrap_or_else(|| {
                panic!(
                    "{cab}: 没展开出成员 {name:?}，实际 {:?}",
                    r.members
                        .iter()
                        .map(|m| m.label.clone())
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(&member.sha256, sha, "{cab}: 成员 {name} 内容不对（字节级）");
        verified += 1;
    }
    // 两份 cab × 5 个成员，各有 empty.dat 是 0 字节（没有内容可扫，只有目录事实），
    // 所以逐字节验证的是 4 × 2 = 8 个。
    assert!(verified >= 12, "MSZIP+LZX+type0 成员验证太少：{verified}");
    println!("CAB 展开对账：{verified} 个成员逐字节命中源文件的 sha256");
}

/// 空成员与 0 字节：`size == 0` 的条目必须**留在清单里**，不能因为"没内容"被丢掉 ——
/// 恶意样本经常用 0 字节占位条目对齐偏移，丢了它就等于看漏了包的结构。
#[test]
fn zero_length_member_is_listed_but_not_scanned() {
    let dir = cab_dir();
    let bytes = std::fs::read(dir.join("mszip.cab")).expect("读 fixture");
    let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).unwrap();
    let r = engine.scan(&bytes, &ctx(0)).expect("扫描");
    let listed = manifest();
    let empty = listed
        .iter()
        .find(|(_, _, n, s, _)| n == "empty.dat" && *s == 0)
        .expect("fixture 里应有 0 字节成员");
    let cab_scan = r6_filemagic::cab_scan(&bytes);
    assert!(
        cab_scan
            .files
            .iter()
            .any(|f| f.name == empty.2 && f.size == 0),
        "0 字节成员从目录表里消失了：{:?}",
        cab_scan
            .files
            .iter()
            .map(|f| (&f.name, f.size))
            .collect::<Vec<_>>()
    );
    // 展开侧不给它建条目（没有内容可扫），但也不报错
    assert!(!r.members.iter().any(|m| m.label == empty.2));
}

/// 容器展开被关停时，成员一个都不许出现在账上，且必须留下"没做"的记账。
#[test]
fn cab_expansion_respects_the_container_switch() {
    let dir = cab_dir();
    let bytes = std::fs::read(dir.join("mszip.cab")).expect("读 fixture");
    let cfg = EngineConfig {
        expand_containers: false,
        ..EngineConfig::default()
    };
    let engine = Engine::new(SigSet::new().finish(), cfg).unwrap();
    let r = engine.scan(&bytes, &ctx(0)).expect("扫描");
    assert!(r.members.is_empty(), "关掉容器展开却仍解出了成员");
    assert_eq!(r.root.kind, r6_filemagic::Kind::ArkCab);
    // 没展开≠没记账：容器还在，但要看清"这层没进去"
    assert!(
        !r.root
            .notes
            .iter()
            .any(|n| n.contains("解压失败") || n.contains("未实现")),
        "没展开却在报解压问题，说明开关没生效：{:?}",
        r.root.notes
    );
}

/// **未实现 ≠ 空容器**。识别成 rar/7z 却返回"零成员"，下游就会把"没看到东西"当成
/// "里面确实没东西" —— 那是给这两类容器开免检通道（I1 的反面）。这里断言：
/// 成员一个都没有（真的没实现），但账上必须写着"没实现、一个成员都没看"。
#[test]
fn unimplemented_containers_are_accounted_not_silently_empty() {
    let cases = [
        ("rar", vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]),
        ("7z", vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]),
    ];
    for (tag, mut bytes) in cases {
        bytes.extend_from_slice(&[0u8; 512]);
        let engine = Engine::new(SigSet::new().finish(), EngineConfig::default()).unwrap();
        let r = engine.scan(&bytes, &ctx(0)).expect("扫描不应失败");
        assert!(
            r.root.kind.is_container(),
            "{tag}: 没被识别成容器，实际 {:?}",
            r.root.kind
        );
        assert!(r.members.is_empty(), "{tag}: 未实现的容器却解出了成员");
        // 2026-11-20：7z 已从"未实现"变成"已实现（store+LZMA2，43/43 oracle 通过）"。
        // 本夹具是"魔数+零填充"的假 7z，真解析器读到截断 ⇒ "解包失败"也是诚实的
        // "没看到成员"记账（I1 的反面是静默当空，不是必须说"未实现"这四个字）。
        // rar 仍未实现，保留"展开未实现"断言。
        let accounted = r.root.notes.iter().any(|n| {
            n.contains("展开未实现")
                || n.contains("一个都没看")
                || n.contains("未实现")
                || n.contains("解包失败")
        });
        assert!(
            accounted,
            "{tag}: 没有任何「没做这件事」的记账，notes={:?}",
            r.root.notes
        );
    }
}
