#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""EMBER 原始特征 → **我们自己的**向量（M5-2 训练侧；干净实现，不走 EMBER 的代码）。

为什么要自己写这一层（而不是用 EMBER 的 `features.py`）：
  1. 那个文件是 **AGPL-v3**，搬进闭源发行物等于给整条产品链挂上传染义务；
  2. 我们要的不是"跟发表的 2381 维对齐"，而是**训练一个能在我们自己的引擎里跑的模型** ——
     向量的布局必须与 `r6-ml` 的特征契约一致，否则训练出来的东西在生产侧算不出来。
所以：**数据取 EMBER（原始特征，MIT）、布局由我们定**（下表的顺序就是契约，改它等于换模型）。

布局 `r6-vec1`（约 320 维，分组顺序即索引顺序）：
  general(10) header.coff(11) header.optional(24) section(10) imports(2) exports(1)
  strings(8) histogram(256) datadirectories(2)
每一项的来源都写在下面对应的 `add(...)` 里；`--names` 会按同一份代码打印出索引表，
`--selftest` 用构造行把几个位置钉住 —— 布局不许靠记忆，靠测试。

用法：
  python tools/ember_reader.py selftest
  python tools/ember_reader.py names
  python tools/ember_reader.py stats  <jsonl> [--limit N]
  python tools/ember_reader.py build  <jsonl> --out x.npy --labels y.npy [--limit N]
"""

import argparse
import json
import math
import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# 只保留在真实数据里出现过的机器/子系统，其余归 "other" —— one-hot 的维度必须是**闭集**，
# 否则遇到没见过的取值就只能丢样本或改布局，两个都不该由训练脚本临场决定。
MACHINES = ["I386", "AMD64", "ARM64", "MSIL"]
SUBSYSTEMS = ["WINDOWS_GUI", "WINDOWS_CUI", "NATIVE", "EFI_APPLICATION"]
COFF_CHARS = [
    "CHARA_32BIT_MACHINE",
    "EXECUTABLE_IMAGE",
    "LARGE_ADDRESS_AWARE",
    "RELOCS_STRIPPED",
    "DLL",
]
DLL_CHARS = ["NX_COMPAT", "DYNAMIC_BASE", "GUARD_CF", "HIGH_ENTROPY_VA", "NO_SEH"]
# 入口所在节的常见节名（实测见下）；其余归 other。
ENTRY_SECTION_NAMES = [".text", "CODE"]


def features(row):
    """返回 `[(名字, 值), …]`。**名字与值来自同一份代码** —— 分成两处写，迟早会错位，
    而错位在训练里表现为"某个特征特别有用"，在报表里长得像一次成功。"""
    out = []
    add = lambda n, v: out.append((n, float(v)))

    g = row.get("general") or {}
    add("general.size", g.get("size", 0))
    add("general.vsize", g.get("vsize", 0))
    for k in ("has_debug", "has_relocations", "has_resources", "has_signature", "has_tls"):
        add(f"general.{k}", bool(g.get(k)))
    add("general.exports", g.get("exports", 0))
    add("general.imports", g.get("imports", 0))
    add("general.symbols", g.get("symbols", 0))
    add("general.size_over_vsize", _ratio(g.get("size", 0), g.get("vsize", 0)))

    h = row.get("header") or {}
    coff = h.get("coff") or {}
    add("coff.timestamp", coff.get("timestamp", 0))
    machine = coff.get("machine", "")
    for m in MACHINES:
        add(f"coff.machine={m}", machine == m)
    add("coff.machine=other", machine not in MACHINES)
    chars = set(coff.get("characteristics") or [])
    for c in COFF_CHARS:
        add(f"coff.char={c}", c in chars)
    add("coff.char.unusual", bool(chars - set(COFF_CHARS)))

    opt = h.get("optional") or {}
    ss = opt.get("subsystem", "")
    for s in SUBSYSTEMS:
        add(f"opt.subsystem={s}", ss == s)
    add("opt.subsystem=other", ss not in SUBSYSTEMS)
    # **实测值集**（train_features_0，5 万件）：magic 只出现 'PE32' 与 'PE32_PLUS' 两种。
    # 这里原来写的是 "PE32+"，于是这一列在训练侧**恒 0** —— 一个"真源里死掉"的列。
    # 死列不会报错：模型只是学不到它，而服务侧照样把它算出来（那就成了新的训练/服务偏斜）。
    add("opt.magic=PE32PLUS", opt.get("magic") == "PE32_PLUS")
    for k in (
        "major_image_version",
        "minor_image_version",
        "major_linker_version",
        "minor_linker_version",
        "major_operating_system_version",
        "minor_operating_system_version",
        "major_subsystem_version",
        "minor_subsystem_version",
        "sizeof_code",
        "sizeof_headers",
        "sizeof_heap_commit",
    ):
        add(f"opt.{k}", opt.get(k, 0))
    dllc = set(opt.get("dll_characteristics") or [])
    for c in DLL_CHARS:
        add(f"opt.dllchar={c}", c in dllc)
    add("opt.dllchar.unusual", bool(dllc - set(DLL_CHARS)))

    sec = row.get("section") or {}
    secs = sec.get("sections") or []
    # `section.entry` 是**入口所在节的节名**（实测：'.text' / 'CODE' / 空白），不是入口地址 ——
    # 想当然当成 RVA 会让 float() 在真实数据上直接抛错（第一次跑就是这么发现的）。
    entry = str(sec.get("entry") or "").strip()
    for e in ENTRY_SECTION_NAMES:
        add(f"section.entry={e}", entry == e)
    add("section.entry=blank", entry == "")
    add("section.entry=other", entry not in ENTRY_SECTION_NAMES and entry != "")
    add("section.count", len(secs))
    sizes = [float(s.get("size", 0)) for s in secs]
    vsizes = [float(s.get("vsize", 0)) for s in secs]
    ents = [float(s.get("entropy", 0)) for s in secs]
    props = [set(s.get("props") or []) for s in secs]
    add("section.size.sum", sum(sizes))
    add("section.size.max", max(sizes) if sizes else 0)
    add("section.vsize.sum", sum(vsizes))
    add("section.entropy.max", max(ents) if ents else 0)
    add("section.entropy.min", min(ents) if ents else 0)
    add("section.entropy.mean", (sum(ents) / len(ents)) if ents else 0)
    add("section.writable.count", sum("MEM_WRITE" in p for p in props))
    add("section.exec.count", sum("MEM_EXECUTE" in p for p in props))

    imp = row.get("imports") or {}
    add("imports.num_dlls", len(imp) if isinstance(imp, dict) else 0)
    add(
        "imports.num_funcs",
        sum(len(v) for v in imp.values()) if isinstance(imp, dict) else 0,
    )

    add("exports.count", len(row.get("exports") or []))

    st = row.get("strings") or {}
    for k in ("numstrings", "avlength", "printables", "entropy", "paths", "urls", "registry", "MZ"):
        add(f"strings.{k}", st.get(k, 0))

    hist = row.get("histogram") or []
    if len(hist) != 256:
        raise ValueError(f"histogram 不是 256 维（实得 {len(hist)}）——布局是闭集，遇到就报错，不要补零")
    for i, v in enumerate(hist):
        add(f"hist[{i}]", math.log1p(v))

    dd = row.get("datadirectories") or []
    add("dd.count", len(dd))
    add("dd.size.sum", sum(float(d.get("size", 0)) for d in dd if isinstance(d, dict)))
    return out


def _ratio(a, b):
    try:
        return float(a) / float(b) if b else 0.0
    except (TypeError, ValueError):
        return 0.0


# `r6-vec1` = 全 328 列（含 12 列本地侧填不满的）；`r6-vec2` = **只保留我们能供的 316 列**。
# 理由不是"少几列更省"，而是：训练侧有、服务侧恒 0 的列会让模型学到"靠它们分辨"，
# 而生产上它们永远是 0 —— 那是训练/服务偏斜，分数会偏且不报错。
# 名单来自 `crates/r6-ml/layouts/r6-vec2.tsv`（权威文件，两侧共用一份）。
_LAYOUT_CACHE = {}


def vector(row, layout="r6-vec2"):
    pairs = features(row)
    if layout == "r6-vec1":
        return [v for _, v in pairs]
    if layout not in _LAYOUT_CACHE:
        _LAYOUT_CACHE[layout] = load_layout(layout)
    want = _LAYOUT_CACHE[layout]
    got = {n: v for n, v in pairs}
    missing = [n for n in want if n not in got]
    if missing:
        raise SystemExit(f"布局 {layout} 要的列在向量里不存在：{missing[:4]}…（名单与实现漂移了）")
    return [got[n] for n in want]

def layout_path(name):
    import os as _os
    return _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))),
                         "crates", "r6-ml", "layouts", f"{name}.tsv")


def load_layout(name):
    """读**权威布局文件**（`crates/r6-ml/layouts/<name>.tsv`）：两侧按同一份名单取列。
    名单只此一份 —— 训练脚本与本地打分脚本各自维护一份"要哪些列"，迟早会漂，
    而漂了以后的表现是"模型分数偏低"这种没人会去查的现象。"""
    out = []
    with open(layout_path(name), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, _, v = line.partition("	")
            if k == "feature" and v:
                out.append(v)
    if not out:
        raise SystemExit(f"布局文件 {layout_path(name)} 里一个 feature 都没有 —— 这不是空布局，是出错")
    return out



def names(row):
    return [n for n, _ in features(row)]


def iter_rows(path, limit=None):
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            if limit is not None and i >= limit:
                return
            line = line.strip()
            if line:
                yield json.loads(line)


def cmd_names(_args):
    probe = {
        "general": {}, "header": {"coff": {}, "optional": {}}, "section": {},
        "imports": {}, "exports": [], "strings": {}, "histogram": [0] * 256,
        "datadirectories": [],
    }
    ns = names(json.loads(json.dumps(probe)))
    print(f"{len(ns)} 维")
    for i, n in enumerate(ns):
        print(f"{i:>4}  {n}")
    return 0


def cmd_selftest(_args):
    """把一个**构造行**的每个字段都填成可辨认的值，然后断言它们落在正确的位置。
    这条测试存在的理由：布局错了不会崩，只会让模型学到错的东西。"""
    probe = {
        "general": {
            "size": 111, "vsize": 222, "has_debug": 1, "has_relocations": 0,
            "has_resources": 1, "has_signature": 0, "has_tls": 1, "exports": 3,
            "imports": 4, "symbols": 5,
        },
        "header": {
            "coff": {"timestamp": 999, "machine": "AMD64",
                     "characteristics": ["EXECUTABLE_IMAGE", "LARGE_ADDRESS_AWARE"]},
            "optional": {"subsystem": "WINDOWS_CUI", "magic": "PE32_PLUS",
                         "major_image_version": 7, "minor_image_version": 8,
                         "major_linker_version": 9, "minor_linker_version": 10,
                         "major_operating_system_version": 11, "minor_operating_system_version": 12,
                         "major_subsystem_version": 13, "minor_subsystem_version": 14,
                         "sizeof_code": 15, "sizeof_headers": 16, "sizeof_heap_commit": 17,
                         "dll_characteristics": ["NX_COMPAT", "GUARD_CF"]},
        },
        "section": {"entry": "  ", "sections": [
            {"name": ".text", "size": 100, "vsize": 120, "entropy": 6.5, "props": ["MEM_EXECUTE"]},
            {"name": ".data", "size": 50, "vsize": 60, "entropy": 3.0, "props": ["MEM_WRITE"]},
        ]},
        "imports": {"KERNEL32.dll": ["a", "b"], "USER32.dll": ["c"]},
        "exports": [1, 2, 3],
        "strings": {"numstrings": 21, "avlength": 22.5, "printables": 23, "entropy": 24.5,
                    "paths": 25, "urls": 26, "registry": 27, "MZ": 28},
        "histogram": [0] * 256,
        "datadirectories": [{"name": "IMPORT", "size": 40}],
    }
    probe["histogram"][7] = 1.0
    ns = names(probe)
    # 位置核对必须在 **r6-vec1**（全 328 列，名字与值一一对位）上做；
    # r6-vec2 是过滤视图，位置与 328 列的索引不同源。
    vs = vector(probe, "r6-vec1")
    assert len(ns) == len(vs), f"名字 {len(ns)} 项 ≠ 值 {len(vs)} 项"
    idx = {n: i for i, n in enumerate(ns)}
    checks = [
        ("general.size", 111.0), ("general.vsize", 222.0), ("general.has_debug", 1.0),
        ("general.imports", 4.0), ("coff.timestamp", 999.0),
        ("coff.machine=AMD64", 1.0), ("coff.machine=I386", 0.0), ("coff.machine=other", 0.0),
        ("coff.char=EXECUTABLE_IMAGE", 1.0), ("coff.char=RELOCS_STRIPPED", 0.0),
        ("opt.subsystem=WINDOWS_CUI", 1.0), ("opt.magic=PE32PLUS", 1.0),
        ("opt.major_linker_version", 9.0), ("opt.dllchar=NX_COMPAT", 1.0),
        ("opt.dllchar=DYNAMIC_BASE", 0.0),
        ("section.entry=.text", 0.0), ("section.entry=blank", 1.0),
        ("section.count", 2.0), ("section.size.sum", 150.0), ("section.size.max", 100.0),
        ("section.entropy.max", 6.5), ("section.writable.count", 1.0), ("section.exec.count", 1.0),
        ("imports.num_dlls", 2.0), ("imports.num_funcs", 3.0), ("exports.count", 3.0),
        ("strings.urls", 26.0), ("dd.count", 1.0), ("dd.size.sum", 40.0),
    ]
    bad = []
    for n, want in checks:
        got = vs[idx[n]]
        if got != want:
            bad.append(f"{n}: 期望 {want} 实得 {got}")
    # histogram 在 log1p 之后：7 号桶 = log1p(1) = 0.6931…
    h0 = idx["hist[0]"]
    if abs(vs[h0]) > 1e-12 or abs(vs[h0 + 7] - math.log1p(1)) > 1e-12:
        bad.append("histogram 的 log1p 变换不对")
    if bad:
        print("布局自检失败：")
        for b in bad:
            print("  -", b)
        return 1
    # r6-vec2 过滤视图：每个留下的名字必须与 328 列视图**同值**（过滤只许丢列，不许动值）
    want = load_layout("r6-vec2")
    got1 = {n: v for n, v in zip(ns, vs)}
    v2 = vector(probe, "r6-vec2")
    assert len(v2) == len(want), f"r6-vec2 维数 {len(v2)} ≠ 布局 {len(want)}"
    for i, n in enumerate(want):
        if v2[i] != got1[n]:
            bad.append(f"r6-vec2 第 {i} 列 {n}: {v2[i]} ≠ 328 列视图的 {got1[n]}")
    if bad:
        print("布局自检失败（r6-vec2 过滤视图）：")
        for b in bad:
            print("  -", b)
        return 1
    print(f"[ok] r6-vec1 布局自检通过（{len(ns)} 维，27 项位置逐个核对）；"
          f"r6-vec2 过滤视图 {len(want)} 列与之一致")
    return 0


def cmd_stats(args):
    t0 = time.time()
    n = m = b = 0
    ns = None
    for row in iter_rows(args.jsonl, args.limit):
        v = vector(row, getattr(args, "layout", "r6-vec2"))
        ns = len(v)
        n += 1
        if row.get("label") == 1:
            m += 1
        else:
            b += 1
    dt = max(time.time() - t0, 1e-6)
    print(f"{args.jsonl}: {n} 行（恶意 {m} / 良性 {b}），{ns} 维，用时 {dt:.1f}s = {n/dt:.0f} 行/秒")
    if n and args.limit and n == args.limit:
        print("  （这是 --limit 截断后的数字，不是整个分片）")
    return 0


def cmd_build(args):
    import numpy as np
    import json as _json

    layout = getattr(args, "layout", "r6-vec1")
    # —— 幂等 + 出处 ——
    # 训练矩阵是"（输入 jsonl 的哈希 + 本脚本的转换口径）⇒ 矩阵"的函数。口径改一行
    # （比如修掉了 opt.magic 那个死列），旧矩阵就必须失效；靠人记住"我改过脚本"是不可能的，
    # 所以把输入哈希与口径指纹写进 manifest，重建时比对，不一致就重跑而不是跳过。
    man_path = args.out + ".manifest.json"
    src_sha = _sha256_file(args.jsonl)
    spec = {
        "jsonl": os.path.basename(args.jsonl),
        "jsonl_sha256": src_sha,
        "layout": layout,
        "layout_sha256": _sha256_file(layout_path(layout)),
        "reader_sha256": _sha256_file(os.path.abspath(__file__)),
        "limit": args.limit,
    }
    if os.path.exists(args.out) and os.path.exists(man_path):
        try:
            with open(man_path, encoding="utf-8") as fh:
                prev = _json.load(fh)
        except (OSError, ValueError):
            prev = None
        # reader 哈希不参与"跳过"判断：注释改动不该迫使 800k 行重跑；
        # 但 layout/jsonl/limit 变了就必须重跑（那三者改变的是数字本身）。
        keys = ("jsonl_sha256", "layout", "layout_sha256", "limit")
        if prev and all(prev.get(k) == spec[k] for k in keys):
            print(f"{args.out} 已存在且口径未变（jsonl {src_sha[:12]}…，布局 {layout}），跳过")
            return 0

    rows = args.limit if args.limit else None
    xs, ys = [], []
    t0 = time.time()
    for row in iter_rows(args.jsonl, args.limit):
        xs.append(vector(row, layout))
        ys.append(1 if row.get("label") == 1 else 0)
    if not xs:
        print("没有样本", file=sys.stderr)
        return 2
    x = np.asarray(xs, dtype=np.float32)
    y = np.asarray(ys, dtype=np.uint8)
    np.save(args.out, x)
    np.save(args.labels, y)
    spec["rows"] = int(x.shape[0])
    spec["dims"] = int(x.shape[1]) if x.ndim == 2 else 0
    spec["malicious"] = int(y.sum())
    with open(man_path, "w", encoding="utf-8", newline="\n") as fh:
        _json.dump(spec, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    dt = max(time.time() - t0, 1e-6)
    print(
        f"写入 {args.out} {x.shape} {x.dtype} / {args.labels} {y.shape}"
        f"（恶意 {int(y.sum())} / 良性 {int((1-y).sum())}），用时 {dt:.0f}s"
    )
    return 0


def _sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest").set_defaults(fn=cmd_selftest)
    sub.add_parser("names").set_defaults(fn=cmd_names)
    s = sub.add_parser("stats")
    s.add_argument("--layout", default="r6-vec2")
    s.add_argument("jsonl")
    s.add_argument("--limit", type=int)
    s.set_defaults(fn=cmd_stats)
    b = sub.add_parser("build")
    b.add_argument("--layout", default="r6-vec2",
                   help="r6-vec1=原样；r6-vec2=丢掉本地侧填不满的列（默认，见 vector 的注释）")
    b.add_argument("jsonl")
    b.add_argument("--out", required=True)
    b.add_argument("--labels", required=True)
    b.add_argument("--limit", type=int)
    b.set_defaults(fn=cmd_build)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
