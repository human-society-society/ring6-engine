#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""r6-vec1 的**本地侧**实现（迁移测量的第一步）：用 `tools/pe_oracle.py` 的独立解析
把本机 PE 算成 328 维，再拿 EMBER 训出来的 GBDT 打分。

为什么必须先说清"这份数还不是产品数"：`r6-vec1` 的布局是从 EMBER 的**原始特征字典**推出来的，
而本机侧我们手上的独立解析器（pe_oracle）**填不满**其中几列 —— 例如 `strings.*`（需要自己抽字符串）、
`opt.sizeof_code`/`sizeof_heap_commit`、`general.symbols`。这些列在训练集里非零、在本地侧是 0，
构成**训练/服务偏斜**：分数会偏低或偏高，且**不会报错**。
所以这个脚本的产出被明确标成"带偏斜的初步迁移数"，并且把"填不满的列数"一起打出来 ——
不许把这一栏藏起来，否则这份分数就会被当成产品的检出率。

用法：
  python tools/vec1_oracle.py score --model .corpus/train/vec1/gbdt_v2_full.txt <文件>...
  python tools/vec1_oracle.py vector <文件>          # 打印 328 维与非零列数
"""

import argparse
import importlib.util
import math
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_HERE = os.path.dirname(os.path.abspath(__file__))


def load_oracle():
    spec = importlib.util.spec_from_file_location("pe_oracle", os.path.join(_HERE, "pe_oracle.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# 机器类型 → EMBER 名称（训练侧的字符串来自 LIEF；这里是按位值反查的那一份）。
# 曾有一个 0x4C→"I386" 的条目：0x4C 不是任何 PE 机器类型，LIEF 对它只会给 '???'（→other）。
# 复刻一个不存在的映射只会让这一列在**没人会遇到的输入上**与训练口径不一致，删掉。
MACHINES = {0x14C: "I386", 0x8664: "AMD64", 0xAA64: "ARM64"}
COFF_CHARS = {
    "CHARA_32BIT_MACHINE": 0x0100,
    "EXECUTABLE_IMAGE": 0x0002,
    "LARGE_ADDRESS_AWARE": 0x0020,
    "RELOCS_STRIPPED": 0x0001,
    "DLL": 0x2000,
}
DLL_CHARS = {
    "NX_COMPAT": 0x0100,
    "DYNAMIC_BASE": 0x0040,
    "GUARD_CF": 0x4000,
    "HIGH_ENTROPY_VA": 0x0020,
    "NO_SEH": 0x0400,
}
SUBSYSTEMS = {2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 1: "NATIVE", 10: "EFI_APPLICATION"}
ENTRY_SECTION_NAMES = [".text", "CODE"]

# 本地侧填不满的列（训练侧非零、本地恒 0）—— 它们就是偏斜的来源，逐条列出来
UNFILLED = (
    ["general.symbols", "general.has_debug"]
    + [f"strings.{k}" for k in
       ("numstrings", "avlength", "printables", "entropy", "paths", "urls", "registry", "MZ")]
    + ["opt.sizeof_code", "opt.sizeof_heap_commit"]
)


def vector_from_parse(data, o, layout="r6-vec3"):
    """按布局文件的**同一顺序**产出向量。默认 r6-vec3（316 维）：那 12 列本地侧供不了，
    与其填 0 冒充，不如从布局里去掉 —— 见 crates/r6-ml/layouts/r6-vec3.tsv 的头注释。

    **只给当前口径产向量**（2026-10-20，§8.1zj）。`r6-vec2` / `r6-vec1` 这两个标签意味着
    **整文件**字节直方图，而本工具现在数的是节区原始数据 —— 拿这段代码去填那两个名字，
    产出的就是"同名、同序、不同义"的矩阵，正是本项目最防不了的那类训练/服务偏斜。
    要复算 2026-10-20 之前的历史读数（§8.1c/§8.1g 的 AUC），请检出当时的提交。
    """
    if layout != "r6-vec3":
        raise ValueError(
            f"本工具的直方图口径是 r6-vec3（只覆盖节区原始数据），不给 {layout} 产向量："
            "那两个标签意味着整文件直方图，同名同序不同义 ⇒ 矩阵与布局名不符。"
            "要复算历史读数，检出 2026-10-20 之前的提交来跑。"
        )

    out = []
    add = out.append
    dirs = o.get("dirs") or [{}] * 16

    def dir_size(i):
        try:
            return int(dirs[i].get("size", 0))
        except (IndexError, TypeError):
            return 0

    secs = o.get("sections") or []
    imports = o.get("imports") or {}
    exports = o.get("exports") or []
    # 展平后的导入函数总数。EMBER 训练侧 `general.imports` = len(lief.imported_functions)
    # 就是这个数（**不是 DLL 数**）—— 服务侧曾把 DLL 数填进这一列，而训练侧同一列是函数总数
    # （几百对几十），是"分数偏低且不报错"的典型偏斜。实测依据见 ember_reader 的对账注释。
    n_funcs = 0
    if isinstance(imports, dict):
        for v in imports.values():
            n_funcs += len(v) if hasattr(v, "__len__") else 0
    elif isinstance(imports, list):
        for d in imports:
            n_funcs += len(d.get("funcs", [])) if isinstance(d, dict) else 0

    add(float(o.get("file_len", len(data))))
    add(float(o.get("size_of_image", 0)))
    add(0.0)  # has_debug：独立解析器不给 → 填不满（计入 UNFILLED）
    add(1.0 if dir_size(5) else 0.0)  # BASE_RELOCATION
    add(1.0 if dir_size(2) else 0.0)  # RESOURCE
    add(1.0 if o.get("cert_signed") else 0.0)
    add(1.0 if (dir_size(9) or o.get("tls_callbacks")) else 0.0)  # TLS
    # EMBER: len(binary.exported_functions) —— EAT 条目数（LIEF 对序号导出补名之后仍是同一长度）
    add(float(exports.get("num_functions", 0)) if isinstance(exports, dict) else 0.0)
    add(float(n_funcs))
    add(0.0)  # symbols → 填不满
    size, vsize = o.get("file_len", 0), o.get("size_of_image", 0)
    add(float(size) / float(vsize) if vsize else 0.0)

    add(float(o.get("timestamp", 0)))
    machine = MACHINES.get(o.get("machine", 0), "")
    for m in ("I386", "AMD64", "ARM64", "MSIL"):
        add(1.0 if machine == m else 0.0)
    add(1.0 if machine not in ("I386", "AMD64", "ARM64", "MSIL") else 0.0)
    chars = int(o.get("characteristics", 0))
    for name, bit in COFF_CHARS.items():
        add(1.0 if chars & bit else 0.0)
    add(1.0 if chars & ~sum(COFF_CHARS.values()) else 0.0)

    sub = int(o.get("subsystem", 0))
    for s in (2, 3, 1, 10):
        add(1.0 if sub == s else 0.0)
    add(1.0 if sub not in SUBSYSTEMS else 0.0)
    add(1.0 if o.get("pe32plus") else 0.0)
    # 可选头的版本/尺寸字段：由 pe_oracle 直接读头（偏移 PE32/PE32+ 相同）。
    # 这 8 列曾经被硬写成 0（"独立解析器不给"），而训练侧是有真值的（major_subsystem_version
    # 实测以 4/5/6 为主）—— 那是服务侧的偏斜，不是"布局取舍"。
    for k in ("major_image_version", "minor_image_version", "major_linker_version",
              "minor_linker_version", "major_operating_system_version",
              "minor_operating_system_version", "major_subsystem_version",
              "minor_subsystem_version"):
        add(float(o.get(k, 0) or 0))
    add(0.0)  # sizeof_code → 填不满
    add(float(o.get("size_of_headers", 0)))
    add(0.0)  # sizeof_heap_commit → 填不满
    dllc = int(o.get("dll_characteristics", 0))
    for name, bit in DLL_CHARS.items():
        add(1.0 if dllc & bit else 0.0)
    add(1.0 if dllc & ~sum(DLL_CHARS.values()) else 0.0)

    # 入口所在节：取**入口 RVA 落在哪个节**（节范围 = max(VirtualSize, SizeOfRawData)，
    # 与 r6-pe::section_at_rva 同口径）；不在任何节里就是 blank。
    #
    # 为什么不用"兜底取第一个可执行节"：EMBER 训练集实测 blank 占 16.8%（4000 件里 671），
    # 而兜底口径下 blank 只可能是"一个可执行节都没有"（本机良性语料实测只剩 2.2%）——
    # 与训练数据对不上。为什么不把入口当文件偏移（当年 old-LIEF 的写法）：本机实测两种
    # 口径的 blank 率几乎一样（良性 14.9% vs 16.1%），证据不足以让人去复刻一个解析器 bug；
    # 取正确语义，同时把"训练集 blank 大多来自 EP 不在任何节（多为 EP=0 的资源 DLL）"这层
    # 含义保住。实测见 tools/entry_probe.py 的表。
    entry_sec = ""
    ep = int(o.get("entry_point_rva", 0))
    for s in secs:
        try:
            span = max(int(s.get("vsz", 0)), int(s.get("rsz", 0)))
            if span > 0 and int(s.get("va", 0)) <= ep < int(s.get("va", 0)) + span:
                entry_sec = str(s.get("name", "")).strip()
                break
        except (TypeError, ValueError):
            continue
    for e in ENTRY_SECTION_NAMES:
        add(1.0 if entry_sec == e else 0.0)
    add(1.0 if entry_sec == "" else 0.0)
    add(1.0 if entry_sec not in ENTRY_SECTION_NAMES and entry_sec != "" else 0.0)
    add(float(len(secs)))
    # 节的尺寸/熵/属性：键名与 pe_oracle 的节字典一致（rsz/vsz/entropy/chars）。
    # 这一块曾经读了不存在的键（rawsize/vsize/props），于是 8 列（size.sum/size.max/vsize.sum/
    # entropy.max/min/mean/writable/exec）对**所有文件**恒 0 —— 键名漂移的那种静默失效。
    sizes = [float(s.get("rsz", 0) or 0) for s in secs]
    vsizes = [float(s.get("vsz", 0) or 0) for s in secs]
    ents = [float(s.get("entropy", 0) or 0) for s in secs]
    chars = [int(s.get("chars", 0) or 0) for s in secs]
    add(sum(sizes))
    add(max(sizes) if sizes else 0.0)
    add(sum(vsizes))
    add(max(ents) if ents else 0.0)
    add(min(ents) if ents else 0.0)
    add((sum(ents) / len(ents)) if ents else 0.0)
    add(float(sum(1 for c in chars if c & 0x80000000)))  # MEM_WRITE
    add(float(sum(1 for c in chars if c & 0x20000000)))  # MEM_EXECUTE

    add(float(len(imports) if hasattr(imports, "__len__") else 0))  # imports.num_dlls
    add(float(n_funcs))  # imports.num_funcs（与训练侧 general.imports 同值，见上）
    add(float(exports.get("num_functions", 0)) if isinstance(exports, dict) else 0.0)
    for _ in range(8):
        add(0.0)  # strings.* → 填不满
    import math

    # 口径：只覆盖节区原始数据（不是整个文件）。改这一处必须同时改 Rust 的
    # `crates/r6-ml/src/vec2.rs`，否则 `tests/vec2_oracle.rs` 的逐列对账会当场红 ——
    # 那条门就是为了抓这种"两侧各自改一处"而存在的。
    hist = content_hist(data, secs)
    for v in hist:
        add(math.log1p(v))
    # 数据目录：EMBER 训练侧取 LIEF 的 15 项（reserve 那第 16 项不在其中，实测 4000/4000 全是 15）。
    # 服务侧曾写死 len(dirs)=16 并合计 16 项 —— dd.count 对每个文件都偏 +1，dd.size.sum 多算一项。
    nd = min(int(o.get("number_of_rva_and_sizes", 0) or 0), 15)
    add(float(nd))
    add(float(sum(int(d.get("size", 0) or 0) for d in dirs[:nd] if isinstance(d, dict))))

    names_all = _names_probe(o)
    # zip 对长度不齐是**静默截断**：多出来的值被丢掉、少一个就整体错位一个位置，
    # 而按名字取列的结果照样是一组"看起来正常"的数。宁可在这里炸。
    assert len(out) == len(names_all), (
        f"值序列 {len(out)} 项与名字序列 {len(names_all)} 项不齐 —— "
        "有人在一边加了列（名字与值同源的纪律被打破）"
    )
    want = load_layout(layout)
    got = dict(zip(names_all, out))
    return [got[n] for n in want]


def _names_probe(o):
    """用同一段代码产出的名字序列（名字与值同源，避免两处错位）。"""
    probe = {"general": {}, "header": {"coff": {}, "optional": {}}, "section": {},
             "imports": {}, "exports": [], "strings": {}, "histogram": [0] * 256,
             "datadirectories": []}
    return _names_of(probe)


_NAMES = None


def _names_of(row_probe):
    global _NAMES
    if _NAMES is None:
        import importlib.util as _iu, os as _os
        spec = _iu.spec_from_file_location("er", _os.path.join(_HERE, "ember_reader.py"))
        mod = _iu.module_from_spec(spec); spec.loader.exec_module(mod)
        _NAMES = mod.names(row_probe)
    return _NAMES


def content_ranges(secs, file_len):
    """节区原始数据的**去重叠并集**，与 Rust 侧 `vec2::content_ranges` 同一口径（§8.1zj）。

    直方图从"整个文件"改成"只覆盖节区原始数据"：整文件口径把 overlay（节区之后的尾部数据）
    也算进 256 个桶，于是"末尾追加 16 KB 伪随机字节"这种零技巧的动作会推开全部 256 列
    （实测平均每对 260.8 列）。三条规则一条都不能省：
    - 排序后合并重叠：两个节指向同一段字节时只数一次（否则节头是自由位，重叠可以把
      攻击者对直方图的影响放大 N 倍）；
    - 按文件长度夹住：`rsz` 吹到远超文件末尾是真实存在的畸形；
    - `rsz == 0` 与完全落在文件外的节丢掉：空节没有盘上对应物。
    """
    rs = []
    for s in secs:
        if not isinstance(s, dict):
            continue
        ptr = int(s.get("raw", 0) or 0)
        rsz = int(s.get("rsz", 0) or 0)
        if rsz <= 0:
            continue
        end = min(ptr + rsz, file_len)
        if ptr < end:
            rs.append((ptr, end))
    rs.sort()
    out = []
    for start, end in rs:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def byte_hist(data):
    h = [0] * 256
    for b in data:
        h[b] += 1
    return h


def content_hist(data, secs):
    """按节区口径数直方图（与 `vec2::extract` 同名同义，两侧共用这一份定义）。"""
    h = [0] * 256
    for s, e in content_ranges(secs, len(data)):
        for b in data[s:e]:
            h[b] += 1
    return h


def read_pe(path, layout="r6-vec3"):
    oracle = load_oracle()
    with open(path, "rb") as fh:
        data = fh.read()
    oracle.TOOFF = oracle.make_mapper(data)
    oracle.SECS = []
    o = oracle.parse(data)
    if not o.get("ok"):
        return None, o.get("err")
    return vector_from_parse(data, o, layout), None


def read_pe_bytes(data, layout="r6-vec3"):
    """与 [`read_pe`] 同口径，但**入参是字节而不是路径**。

    存在的理由：MalwareBazaar 的样本只以口令 zip 形式存在，而本项目的纪律是
    "明文压缩包之外不落裸字节"。有了这个入口，特征可以在**内存里**从
    `7z x -so` 的 stdout 直接算出来 —— 明文不经过文件系统，
    也就不存在"宿主上多出一批 .exe"这件事。
    """
    oracle = load_oracle()
    oracle.TOOFF = oracle.make_mapper(data)
    oracle.SECS = []
    o = oracle.parse(data)
    if not o.get("ok"):
        return None, o.get("err")
    return vector_from_parse(data, o, layout), None


def cmd_vector(args):
    v, err = read_pe(args.file)
    if v is None:
        print(f"{args.file}: 解析失败 {err}", file=sys.stderr)
        return 2
    nz = sum(1 for x in v if x)
    print(f"{args.file}: {len(v)} 维，非零 {nz} 列，其中本地填不满 {len(UNFILLED)} 列恒 0")
    return 0


def dump_fixed(files, layout="r6-vec3"):
    """逐文件打印**定点整数**列（×1000，`floor(x*1000+0.5)`），供 r6-ml 的 Rust 侧
    逐列对账（tests/vec2_oracle.rs）。格式：path<TAB>name=value<TAB>name=value…

    为什么打印整数而不是浮点：Rust 侧拿到的是定点整数，比的就该是同一个东西。
    取整用 half-up（`math.floor(x*1000+0.5)`），对非负数与 Rust 的 `f64::round` 逐位一致 ——
    若用 Python 内置 `round`（banker's rounding），恰在 .5 上的值会比 Rust 少 1，
    那不是"两侧语义不同"的证据，却会让门永远红。
    """
    names = load_layout(layout)
    for path in files:
        v, err = read_pe(path, layout)
        if v is None:
            print(f"# {path}: 解析失败 {err}", file=sys.stderr)
            continue
        cols = "\t".join(f"{n}={int(math.floor(x * 1000 + 0.5))}" for n, x in zip(names, v))
        print(f"{path}\t{cols}")
    return 0


def cmd_score(args):
    import lightgbm as lgb

    booster = lgb.Booster(model_file=args.model)
    print(f"模型 {args.model}（{booster.num_trees()} 棵树）")
    layout = getattr(args, "layout", "r6-vec3")
    print("布局 r6-vec3：316 列**全部由本地侧供应**（那些填不满的列已经从布局里去掉了）"
          "⇒ 无训练/服务偏斜。别的布局名一律拒产向量，理由见 vector_from_parse 的文档。")
    print("（--model 要的是 **LightGBM 原生模型文本**，不是我们导出的 .mod：这条路径"
          "刻意走 LightGBM 自己，用来验证本地向量喂进去的效果）")
    for path in args.files:
        v, err = read_pe(path, getattr(args, "layout", "r6-vec3"))
        if v is None:
            print(f"  {os.path.basename(path):<40} 解析失败 {err}")
            continue
        p = float(booster.predict([v])[0])
        print(f"  {os.path.basename(path):<40} p={p:.4f}")
    return 0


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


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--model", required=True)
    s.add_argument("--layout", default="r6-vec3")
    s.add_argument("files", nargs="+")
    s.set_defaults(fn=cmd_score)
    v = sub.add_parser("vector")
    v.add_argument("file")
    v.set_defaults(fn=cmd_vector)
    d = sub.add_parser("dump-fixed", help="逐列打印定点整数（×1000），供 Rust 侧对账")
    d.add_argument("--layout", default="r6-vec3")
    d.add_argument("files", nargs="+")
    d.set_defaults(fn=lambda a: dump_fixed(a.files, a.layout))
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
