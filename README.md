# Ring6 分析引擎

一个 Windows 恶意软件**静态分析引擎**的源码。给它一个文件，它输出一份判决：档位、分数、
每一层各自看到了什么、以及**为什么**。

它不是"一个 if 分数 > 阈值就拦"的分类器。它把"谁说、说了多硬的话、这话能不能被攻击者
单方面改掉"这三件事拆开算，最后在一个函数里合并。设计文档见 [`docs/DESIGN.md`](docs/DESIGN.md)。

> **许可先读**：本仓库是**源码可见（source-available）**，不是 OSI 开源。
> 可以读、可以克隆、可以编译、可以学、可以提 PR；不可以商用、不可以再分发修改版。
> 全文见 [`LICENSE`](LICENSE)；产品安装包与二进制发行物另见 [`EULA.md`](EULA.md)。

---

## 这个仓库有什么

| 层 | crate | 作用 |
|---|---|---|
| L0 | `r6-filemagic` | 文件类型识别与容器展开，不依赖任何第三方库 |
| L0 | `r6-archive` `r6-inflate` `r6-zipcrypto` `r6-lzx` `r6-cfb` | 自研解码器：gzip/xz/bzip2/7z、DEFLATE、zip 传统加密、LZX(CAB)、OLE2 |
| L0 | `r6-mime` `r6-lnk` | EML/MIME 与 Shell Link 解析 |
| L1/L2 | `r6-sig` | 精确哈希、字面串（Aho-Corasick）、白名单三级签名底座 |
| L2 | `r6-pe` | 对畸形镜像零 panic 的 PE 解析，异常本身作为可打分信号 |
| L3 | `r6-ml` | 版本化特征布局、定点整数 GBDT、校准表、可解释 Top-K |
| L4 | `r6-emu` | 无进程创建的受控仿真：把解壳后的代码摊开给静态层看 |
| L5 | `r6-il` | 托管代码（.NET）静态摘要：CLI 元数据 → 调用图 → sink 归类 |
| L6 | `r6-trace` | 行为轨迹契约：原子事件白名单、有界进程谱系、短链匹配 |
| L9 | `r6-script` | 脚本/文档启发：去混淆、解码链、可测的分数信号 |
| L10 | `r6-engine` | 编排 + 判决融合（唯一有权决定动作档的地方） |
| — | `r6-types` | 单一真源：`Layer` / `Score` / `Evidence` / `Verdict` / CARO 命名 |
| — | `r6-evidence` `r6-adapt` `r6-eval` | 追加式哈希链账本、端侧可学习量、评测与门禁 |

## 这个仓库没有什么

- **内核驱动**（minifilter）与产品外壳（UI、安装包、更新通道）不在这里。
- **训练脚本与语料治理流水线**不在这里。
- **测试用的真实样本**不在这里 —— 也不在任何发行物里。

规则包与模型在这里（`content/`）：`enforce_v8.rules` 20,112 条、`r6-vec1280-v13.mod` 420 棵树、
`.cal` 校准表、`benign_allowlist.tsv`。它们是**参数**，不是代码：装载期校验、可整体缺席、
可逐层关停。把它们放在仓库里，是为了让"克隆下来就能跑出判决"成立 —— 否则读者只能读代码，
无法验证任何一条纪律是否真的生效。

> 规则包里的注释被清理过（删掉了指向本地语料的路径标注），因此它的 sha256 与发行物内容包
> 不完全相同；规则条数与解析结果一致（注释不参与解析）。模型与校准表的字节与发行物相同：
> `d90cc429…` / `3f157094…`。

## 跑一下

```bash
cargo run --release -p r6-engine --example scan_one -- C:/Windows/System32/notepad.exe
```

对着一个截断的 PE 跑，你会看到分层判决长什么样：

```text
档位    Prompt
分数    439‰
主责层  L3
证据    13 条
  · ModelFeatures { … } — 概率 729‰ → 校准贡献 300‰（锚点 20‰→30、…、cap 400‰）
  · Anomaly { code: "pe.section_raw_beyond_eof", mutable: false } — …
```

模型给到 729‰，最终只贡献 300‰，总分停在询问档而不是阻断档 —— 这就是 §5.2
那条"cap 必须小于阻断门槛"在运行时的样子。**能力在内容里，纪律在代码里。**

## 判决是怎么做出来的

四句话，都可以在代码里逐条对上：

1. **只有精确级证据够资格阻断**。已知恶意哈希、高权重字面串、云轨精确命中 —— 这些是
   `Strength::Definitive`。结构异常、模型输出、弱字面串是 `Indicative`，单独最高只到询问档。
2. **只靠攻击者可改字段撑起来的分数封顶 60‰**（`MUTABLE_ONLY_CAP`）。改段名、清时间戳、
   抹校验和，刷不动分 —— 这个上限在三个地方共用同一个常量，不靠各层自觉。
3. **ML 永远不单独阻断**。模型贡献经校准表压到 400‰ 以下；它能在别的证据已经指向恶意时
   加权，不能自己制造阻断。模型给的原始概率仍会保留在证据里，供高置信路径使用。
4. **融合是同层取最大，不是跨层加权求和**。堆十条弱证据不会凑出一条强结论；
   共识阻断要求至少两个可解释层，且数学上够格的第二层才算数。

第 1 条有个必须承认的代价：单条 `Definitive` 规则就阻断，在决策论上是**有意的高召回取舍**，
不是数学上成立的判决。`r6-engine/src/fuse.rs` 里把这件事写成了常量注释，附了 LLR 对账 ——
防止未来的维护者把 500 这数字当成"经过论证的精确阈值"。

## 构建

```bash
cargo build --release
cargo test --workspace
```

需要 Rust 1.89+。Windows 上是主要目标平台，但解析层与融合层不含平台专有调用。

跑测试时看到 `[not-run]` 是**正常**的：需要真实样本的用例在没有样本时会打印这行并返回，
不会被记成通过。这是刻意的 —— 没跑成 ≠ 跑过。要看某个用例，按它提示的环境变量指样本：

```bash
R6_SAMPLE_DISGUISED_INSTALLER=/path/to/sample.exe cargo test -p r6-engine --test embedded_pe
R6_SAMPLE_CRYPTO_RANSOM=/path/to/sample.exe cargo test -p r6-engine --test crypto_chain_probe
```

归档解码器的对账夹具（7z/xz/zstd/AES-zip）因为明文取自真实样本语料，**不随源码分发**，
对应测试标了 `#[ignore]`。`cargo test` 会显示它们为 ignored，而不是 passed。自备样本后
按各测试文件头部注释的说明生成夹具即可复跑。

## 阅读顺序

如果只读三处：

1. `crates/r6-types/src/verdict.rs` —— 档位、分数、层的定义，以及"为什么用定点整数"。
2. `crates/r6-engine/src/fuse.rs` —— 整个项目唯一决定动作档的函数，四条硬约束写在文件头。
3. `crates/r6-ml/src/calibration.rs` —— 模型输出如何被压成"只能加权、不能定案"。

## 已知在本机为红的门禁

诚实起见列在这里，而不是让第一个 clone 的人自己去踩：

1. **真实语料误报门禁**（`r6-engine --test real_corpus`、`r6-eval` 的 `corpus::tests`）
   在作者当前 Windows 版本上是**红**的：11 件 System32 文件被推到询问档（V2，333–464 分），
   全部止于 `pe.data_section_high_entropy`、`pe.section_rwx`+`pe.missing_guard_cf` 这几条
   结构信号，**无一进阻断档**。这是真实的误报待归因项（新系统文件的数据段熵值偏高、
   老驱动仍有 RWX 节），不是测试写错。标 `#[ignore]` 是为了让 `cargo test` 的红色只代表
   "新引入的破坏"，而不是"一台已知有问题的机器"。去掉 ignore 即可复现。

2. **异常目录对账**（`r6-pe --test pdata_oracle`）：期望值由 `dumpbin /UNWINDINFO` 在特定
   系统版本上生成，系统更新后 `user32.dll`/`tcpip.sys`/`afd.sys` 换版本，期望值就过期。
   重新生成即可，与解析器无关。

3. **归档解码器的对账夹具**不随源码分发（明文取自真实样本语料），对应测试标 `#[ignore]`。

## 致谢

**SevenEngine** —— 这个引擎的 1220 维特征布局与最初的模型设计，借鉴了这位开发者的工作。

`r6-vec1220`（以及后来在它上面加列得到的 `r6-vec1280`）的 1220 列定义，
是在逐行阅读他的 Python 实现 `SevenEngine.py` 之后整理规范化的：列名、列序、
每列语义都沿用他的口径，我们没有另起一套。项目启动阶段那一版模型的权重与训练矩阵，
同样借鉴了他的成果。

后续版本（v5 起）都在本项目语料上重训，但布局始终与那份定义**逐列同义同序**：
布局一漂，名字表、抽取器与模型就会静默错配 —— 不报错，只是分数整体偏掉。

这份东西是他先做出来的。没有它，这个引擎的 ML 层不会是现在的形状。

## 第三方组件

本仓库**不含任何第三方源码副本**，也不在此转载各组件的许可证全文。构建时依
`Cargo.lock` 记录的 61 个 crates.io 依赖各自原有的许可证获取（见 [`LICENSE`](LICENSE)
第 4 条）；下表只声明每个组件在其锁定版本上适用的许可证。

SPDX 表达式逐一取自各 crate **已发布 manifest 的 `license` 字段**：54 个读自本地已解包的
registry 源码，7 个（`js-sys`、`nix`、`r-efi` 与 4 个 `wasm-bindgen*`）取自 crates.io API
对锁定版本的记录。核实日期 2026-12-24。

> 许可证随版本可变，近年不乏中途改证的 crate，所以这里按 `Cargo.lock` 的锁定版本记录，
> 不写成“某 crate 就是 MIT”。`A OR B` 型表达式由使用者择一遵守；同一双重许可在各
> manifest 中有 `MIT OR Apache-2.0`、`Apache-2.0 OR MIT`、`MIT/Apache-2.0` 三种写法，
> 实质相同，此处按原文保留。

**MIT OR Apache-2.0** —— 38 个

`aes 0.9.4`、`bitflags 2.13.2`、`block-buffer 0.12.1`、`bumpalo 3.20.3`、`cfg-if 1.0.5`、
`cipher 0.5.2`、`cpubits 0.1.1`、`cpufeatures 0.3.1`、`crc 3.4.0`、`crc-catalog 2.5.0`、
`crc32fast 1.5.3`、`crypto-common 0.2.2`、`digest 0.11.3`、`flate2 1.1.10`、
`getrandom 0.4.3`、`hashbrown 0.17.1`、`hmac 0.13.0`、`hybrid-array 0.4.15`、`inout 0.2.6`、
`js-sys 0.3.106`、`libc 0.2.191`、`log 0.4.34`、`once_cell 1.21.4`、`pbkdf2 0.13.0`、
`proc-macro2 1.0.107`、`quote 1.0.47`、`rustversion 1.0.23`、`sha1 0.11.0`、`syn 2.0.119`、
`syn 3.0.9`、`typed-path 0.13.0`、`typenum 1.20.1`、`wasm-bindgen 0.2.129`、
`wasm-bindgen-macro 0.2.129`、`wasm-bindgen-macro-support 0.2.129`、
`wasm-bindgen-shared 0.2.129`、`windows-link 0.2.1`、`windows-sys 0.61.2`

**Apache-2.0 OR MIT** —— 7 个

`cmov 0.5.4`、`const-oid 0.10.3`、`ctutils 0.4.8`、`equivalent 1.0.3`、`indexmap 2.14.2`、
`zeroize 1.9.2`、`zeroize_derive 1.5.0`

**MIT** —— 7 个

`cfg_aliases 0.2.2`、`lzma-rs 0.3.0`、`nix 0.31.3`、`ruzstd 0.9.1`、`simd-adler32 0.3.10`、
`twox-hash 2.1.5`、`zip 9.8.0`

**Unlicense OR MIT** —— 2 个

`byteorder 1.5.0`、`memchr 2.8.3`

**(MIT OR Apache-2.0) AND Unicode-3.0** —— 1 个

`unicode-ident 1.0.27`

**Apache-2.0** —— 1 个

`zopfli 0.8.4`

**CC0-1.0 OR MIT-0 OR Apache-2.0** —— 1 个

`constant_time_eq 0.6.1`

**MIT OR Apache-2.0 OR LGPL-2.1-or-later** —— 1 个

`r-efi 6.0.0`

**MIT/Apache-2.0** —— 1 个

`bzip2-rs 0.1.2`

**Zlib** —— 1 个

`zlib-rs 0.6.8`

**Zlib OR Apache-2.0 OR MIT** —— 1 个

`tinyvec 1.13.3`

**发行二进制时的额外义务**：本清单不是许可文本的转载。MIT 类要求随分发物保留版权声明
与许可证文本，Apache-2.0 还要求附带 `NOTICE`；官方 Windows 安装包与 Release 附件内仍需
带真实的许可证全文，见 [`EULA.md`](EULA.md) 第 8 条。

**本表覆盖不到的一项**：`## 致谢` 所述的 SevenEngine 特征布局与初版模型设计不属于构建
依赖，不经 `Cargo.lock` 引入，故不在上表内；其使用口径以该节说明为准。
## 关于注释里的 `§` 编号

源码注释里大量出现 `§7.10`、`§8.1z` 这类编号。它们是设计文档的章节锚点：
[`docs/DESIGN.md`](docs/DESIGN.md) 在相关小节标题上标了同一个编号。编号在文档里找不到，
说明那一节未公开——涉及检测资产或语料治理的内容不属于本仓库。

保留这些编号而不是删掉，是因为注释的价值在于**能被追到出处**：
"这里为什么加这条闸"如果能追到一节设计论证，它就不是一句孤立的断言。

## 相关

- 设计文档：[`docs/DESIGN.md`](docs/DESIGN.md)
- 最终用户许可协议（二进制发行物）：[`EULA.md`](EULA.md)
