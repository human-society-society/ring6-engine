# Ring6 分析引擎

一个 Windows 恶意软件**静态分析引擎**的源码。给它一个文件，它输出一份判决：档位、分数、
每一层各自看到了什么、以及**为什么**。

它不是"一个 if 分数 > 阈值就拦"的分类器。它把"谁说、说了多硬的话、这话能不能被攻击者
单方面改掉"这三件事拆开算，最后在一个函数里合并。设计文档见 [`docs/DESIGN.md`](docs/DESIGN.md)。

> **许可先读**：本仓库是**源码可见（source-available）**，不是 OSI 开源。
> 可以读、可以克隆、可以编译、可以学、可以提 PR；不可以商用、不可以再分发修改版。
> 全文见 [`LICENSE`](LICENSE)。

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

## 关于注释里的 `§` 编号

源码注释里大量出现 `§7.10`、`§8.1z` 这类编号。它们是设计文档的章节锚点：
[`docs/DESIGN.md`](docs/DESIGN.md) 在相关小节标题上标了同一个编号。编号在文档里找不到，
说明那一节未公开——涉及检测资产或语料治理的内容不属于本仓库。

保留这些编号而不是删掉，是因为注释的价值在于**能被追到出处**：
"这里为什么加这条闸"如果能追到一节设计论证，它就不是一句孤立的断言。

## 相关

- 产品站点：<https://1973911.xyz/ring6/>
- 最终用户许可协议（针对二进制发行物）：<https://1973911.xyz/ring6/license/>
- 设计文档：[`docs/DESIGN.md`](docs/DESIGN.md)
