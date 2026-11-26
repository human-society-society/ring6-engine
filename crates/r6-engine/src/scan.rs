//! 本地轨编排（报告 §7.1 的 L0–L2 段、§7.6 的 S1/S2/S7 裁决、§2.1 的容器两跳展开）。
//!
//! 这一层只做三件事：**路由**（L0 识别决定后面走哪条管线）、**取结论**（把各层产出换成
//! [`Contribution`]）、**聚合**（容器成员压成一条贡献上抛）。它不做判决 —— 判决在 [`fuse`]。
//!
//! 两条刻意的设计：
//! - **引擎不读时钟**：`now`/`ts_ms`/`seq` 全部由调用方注入。同一输入必须永远得到同一判决，
//!   否则 §7.10 的回溯重放与 §11 的回滚定位都无从谈起。
//! - **成员不继承放行身份**：容器成员的扫描上下文里 `signer`/`path_class` 一律置空。
//!   Authenticode 覆盖的是外层文件整体，而 S7 的 `path_class` 指的是宿主路径 ——
//!   让内层继承它等于"合法安装包给自己携带的载荷发白名单"。

use std::borrow::Cow;

use r6_filemagic as fm;
use r6_hash::{sha256, Sha256};
use r6_pe::{PeView, SignalCode};
use r6_sig::{Features, SigSet};
use r6_types::verdict::{Layer, Score};
use r6_types::{ContentVersion, Detection, Evidence, EvidenceKind, FileRef};

use crate::dde;
use crate::fuse::{
    self, Admission, Contribution, FusePolicy, Fused, Strength, STRONG_LITERAL_WEIGHT,
};

/// 识别为 PE 但结构坏到解析不出头 —— 现实中只有畸形/被截断/故意对抗的样本会这样。
pub const W_PE_UNPARSEABLE: u16 = 150;
/// 容器成员名是绝对路径或含 `..`（zip-slip）。到不了阻断档：这是"值得追问"而非"确定恶意"。
pub const W_PATH_TRAVERSAL: u16 = 300;
/// 弱字面串合计上限。多条弱规则叠加也不该把文件顶进阻断档 —— 那是 §7.10 第 2 条的另一种写法。
pub const MAX_WEAK_LITERAL_SUM: u16 = 400;
/// 单次扫描最多采信多少条精确级字面串命中（敌意样本可以用一条规则刷满命中数）。
pub const MAX_STRONG_HITS: usize = 8;
/// 因 [`MAX_STRONG_HITS`] 上限而**没进融合**的规则名，最多留多少个。
///
/// 这些名字不影响判决，只为"良性过滤要看得见全部命中"服务。名字表本身也要有界：
/// 敌意样本可以命中上万条规则，名字表不能跟着变成内存放大面。
pub const MAX_CAPPED_RULE_NAMES: usize = 4096;
/// 本对象命中的规则名上限（`Scanned::rule_hit_names`）。名字表也要有界：敌意输入
/// 可以让一个文件命中上万条规则，名字表不能因此变成内存放大攻击。
pub const MAX_RULE_HIT_NAMES: usize = 4096;
/// 单次扫描里**所有层**的成员总数上限（含嵌套）。
///
/// 为什么需要全局预算：嵌套深度变成 2 之后，一个 512 成员的 zip 里每再套一个 512 成员的 zip
/// 就是 26 万次扫描 —— 单层上限管不住乘法。预算按"已经进账本的成员数"算，
/// 超了就停止继续展开并记账（不是静默截断）。
pub const MAX_TOTAL_MEMBERS: usize = 2048;
/// 单次扫描里**所有成员解压后字节之和**的上限（含嵌套）。
///
/// 为什么成员计数不够：2048 个成员 × 16 MiB 单项上限 = 32 GiB —— 一份 64 MiB 的输入
/// 能把引擎按约 500 倍放大（deflate 的合法极限约 1032:1）。计数管的是"扫多少次"，
/// 管不住"每次多大"。这里按**已入账成员的字节数**记账，超了停止展开并记账（不是静默截断）。
///
/// 递归途中还没入账的那一层，最多 `max_nesting_depth × max_member_bytes` 不在账上；
/// 深度本身有界，所以总量仍有界，不构成无界放大。默认 256 MiB = 根上限的 4 倍、
/// 单项上限的 16 倍：真实安装包/文档的成员总量远小于它，而最坏耗时从"分钟级"回到"秒级"。
pub const MAX_TOTAL_EXPANDED_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_PE_EVIDENCE: usize = 32;
pub const MAX_WEAK_EVIDENCE: usize = 16;
pub const MAX_NOTES: usize = 16;
/// 去混淆的输入上限（脚本文件本身很少超过这个量级，超出的部分不看并记账）。
pub const MAX_DEOBFUSCATE_INPUT: usize = 4 * 1024 * 1024;
/// 参与 S2 复扫的解码层数与单层字节数上限：解码器输出是敌意可控的，不能无界喂给匹配器。
pub const MAX_DECODED_LAYERS: usize = 8;
pub const MAX_DECODED_SCAN_BYTES: usize = 256 * 1024;
pub const MAX_DECODED_HITS_PER_LAYER: usize = 64;
pub const MAX_OBFUSCATION_EVIDENCE: usize = 8;

// ---- PE 单字节 XOR 解码层（2026-11-17 红队对抗补）----
// 口径见 `LocalScanner::xor_layers` 的注释：只解非可执行节里"熵居中"的窗口，
// 用可打印率挑 key，总预算封顶。这些数字是**代价旋钮**，不是判据。
/// 单次扫描里 XOR 解码的总字节预算（4 MiB，与内容预算同量级）。
pub const XOR_SCAN_BUDGET: usize = 4 * 1024 * 1024;
/// 窗口大小：**必须够小**。加密配置通常只有几百字节，混在几 KiB 的数据节里；
/// 窗口一大，可打印率就被周围正常数据稀释到阈值以下（2026-11-17 实测：
/// 243 B 密文放在 2 KiB 的 .rdata 里，4 KiB 窗口直接整节跳过）。
pub const XOR_WINDOW: usize = 512;
/// 窗口步长：取窗口一半。密文块不一定对齐到窗口边界，重叠 50% 才不会漏掉跨界的块。
pub const XOR_WINDOW_STEP: usize = 256;
pub const XOR_MIN_WINDOW: usize = 128;
/// 只解"熵居中"的节：< 4.0 是填充/表格（XOR 解出来也没意义），
/// > 7.6 是真随机/压缩（单字节 XOR 解不开），中间那段才是"文本被单字节加密"的形态。
pub const XOR_MIN_ENTROPY: f64 = 4.0;
pub const XOR_MAX_ENTROPY: f64 = 7.6;
/// 最多接受多少个解码层（和脚本解码层同一量级，避免匹配器被喂爆）。
pub const MAX_XOR_LAYERS: usize = 6;
/// 候选池上限（排序后只取前 `MAX_XOR_LAYERS` 个，池子要够大才排得开）。
pub const MAX_XOR_CANDIDATES: usize = 48;
/// **每节**的扫描字节上限：配置块一般靠近节首（编译器把只读常量放前面），
/// 64 KiB 覆盖绝大多数情形。这个值是性能与覆盖面的折中，实测依据见 `xor_layers`。
pub const XOR_SECTION_BUDGET: usize = 64 * 1024;

// ---- 空壳大节（"填充膨胀"）----
// 2026-11-17 红队 Round2 实测：它靠把 `.rdata` 撑到 1.6 MB（99.9% 是 0x00）、
// 而 `.text` 只有 10 KB，就把"小代码 + 大文件"伪装成正常软件，绕过所有结构信号。
// 判据不是"大节"本身（真实软件也有大节），而是**大节里几乎只有同一个字节值** ——
// 那是填充，不是数据。真实 PE 实测（300 件 System32）：大节单字节占比最高 82.8%
// （DisplaySwitch.exe 的 .rsrc 1.7 MB），无一超过 90%。
/// 触发判据：节原始体积 ≥ 这个值。
pub const HOLLOW_MIN_SECTION: usize = 256 * 1024;
/// 触发判据：最常见字节占该节的比例 ≥ 这个千分比（950‰ = 95%）。
/// 95% 与真实良性上限 82.8% 之间有 12 个点的余量。
pub const HOLLOW_DOMINANT_PERMILLE: u32 = 950;
/// 极端形态（≥1 MiB 且 ≥99%）给更高分：那是"为了撑体积而造的空壳"，不是数据表。
pub const HOLLOW_EXTREME_SECTION: usize = 1024 * 1024;
pub const HOLLOW_EXTREME_PERMILLE: u32 = 990;
/// 空壳大节的贡献分（千分制）。
/// 勒索四元组的贡献分：400‰ —— 与结构底噪合计约 473，落在 V2 询问档，不阻断。
pub const W_RANSOM_TRIAD: u16 = 400;
/// 普通形态（≥256 KiB 且 ≥95%）：750‰ —— 够到 prompt_min(300)，但到不了 800，只能"起疑"。
pub const W_HOLLOW_SECTION: u16 = 750;
/// 极端形态（≥1 MiB 且 ≥99%）：800‰ —— 正好达到 `consensus_block_min`，
/// 可单独触发共识阻断。敢给到这个值的前提是**2065 件真实良性零命中**
/// （1600 NuGet + 165 原生 mingw 工具 + 300 System32，实测 2026-11-17），
/// 且真实良性的大节单字节占比上限只有 828‰（DisplaySwitch.exe）。
pub const W_HOLLOW_SECTION_EXTREME: u16 = 800;
/// 一个窗口最多试几个候选 key。
pub const XOR_MAX_KEYS_PER_WINDOW: usize = 3;
/// 粗筛阈值：按**强文本占比**算（不是宽松的可打印率）。
/// 低于这个比例的 key 直接不看，避免把预算花在乱码 key 上。
pub const XOR_PREFILTER_PERMILLE: u32 = 200;
/// 判定"还原后像文本"的可打印率下限（千分制）。
///
/// 250 而不是 900：加密配置块通常只占窗口一部分，其余是编译器填充的 0
/// （异或后变成不可打印字符），整窗比例天然偏低（实测 243 B 密文 + 269 B 填充 = 47%）。
/// 真正的误报闸不是这个比例，而是下面的"必须有一条够长的可读串且字符多样"——
/// 随机数据里出现 20 字节连续可打印 ASCII 的概率约 (95/256)^20 ≈ 1e-8，
/// 4 MiB 预算下全窗口期望值远小于 1。
pub const XOR_PRINTABLE_PERMILLE: u32 = 250;
/// 还原后至少要有一条这么长的连续可读串，才算"像配置文本"而不是随机噪声。
pub const XOR_MIN_READABLE_RUN: usize = 20;
/// 可读串里至少要有这么多种不同字符。
///
/// 这条是专门为"填充字节异或成重复字符"设的：`.data` 里 0x01 填充 XOR 0x79
/// 会得到一整片 `yyyyyy`，它是"连续可打印"却没有信息量。真实文本一定有多样字符。
pub const XOR_MIN_DISTINCT_IN_RUN: usize = 8;

// ---- L4 脱壳（§7.7.4）----
// **L4 自己几乎不出分**：解开一个包不是罪证（合法加壳软件满地都是，§7.7.1 特意把"壳类型"
// 作为 ML 特征而不是惩罚项）。它的价值是让 L2 看得见解壳后的字节 —— 那些命中的分数来自
// 内容通道的规则权重，归属仍是 L2。L4 只为自己观察到的**结构性事实**出一条封顶的贡献。
/// 仿真里直接发起 syscall（Hell's Gate 形态）。
pub const W_EMU_DIRECT_SYSCALL: u16 = 150;
/// 解析到导入表之外的名字 —— API hashing 的落点。
pub const W_EMU_DYNAMIC_RESOLVE: u16 = 100;
/// 反分析探针（CPUID 厂商、时间、PEB、调试器）。每种只计一次。
pub const W_EMU_ANTIPROBE: u16 = 50;
/// 仿真确证"向已可执行页写入指令字节"（写后执行 / 边写边执行的自修改代码形态）。
/// 与"解开一个包"不同：正常加壳写的是 RW 数据页、之后再切 RX；这里写的时候页**已经可执行**。
/// 真实 PE 分母（SP1200 + 系统分母 1000 + 恶意 112）实测恶意 14 / 良性 0，见
/// docs/仿真层自解码证据-SelfDecodingWrite-规格与证伪-2026-11-23.md。
pub const W_EMU_SELF_DECODE: u16 = 50;
/// 上面这几项的合计上限。必须**严格低于询问档**（`FusePolicy::default().prompt_min`）：
/// 单靠 L4 的观察不触发任何动作，它只能把一份已经有依据的判决往下推一格。
/// 这条关系由 `l4_unpack.rs` 的 `emulation_observations_alone_cannot_reach_an_action_tier` 钉住。
pub const MAX_EMU_STRUCT_SCORE: u16 = 250;
/// 加密链**行为**探针（crypto_chain_probe）确证后的贡献强度。
///
/// 注意这条**不是** L4 结构观察（不受 [`MAX_EMU_STRUCT_SCORE`] 约束）：它是仿真里
/// 真实发生了"获取密钥上下文 + 生成密钥 + 加/解密"这条 API 执行序列的行为事实，
/// 归属 Behavior 层（可解释、可单独关停），走 fuse 的 `consensus_block` 路径。
/// 700‰ 的定法：让"仅此一条强行为证据 + 常规结构底座"的 total 稳过 consensus 门槛
/// 800，同时它不是 Definitive —— 误报时仍受"不可变依据 + 无受信签名 + explainable≥300"
/// 多道闸保护，而不是单条证据直接定罪。2026-11-17 实测：恶意执行链 14 件命中，
/// 7328 件良性 0 命中（含 2 件静态导入了加密链的证书 DLL，仿真 0 次 API 被排除）。
pub const W_CRYPTO_CHAIN_EXECUTED: u16 = 700;
/// 参与复扫的 dump 块数与单块字节数：dump 内容是样本运行时造的，同样不能无界喂给匹配器。
pub const MAX_UNPACK_DUMPS: usize = 8;
pub const MAX_DUMP_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// 文件内嵌 PE（dropper 把 payload 藏在外层 EXE 里，运行时才释放）的扫描上限。
/// 限数量 + 限大小 + 必须校验完整 PE 头，防止敌意输入用大量假 MZ 头刷分/DoS（2026-11-17）。
pub const MAX_EMBEDDED_PE: usize = 4;
pub const EMBEDDED_PE_MIN_BYTES: usize = 4 * 1024;
pub const MAX_EMBEDDED_SCAN_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DUMP_HITS: usize = 32;

/// L4 的进入条件与预算。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnpackConfig {
    /// `false` = 只有静态形态"像被保护过"才仿真（全盘扫描的默认）；
    /// `true` = 每个能解析出头的 PE 都仿真（CLI 取证用，代价是每个文件一次仿真预算）。
    pub always: bool,
    /// 加密链行为探针（2026-11-17，可选、默认关、可回滚）。
    /// 打开时：导入表声明了完整加密执行链的样本也进入 L4 仿真，再由仿真确证它
    /// 真的执行了这条链，作为一条 Indicative 行为贡献进入共识阻断判定。
    /// 单独导入加密 API 不足以定罪（合法证书工具也会导入），必须动态确证。
    /// 关掉即完全恢复旧行为 —— 这是能力开关，不是Threshold。
    pub crypto_chain_probe: bool,
    pub budget: r6_emu::Budget,
}

/// 一条 S2 命中的**出处**。出处只进证据与说明文本，不进分数：同一条规则在原文、
/// 解码后明文、解壳后的内存里各命中一次，也只算一次（否则"加一层壳/一层混淆"就成了刷分开关）。
#[derive(Debug, Clone, Copy)]
enum HitOrigin {
    Raw,
    Decoded,
    /// 脱壳取回的一块内存。`va` 是**仿真地址**（不属于文件视图，报告里必须这么说），
    /// `region` 是那块的大小；命中偏移是块内偏移。
    Unpacked {
        va: u64,
        region: u32,
    },
}

impl HitOrigin {
    fn label(self) -> String {
        match self {
            HitOrigin::Raw => "原始字节".to_string(),
            HitOrigin::Decoded => "解码后明文".to_string(),
            HitOrigin::Unpacked { va, region } => {
                format!("脱壳后内存 @{va:#x}（块长 {region} 字节，偏移为块内偏移）")
            }
        }
    }

    fn evidence(self, h: &r6_sig::Hit) -> Vec<Evidence> {
        let lit = Evidence::new(EvidenceKind::Literal {
            offset: h.offset as u64,
            len: h.len as u32,
        });
        match self {
            HitOrigin::Unpacked { va, region } => vec![
                // 锚点讲"这块内容文件里没有、是仿真取回的"，字面串讲"命中在那块的哪个偏移"。
                // 只留锚点会丢掉命中位置，只留字面串会把仿真偏移当成文件偏移 —— 两个都要。
                Evidence::new(EvidenceKind::EmulatedAnchor {
                    offset: va,
                    len: region,
                }),
                lit,
            ],
            _ => vec![lit],
        }
    }
}

/// OneNote 内嵌脚本段提取（MS-ONESTORE 攻击投递）。
///
/// 恶意 OneNote 把 downloader 脚本存在 revision 流尾部：要么 ASCII 明文，
/// 要么是"空格分隔的两位十六进制字节"编码（实测 2023-02 样本 41/41 含脚本 token、
/// 30/41 含 hex 串）。这里只做一件事：**把规则该打到的明文找回来**——
/// 不执行、不解码成可执行文件，产物是喂给 S2 与去混淆评分的 `Decoded` 层。
///
/// 三条硬边界（脚本是敌意输入）：扫描字节封顶、单层长度封顶、层数封顶；
/// 解出的文本可打印率不足就丢弃，防随机字节被误当 hex 刷分。
const ONENOTE_SCAN_BYTES: usize = 512 * 1024;
const ONENOTE_MIN_RUN: usize = 16;
const ONENOTE_MAX_LAYERS: usize = 6;
const ONENOTE_HEX_MIN_BYTES: usize = 8;

fn onenote_script_layers(data: &[u8], notes: &mut Notes) -> Vec<r6_script::Decoded> {
    use r6_script::{Decoded, Kind};
    let mut out = Vec::new();
    let scan = &data[..data.len().min(ONENOTE_SCAN_BYTES)];
    if data.len() > scan.len() {
        notes.push(format!(
            "OneNote 内嵌脚本提取只扫前 {} 字节（文件 {} 字节，超出未看）",
            scan.len(),
            data.len()
        ));
    }
    // token 用拼接，避免把可执行形态写死在一个字面量里（也是防自己被静态扫描误伤）。
    let tokens: [&[u8]; 4] = [b"power", b"cmd.e", b"rundl", b"iwr "];
    let mut pos = 0usize;
    while pos + ONENOTE_MIN_RUN <= scan.len() && out.len() < ONENOTE_MAX_LAYERS {
        // 找一段连续可打印 ASCII
        if !scan[pos].is_ascii_graphic() && scan[pos] != b' ' && scan[pos] != b'\t' {
            pos += 1;
            continue;
        }
        let start = pos;
        while pos < scan.len()
            && (scan[pos].is_ascii_graphic() || scan[pos] == b' ' || scan[pos] == b'\t')
        {
            pos += 1;
        }
        let run = &scan[start..pos];
        if run.len() < ONENOTE_MIN_RUN {
            continue;
        }
        let lower: Vec<u8> = run.iter().map(|b| b.to_ascii_lowercase()).collect();
        let has_token = tokens
            .iter()
            .any(|t| lower.windows(t.len()).any(|w| w == *t));
        if !has_token {
            continue;
        }
        // 先收明文脚本段本身
        let text = String::from_utf8_lossy(run).into_owned();
        if out.len() < ONENOTE_MAX_LAYERS {
            out.push(Decoded {
                kind: Kind::HexEscape,
                offset: start,
                source_len: run.len(),
                text: text.chars().take(MAX_DECODED_SCAN_BYTES).collect(),
            });
        }
        // 再尝试把 run 里的 "0d 0a 40 ..." 形式 hex 字节串解码成明文
        if let Some(decoded) = decode_spaced_hex(run) {
            if out.len() < ONENOTE_MAX_LAYERS {
                out.push(Decoded {
                    kind: Kind::PsEncodedCommand,
                    offset: start,
                    source_len: run.len(),
                    text: decoded,
                });
            }
        }
    }
    if out.is_empty() {
        notes.push("OneNote 未提取到内嵌脚本段（无脚本 token，不是判良性）".to_string());
    } else {
        notes.push(format!(
            "OneNote 提取到 {} 段内嵌脚本（含脚本 token，交给 S2/去混淆评分）",
            out.len()
        ));
    }
    out
}

/// 把 "0d 0a 40 65 ..." 这种空格分隔的两位十六进制字节串解码成文本。
/// 只取最长的一段；解出的文本可打印率不足即拒（防随机字节误当 hex 刷分）。
fn decode_spaced_hex(run: &[u8]) -> Option<String> {
    let mut best: Option<(usize, usize)> = None; // (start, len)
    let mut i = 0usize;
    while i < run.len() {
        if run[i].is_ascii_hexdigit()
            && i + 1 < run.len()
            && run[i + 1].is_ascii_hexdigit()
            && (i + 2 == run.len() || run[i + 2] == b' ')
        {
            let start = i;
            let mut j = i;
            let mut count = 0usize;
            while j + 1 < run.len() && run[j].is_ascii_hexdigit() && run[j + 1].is_ascii_hexdigit()
            {
                count += 1;
                j += 2;
                if j < run.len() && run[j] == b' ' {
                    j += 1;
                }
            }
            if count >= ONENOTE_HEX_MIN_BYTES && best.map_or(true, |(_, l)| count > l) {
                best = Some((start, count));
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let (start, count) = best?;
    let mut bytes = Vec::with_capacity(count.min(MAX_DECODED_SCAN_BYTES));
    let mut j = start;
    while j + 1 < run.len() && bytes.len() < count.min(MAX_DECODED_SCAN_BYTES) {
        if run[j].is_ascii_hexdigit() && run[j + 1].is_ascii_hexdigit() {
            let hi = (run[j] as char).to_digit(16)? as u8;
            let lo = (run[j + 1] as char).to_digit(16)? as u8;
            bytes.push((hi << 4) | lo);
            j += 2;
            if j < run.len() && run[j] == b' ' {
                j += 1;
            }
        } else {
            break;
        }
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == '\n' || *c == '\r' || *c == '\t' || *c == ' ')
        .count();
    if text.is_empty() || printable * 1000 / text.len() < 700 {
        return None;
    }
    Some(text)
}

/// 找出文件里内嵌的完整 PE（dropper payload）。只读字节、校验严格、数量封顶。
///
/// 为什么不只看 "MZ" 两个字节：编译器字符串、随机数里 MZ 满地都是，宽松匹配会
/// 让敌意输入塞几千个假头把扫描拖死。这里要求 e_lfanew 指向合法 `PE\0\0`、
/// 且能读出节表，才算一个内嵌 PE；最多取 [`MAX_EMBEDDED_PE`] 个。
pub fn embedded_pe_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 0x40 <= data.len() {
        let Some(rel) = data[pos..].windows(2).position(|w| w == b"MZ") else {
            break;
        };
        let i = pos + rel;
        // 外层 PE 自己（偏移 0）不算内嵌
        if i > 0 && i + 0x40 <= data.len() {
            let e_lfanew = u32::from_le_bytes([
                data[i + 0x3c],
                data[i + 0x3c + 1],
                data[i + 0x3c + 2],
                data[i + 0x3c + 3],
            ]) as usize;
            if (0x40..=0x1000).contains(&e_lfanew)
                && i + e_lfanew + 24 <= data.len()
                && &data[i + e_lfanew..i + e_lfanew + 4] == b"PE\0\0"
            {
                let pe = i + e_lfanew;
                let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
                let opt_size = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
                let sect = pe + 24 + opt_size;
                if nsec > 0 && nsec <= 96 && sect + nsec * 40 <= data.len() {
                    // 从节表推算 payload 实际字节跨度，限死在合理范围
                    let mut max_end = 0usize;
                    for s in 0..nsec {
                        let so = sect + s * 40;
                        let raw_size = u32::from_le_bytes([
                            data[so + 16],
                            data[so + 17],
                            data[so + 18],
                            data[so + 19],
                        ]) as usize;
                        let raw_ptr = u32::from_le_bytes([
                            data[so + 20],
                            data[so + 21],
                            data[so + 22],
                            data[so + 23],
                        ]) as usize;
                        max_end = max_end.max(raw_ptr.saturating_add(raw_size));
                    }
                    let size = max_end.min(MAX_EMBEDDED_SCAN_BYTES);
                    if size >= EMBEDDED_PE_MIN_BYTES && i + size <= data.len() {
                        out.push((i, size));
                        if out.len() >= MAX_EMBEDDED_PE {
                            break;
                        }
                    }
                }
            }
        }
        pos = i + 2;
    }
    out
}

/// 静态上"像被保护过"的判据。**只用已经算出来的结构信号**，不新增打分，也不出判决 ——
/// 它唯一的作用是决定要不要为这个文件花一份仿真预算。
///
/// 公开它有两个用处：CLI 可以回答"这个文件在线上到底会不会被仿真"，真实语料的记账
/// 也能量出闸门为多少真二进制打开 —— 这条判据一旦悄悄变松，全盘扫描的耗时就会翻倍而没人报警。
///
/// 这四条对**良性**加壳软件同样成立（UPX 打包的正常程序满地都是），所以这里绝不能顺手
/// 变成加分项：一旦"像加壳"开始出分，合法加壳软件就会被大面积误拦，而那正是 §7.7.1
/// 把"壳类型"只作为 ML 特征、不作为惩罚项的原因。
/// 一个字节是否"文本像"：可打印 ASCII + 常见空白。这是**宽松**判据，只用于粗筛。
fn is_textish(b: u8) -> bool {
    matches!(b, 0x09 | 0x0a | 0x0d | 0x20..=0x7e)
}

/// **强文本**字符集：自然语言/配置文本里真正常见的那批。
///
/// 为什么不能只用 [`is_textish`]：单字节 XOR 的邻近 key 也能把文本变成"可打印"，
/// 只是会落成 ``e`knjjVzVm~;$8'mee`` 这种符号乱码。2026-11-17 实测：正确 key 0xA5
/// 排在第 4 位，前面三个（0xA0/0xA1/0xA4）全是这种"可打印的乱码"，规则当然匹配不到。
///
/// 这里按"人写出来的文本会用哪些字符"来收：字母、数字、空格、以及
/// `.,:;_-/\\|=()[]{}'"<>?+*%#@!` 这些正常标点。
/// 故意排除 `` ` `` `~` `$` `^` `&` 这类在自然文本里罕见的字符 —— 它们是乱码的典型特征。
fn is_strong_text(b: u8) -> bool {
    if b.is_ascii_alphanumeric() || b == b' ' || b == 0x09 || b == 0x0a || b == 0x0d {
        return true;
    }
    matches!(
        b,
        b'.' | b','
            | b':'
            | b';'
            | b'_'
            | b'-'
            | b'/'
            | b'\\'
            | b'|'
            | b'='
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'\''
            | b'"'
            | b'<'
            | b'>'
            | b'?'
            | b'+'
            | b'*'
            | b'%'
            | b'#'
            | b'@'
            | b'!'
    )
}

/// 对一片字节，返回最可能让它是"单字节 XOR 加密文本"的少数候选 key。
///
/// ## 为什么不是"整窗可打印率最高的前 3 个 key"
/// 2026-11-17 实测踩到的坑：加密配置通常只占窗口一部分，周围是正常数据。
/// 按整窗可打印率排序时，正确 key 会被稀释掉，而**填充字节的 key 反而排第一**——
/// `.data` 里 0x01 填充 XOR 0x79 会变成一整片 `yyyyyy`，也是"100% 可打印"。
///
/// ## 现在的判据：最长可读串 + 字符多样性
/// 对每个 key 找出**最长连续可读串**，并要求该串里至少有
/// [`XOR_MIN_DISTINCT_IN_RUN`] 种不同字符。真实文本（"Your files have been
/// encrypted"）必然有多种字符；填充重复串（`yyyyyy` / `\t\t\t`）只有一种，直接被拒。
/// 这样一来：加密块被噪声包围也能凭"那一条长串"被认出来，填充不再误报。
fn best_xor_keys(win: &[u8]) -> Vec<u8> {
    // 思路：单字节 XOR 加密不会改变"字节分布的形状"，只会把它整体平移。
    // 自然文本里最高频的字符是空格（0x20），其次是 e/t/a/o/i/n（0x65/0x74/0x61/0x6f/0x69/0x6e）。
    // 所以"窗口里最高频的那几个字节"分别异或这几个字符，就是最可能的 key。
    //
    // 为什么不用"256 个 key 各判一遍"：那是每窗口 131k 次比较，200 件 System32 实测
    // 把单件耗时从 68 ms 抬到 228 ms（3.3 倍）。这里只试 3×6 = 18 个候选，
    // 精确校验（最长可读串）再把它压到 3 个。
    let mut hist = [0u32; 256];
    for &b in win {
        hist[b as usize] += 1;
    }
    // 取最高频的 3 个字节值
    let mut order: Vec<(u32, u8)> = hist
        .iter()
        .enumerate()
        .filter(|(_, &c)| c > 0)
        .map(|(b, &c)| (c, b as u8))
        .collect();
    order.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let top_bytes: Vec<u8> = order.iter().take(3).map(|&(_, b)| b).collect();

    // 自然文本的高频字符（含空格与常见字母）
    const COMMON_CHARS: [u8; 6] = [b' ', b'e', b't', b'a', b'o', b'i'];

    let mut tried = [false; 256];
    let mut out: Vec<u8> = Vec::new();
    for &b in &top_bytes {
        for &c in COMMON_CHARS.iter() {
            let k = b ^ c;
            if k == 0 || tried[k as usize] {
                continue;
            }
            tried[k as usize] = true;
            let dec: Vec<u8> = win.iter().map(|x| x ^ k).collect();
            if longest_readable_run(&dec).is_some() {
                out.push(k);
                if out.len() >= XOR_MAX_KEYS_PER_WINDOW {
                    return out;
                }
            }
        }
    }
    out
}

/// 还原后的字节是否"像被还原出来的配置文本"。
///
/// 两个条件缺一不可：
/// 1. 整体可打印率 ≥ [`XOR_PRINTABLE_PERMILLE`]；
/// 2. 至少有一条 ≥ [`XOR_MIN_READABLE_RUN`] 的连续可读串，且串内字符多样
///    （≥ [`XOR_MIN_DISTINCT_IN_RUN`] 种）—— 这一条专门挡"填充字节异或成 `yyyy`"。
fn looks_like_recovered_text(dec: &[u8]) -> bool {
    longest_readable_run(dec).is_some()
}

/// 勒索四元组：`CryptEncrypt` + `CryptGenKey` + 文件枚举 + 删除。
///
/// 返回 `Some(说明)` 表示命中。四个原语缺一不可：
/// - 只有加密：备份/压缩工具也做；
/// - 只有枚举+删除：清理工具也做；
/// - 四个同时出现，才是"生成密钥→遍历→加密→删原件"的完整勒索动作。
///
/// 实测分离度（2026-11-17）：400 件 System32 命中 2 件（WinSAT/certutil，均为真工具），
/// 红队 Round3 恶意 88 件命中 11 件。所以只给 V2 询问档，不给阻断。
fn ransomware_triad(pe: &PeView) -> Option<String> {
    let mut enc = false;
    let mut gen = false;
    let mut enumf = false;
    let mut del = false;
    for imp in pe.tables.imports.iter() {
        for f in imp.functions.iter() {
            let Some(name) = f.name else { continue };
            let n = String::from_utf8_lossy(name).to_ascii_lowercase();
            match n.as_str() {
                "cryptencrypt" => enc = true,
                "cryptgenkey" => gen = true,
                "findfirstfilew" | "findfirstfilea" | "findnextfilew" | "findnextfilea" => {
                    enumf = true
                }
                "removedirectoryw" | "removedirectorya" | "deletefilew" | "deletefilea" => {
                    del = true
                }
                _ => {}
            }
        }
    }
    if enc && gen && enumf && del {
        Some(
            "勒索四元组齐全：CryptEncrypt + CryptGenKey + 文件枚举 + 删除 \
             ⇒ 具备\"生成密钥→遍历→加密→删原件\"的完整动作（正规软件极少同时具备四项）"
                .to_string(),
        )
    } else {
        None
    }
}

/// 找"空壳大节"：原始体积够大、且几乎全是同一个字节值的节。
///
/// 返回 `(节名, 原始体积, 最常见字节的占比千分比)`。判定顺序：先按体积筛，
/// 再算字节直方图（O(n)，每节只扫一遍）。
///
/// 为什么不是"高熵"：填充的特征恰恰是**极低熵**（全 0 / 全 0x41）。现有
/// `HighEntropySection` 只看高熵那一端，于是"1.6 MB 全零"从它底下溜过去。
fn hollow_large_section(data: &[u8], pe: &PeView) -> Option<(String, usize, u32)> {
    let mut best: Option<(String, usize, u32)> = None;
    for s in pe.sections.iter() {
        let start = s.raw_pointer as usize;
        let len = s.raw_size as usize;
        if len < HOLLOW_MIN_SECTION || start >= data.len() {
            continue;
        }
        let end = (start + len).min(data.len());
        let sec = &data[start..end];
        if sec.len() < HOLLOW_MIN_SECTION {
            continue;
        }
        let mut hist = [0u32; 256];
        for &b in sec {
            hist[b as usize] += 1;
        }
        let max = *hist.iter().max().unwrap_or(&0);
        let permille = ((max as u64) * 1000 / sec.len() as u64) as u32;
        if permille < HOLLOW_DOMINANT_PERMILLE {
            continue;
        }
        // 多个节都命中时取占比最高的那个（更能说明"整节都是填充"）
        let cand = (s.name_str(), sec.len(), permille);
        if best.as_ref().map(|b| cand.2 > b.2).unwrap_or(true) {
            best = Some(cand);
        }
    }
    best
}

/// 返回"最长且字符足够多样"的连续可读串长度；不满足判据时返回 `None`。
///
/// 调用方拿这个长度做排序：真实配置块几十到几百字节，噪声窗口只有刚过门槛的 20-30。
fn longest_readable_run(dec: &[u8]) -> Option<usize> {
    if dec.is_empty() {
        return None;
    }
    let printable = dec.iter().filter(|&&b| is_textish(b)).count();
    if (printable as u64) * 1000 < (dec.len() as u64) * (XOR_PRINTABLE_PERMILLE as u64) {
        return None;
    }
    let mut run = 0usize;
    let mut distinct = [false; 256];
    let mut distinct_n = 0usize;
    let mut best: Option<usize> = None;
    for &b in dec {
        if is_strong_text(b) && b != b'\n' && b != b'\r' && b != b'\t' {
            run += 1;
            if !distinct[b as usize] {
                distinct[b as usize] = true;
                distinct_n += 1;
            }
            if run >= XOR_MIN_READABLE_RUN
                && distinct_n >= XOR_MIN_DISTINCT_IN_RUN
                && best.is_none_or(|x| run > x)
            {
                best = Some(run);
            }
        } else {
            run = 0;
            distinct = [false; 256];
            distinct_n = 0;
        }
    }
    best
}

pub fn looks_packed(pe: &PeView) -> bool {
    pe.signals.iter().any(|s| {
        matches!(
            s.code,
            SignalCode::HighEntropySection
                | SignalCode::SectionNamePackerHint
                | SignalCode::IatMissing
                | SignalCode::EntryPointOutsideSections
        )
    })
}

/// 静态谓词：导入表里是否声明了**完整的加密执行链**
/// （crypt Acquire + KeyGen + Encrypt/Decrypt）。
///
/// 用途只有一个：**作为 L4 仿真的触发闸门**（见 [`UnpackConfig::crypto_chain_probe`]），
/// 让"形态干净但实际会跑加密"的样本也进入仿真，再由仿真去确证它"真的执行了"这条链。
/// 它自己**不产生任何分数或证据** —— 静态导入这些 API 的合法软件很多（证书/DLL），
/// 靠动态确证把它们排除。2026-11-17 实测：恶意 29/496、System32 良性 2/500，
/// 而那 2 件良性真工具（CertEnroll/ExSMime）仿真 47 步即返回、0 次 API 调用。
///
/// 名字大小写不敏感（mingw 的 `CryptEncrypt`/`CryptEncryptW` 都要认）。
pub fn imports_crypto_execution_chain(pe: &PeView) -> bool {
    let mut has_acquire = false;
    let mut has_keygen = false;
    let mut has_crypt = false;
    for imp in pe
        .tables
        .imports
        .iter()
        .chain(pe.tables.delay_imports.iter())
    {
        for f in imp.functions.iter() {
            let Some(n) = f.name else { continue };
            let s = String::from_utf8_lossy(n).to_ascii_lowercase();
            if s.contains("cryptacquirecontext") {
                has_acquire = true;
            } else if s.contains("cryptgenkey") || s.contains("cryptsetkeyparam") {
                has_keygen = true;
            } else if s.contains("cryptencrypt") || s.contains("cryptdecrypt") {
                has_crypt = true;
            }
        }
    }
    has_acquire && has_keygen && has_crypt
}

/// 动态谓词的核心：给定一组实际调用过的 API 名，判断是否构成完整加密执行链。
/// 只认 API 调用名，不看导入表 —— 良性库导入了却不调用，这里返回 false。
/// 大小写与 `A`/`W` 后缀都不敏感（mingw/MSVC 两种命名都能认）。
///
/// **2026-11-21 起实现下沉到 `r6-emu`**：融合布局 `r6-vecdyn` 也需要这个判据，
/// 而 `r6-engine` 在 `r6-ml` 上游，不能反向依赖。这里保留 `pub use` 转出，
/// 既有调用点（含 `tests/crypto_chain_probe.rs`）一个都不用改，**也不留第二份实现**。
pub use r6_emu::emu::crypto_chain_from_calls;

/// 动态谓词：仿真里是否**实际执行**了完整加密链（与静态闸门配套的动态确证）。
pub use r6_emu::emu::executed_crypto_execution_chain;

/// 层的开关掩码（I1：内容不在 TCB 内，每一层也必须可单独关停）。
/// `Identify / AllowList / Fusion` 三层不可关，[`Layer::independently_disableable`] 已表达该约束。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerMask(u32);

impl LayerMask {
    pub const fn all() -> Self {
        Self(0x7FF)
    }

    pub const fn none() -> Self {
        Self(0)
    }

    const fn bit(layer: Layer) -> u32 {
        1u32 << match layer {
            Layer::Identify => 0,
            Layer::AllowList => 1,
            Layer::Signature => 2,
            Layer::MachineLearning => 3,
            Layer::Emulation => 4,
            Layer::Sandbox => 5,
            Layer::Behavior => 6,
            Layer::Cloud => 7,
            Layer::Memory => 8,
            Layer::Specialized => 9,
            Layer::Fusion => 10,
        }
    }

    pub const fn is_on(self, layer: Layer) -> bool {
        self.0 & Self::bit(layer) != 0
    }

    pub const fn turned(self, layer: Layer, on: bool) -> Self {
        if on {
            Self(self.0 | Self::bit(layer))
        } else {
            Self(self.0 & !Self::bit(layer))
        }
    }
}

/// v2 规则包的**动作权限**（M5-1b 的启用策略）。
///
/// - `Observe`（默认）：规则仍参与匹配，命中只作为 `record_only` 证据进入报表，
///   **计 0‰、不参与融合** —— 它不能改变分数/档位/主责层，也不能替别的贡献补上
///   "阻断必须有证据"那一关。预警/检测环可以立刻开始看，保护环不据此动手；
/// - `Enforce`：显式过了良性过滤/留出评测的规则包才允许用，命中权重 ≥
///   [`STRONG_LITERAL_WEIGHT`] 时出 `Definitive`，可到 V3。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RulesMode {
    #[default]
    Observe,
    Enforce,
}

/// 单文件默认上限（256 MiB）。
///
/// 2026-11-15 从 64 MiB 上调：真实样本语料里常见 120–140 MB 的大型安装器，
/// 64 MiB 会让它们**直接 unscannable** ——
/// 评测时既拿不到判决，又白占语料预算。256 MiB 覆盖这批样本，同时仍是**上界**
/// 而不是"随便读"：进程内存里每个文件最多占这个数，扫描是顺序的、不并发。
/// 需要更大时用 CLI 的 `--max-file-mib`（analyze）显式抬，不在源码里改常量。
pub const DEFAULT_MAX_FILE_BYTES: usize = 512 * 1024 * 1024;

/// 扫描配置。`content` 进每一条判决（I9 三通道版本 pinning）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    pub content: ContentVersion,
    pub enabled: LayerMask,
    pub fuse: FusePolicy,
    pub max_file_bytes: usize,
    pub expand_containers: bool,
    pub max_container_entries: usize,
    pub max_member_bytes: usize,
    /// 展开深度。`1` = 根 + 成员（报告 §2.1 的"两跳"）。
    pub max_nesting_depth: usize,
    /// 单次扫描里所有层的成员总数上限（见 [`MAX_TOTAL_MEMBERS`]）。可配置是为了**测试得动**：
    /// 一个永远不会触发的上限，与没有上限在"能不能被发现"上是同一件事。
    pub max_total_members: usize,
    /// 单次扫描里所有成员解压后字节之和的上限（见 [`MAX_TOTAL_EXPANDED_BYTES`]）。
    /// 与 `max_total_members` 是**两个不同的预算**：一个管次数，一个管体量。
    pub max_total_expanded_bytes: usize,
    /// 容器口令表（内容通道下发，可整体缺席/回滚）。用于对**传统 ZipCrypto** 加密成员
    /// 做展开尝试：逐口令解密，再用成员声明的 CRC32 对账，对不上即当没解开。
    /// WinZip AES（flag bit 6 / method 99）不在支持范围 —— 明确拒绝并记账。
    pub container_passwords: Vec<Vec<u8>>,
    /// L3 模型（报告 §7.9）。`None` = 本轮没有可用模型 —— 这是**正常状态**，
    /// 不是故障：模型权重需要带标注样本（§19-Q8），缺它时本地轨其余四层照跑。
    /// 模型走内容通道下发，因此它必须能整体缺席、也能被 `LayerMask` 单独关停。
    pub model: Option<r6_ml::Model>,
    /// L3 的 GBDT 臂（M5-3）：树模型 + 校准表 + 特征名，三者已在装载期互相校验过。
    ///
    /// 与 `model` 并存而不是替换：两者都发 `Layer::MachineLearning` 的贡献，
    /// 而融合对**同层取最大**（不是相加），所以两个模型不会互相加分。
    /// 它带来的两样新东西是：分数经校准表映射（量纲对齐，见 `r6_ml::calibration`），
    /// 以及逐特征归因（§7.9.2 第 4 条要的可解释证据）。
    pub trees: Option<r6_ml::gbdt::CalibratedTrees>,
    /// §4.6 的**模型确证主张**：随内容包发布的那半份证据（输入面、元数据变体实测、
    /// 校准阈值与其 FPR 上界）。`None` = 没有模型主张过确证 ⇒ L3 永远 `Indicative`。
    ///
    /// 这是**今天的真实状态**，不是占位：vec2 那一版 GBDT 的直方图口径是"整个文件"，
    /// 第一关（"分数不来自元数据"的那条实测）在它身上不成立（§8.1zb：450 对里只过 253‰），
    /// 所以它没有、也不应该有主张。§8.1zj 量清根因并把口径改成"只覆盖节区原始数据"之后，
    /// 旧模型按新布局（`r6-vec3`）**直接拒载** —— 所以现在连装载都装不上，主张更无从谈起，
    /// 直到按新口径重训出模型（§8.5-F1 第③步）。
    /// 有了它也不等于过关 —— 三关判据在 [`model_gate`](crate::model_gate)，缺一不可。
    pub model_attestation: Option<crate::model_gate::ModelAttestation>,
    /// L4 脱壳（§7.7.4）。与 `enabled` 的 `Layer::Emulation` 位是**两个不同的开关**：
    /// 关掉特征码层不该连带关掉脱壳（I1 的独立关停），而这里可以整体不调用仿真。
    pub unpack: UnpackConfig,
    /// v2 规则包的动作权限。默认观察期；保护环必须显式 `Enforce`。
    pub rules_mode: RulesMode,
    /// 是否启用**发布者信任闸**（见 [`Context::publisher_trusted`]）。
    ///
    /// 开着时：文件由本机信任根签发的发布者签名 ⇒ **单串**规则命中不足以定罪，
    /// 降为询问档（V2）；合取规则与哈希命中不受影响。
    /// 关掉它就回到"一个通用串单独就够阻断"的状态 —— 那正是活系统上
    /// 4 个合法微软 DLL 被拦的成因（实测 2026-11-04）。
    pub publisher_trust: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            content: ContentVersion::new(1, 1, 0),
            enabled: LayerMask::all(),
            fuse: FusePolicy::default(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            expand_containers: true,
            max_container_entries: 512,
            max_member_bytes: 256 * 1024 * 1024,
            // 2 = 根 + 成员 + 成员的成员：`.msi` 的 CAB 流、zip 里的 `vbaProject.bin`
            // 都在第二层。实测（261 件 CFB：成员 4784→4911、无新增 V2/V3、耗时 4.4s→3.5s）
            // 与全局成员预算（MAX_TOTAL_MEMBERS）一起把代价钉住。
            max_nesting_depth: 2,
            max_total_members: MAX_TOTAL_MEMBERS,
            max_total_expanded_bytes: MAX_TOTAL_EXPANDED_BYTES,
            container_passwords: Vec::new(),
            model: None,
            trees: None,
            model_attestation: None,
            unpack: UnpackConfig::default(),
            rules_mode: RulesMode::Observe,
            publisher_trust: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    TooLarge {
        size: usize,
        max: usize,
    },
    BadPolicy(String),
    Detection(r6_types::detection::DetectionError),
    /// 容器成员太大，未展开（不是失败：根判决照常出，但要如实记账）。
    MemberTooLarge {
        name: String,
        size: usize,
    },
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ScanError::*;
        match self {
            TooLarge { size, max } => write!(f, "输入 {size} 字节超过上限 {max}"),
            BadPolicy(s) => write!(f, "融合策略非法：{s}"),
            Detection(e) => write!(f, "判决构造失败：{e}"),
            MemberTooLarge { name, size } => {
                write!(f, "容器成员 {name} 达 {size} 字节，未展开")
            }
        }
    }
}

impl std::error::Error for ScanError {}

/// 扫描上下文。全部由调用方给出，引擎不读时钟、不看路径。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context<'a> {
    /// 该文件**全部**可识别签名身份：外层签名者 + 交叉证书嵌套层（`Tables::all_signer_names`）。
    /// 给一组而不是一个，是因为 WHQL/交叉签名文件上 Windows 显示的名字在嵌套层，
    /// 只比外层会让 S7 的 `signer_prefix` 规则对一大类系统组件永远不生效。
    ///
    /// 这些字符串**可伪造**（不验签、不建链），只能作为多条件规则里的一个条件。
    pub signers: &'a [&'a str],
    /// 路径类别标签，例如 `program-files` / `temp`。
    pub path_class: Option<&'a str>,
    /// 白名单 TTL 判定用的"现在"（Unix 秒）。
    pub now: i64,
    pub seq: u64,
    pub ts_ms: i64,
    /// 这个文件是否由**本机信任根**签发的发布者签名（**已验签**，不是自报的字符串）。
    ///
    /// 它改变的是**证据的形状**，不是结论的方向：一条**单串**规则（条件就是 `$s1`）
    /// 命中一个签名可信的厂商二进制时，不足以定罪 —— 降为询问档（V2），不阻断。
    /// 合取规则（`$s1 and $s2`，两段互不相干的字面量同时成立）不受影响：那是两路证据。
    ///
    /// 为什么需要它：包里 20,080 条规则有 18,265 条是单串规则，字面量大量是
    /// 12–24 字节的通用串（编译器串、API 名）。实测（2026-11-04）活系统总体里
    /// 4 个**合法的**微软 DLL 被判 V3 并阻断，而同一批文件里合取规则命中 0 件 ——
    /// 也就是说"通用串"这个形状在恶意语料上给召回、在活系统上给假阳，
    /// 两边是同一批特征。发布者信任链是**与字符串内容正交**的那一条判据。
    ///
    /// 诚实边界：签名覆盖的是**这个文件**。容器成员不继承这个标志
    /// （`scan_object` 给成员建的是 `publisher_trusted = false` 的 ctx），
    /// 所以"签名过的安装包里塞着没签名的恶意载荷"仍会被拦。
    pub publisher_trust: PublisherTrust,
}

/// 发布者信任的判定结果 —— **三态**，不是布尔。
///
/// 为什么不是布尔："没验过"与"验了不通过"在报告里必须是两件不同的事。
/// 只留一个布尔时，这两种情况都会被写成"不可信"，而这两种情况的**处置完全不同**
/// （前者是仪器缺件，后者是事实）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PublisherTrust {
    /// 本次**没有**做验签（观察期口径、或者这台机器上验不了）。
    #[default]
    Unknown,
    /// 签名有效，且证书链根在本机信任区里。
    Trusted,
    /// 验过，不通过。带着**原因码**（Windows 的 HRESULT）——
    /// "为什么不信任"必须是可查的，否则修它只能靠猜。
    Untrusted(u32),
}

impl PublisherTrust {
    /// 这个判定是否允许把单串证据降级。
    pub fn is_trusted(self) -> bool {
        matches!(self, PublisherTrust::Trusted)
    }

    /// 机器可读的标签（ASCII）：仪器读它，不去读中文备注。
    pub fn tag(self) -> &'static str {
        match self {
            PublisherTrust::Unknown => "unknown",
            PublisherTrust::Trusted => "trusted",
            PublisherTrust::Untrusted(_) => "untrusted",
        }
    }

    /// 验签失败的原因码（Windows 的 HRESULT）；不适用时是 0。
    pub fn code(self) -> u32 {
        match self {
            PublisherTrust::Untrusted(c) => c,
            _ => 0,
        }
    }
}

/// **单串**字面量命中在"发布者签名可信"的文件上的强度。
///
/// 见 [`Context::publisher_trusted`]：一段通用串命中一个签名可信的厂商二进制，
/// 不足以定罪 ⇒ 降为询问档（V2），但证据照样进账 ——
/// 静默丢弃会让"这条规则很干净"与"这条规则被降级了"看起来一模一样。
fn solo_strength(ctx: &Context) -> Strength {
    if ctx.publisher_trust.is_trusted() {
        Strength::Indicative
    } else {
        Strength::Definitive
    }
}

/// 一次静态扫描的**覆盖缺口**：有多少内容根本没被看到。
///
/// `V0` 只说明"已看到的部分没命中"，不说明"全看到了"。加密条目、解压失败、
/// 条目清单被截断都让结论失去分母；没有这一栏，融合层会把"看不见"判成 Allow。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    pub encrypted_entries: usize,
    pub expand_failures: usize,
}

impl Coverage {
    pub fn is_opaque(self) -> bool {
        self.encrypted_entries > 0 || self.expand_failures > 0
    }
}

/// 一个被扫描对象（根文件或容器成员）的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    /// 根为空串；成员为容器内路径。
    pub label: String,
    pub sha256: String,
    pub size: u64,
    pub kind: fm::Kind,
    /// L0 识别确定性（千分制）。
    pub confidence: u16,
    pub fused: Fused,
    /// 如实记账：没做什么、为什么没做。
    pub notes: Vec<String>,
    /// 命中了、但因 `MAX_STRONG_HITS` 上限**没有计入融合**的规则名（只记账，不影响判决）。
    ///
    /// 为什么上限之外还要留名：上限是为了不让敌意输入把证据表撑爆，不是为了**隐藏**命中。
    /// 而良性过滤要按"这条规则在良性文件里命中过没有"来丢弃规则 —— 报告只印前 8 条时，
    /// 第 9 条之后的命中就成了"看不见的命中"，被当成"这条规则很干净"。
    /// 实测代价：`kernel32.dll` 命中 32 条规则，只有 8 条进得了报告，其余 24 条规则
    /// 会带着"在系统 DLL 里命中过"的事实继续留在上线包里。
    pub capped_rule_hits: Vec<String>,
    /// **本对象命中的全部规则名**（去重，按首次出现排序）。
    ///
    /// 为什么要有这一栏（2026-11-04 实测）：`capped_rule_hits` 只覆盖"根对象"，
    /// 而**成员层**命中的规则名哪儿都没有 ⇒ 良性过滤（"这条规则在良性文件上命中过没有"）
    /// 只能用打印出来的证据去反推，而人读报告只印**主命中**那条规则 ⇒ 大量命中看不见
    /// ⇒ "这条规则很干净"是假的。引擎把名单交出来，仪器就不必猜。
    pub rule_hit_names: Vec<String>,
    /// 本对象（含其成员展开）的覆盖缺口，结构化记录，不藏在 notes 文本里。
    pub coverage: Coverage,
    /// **L9 非 PE 结构判据层的机器可读观测**（2026-11-21 架构改动）。
    ///
    /// 元素形如 `w_elf_exec_stack` / `o_elf_hdr_ok` / `gap:no_benign_denominator` /
    /// `axis:elf.exec_stack:4.71bit:188permille`。有了这一栏，能力边界的 ρ
    /// 才能把「V0 = 没看」与「V1 = 看过并记下结构事实」分开，而不是靠中文备注反推。
    /// PE 对象为空（`None` 观测面，PE 有自己的完整管线）。
    pub structural: Vec<String>,
}

/// 一次完整扫描的产物。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    pub root: Scanned,
    /// 展开出来的成员（未展开的在 `root.notes` 里记账）。
    pub members: Vec<Scanned>,
    pub detection: Detection,
    /// 本次对**根对象**做的发布者信任判定。
    ///
    /// 它是**结构化字段**而不是一句注释：仪器要能读它，
    /// 而"从中文备注里正则挑一句"这种读法既脆又要求交付脚本带中文
    /// （无 BOM 的 .ps1 在 PS 5.1 下按 GBK 解，中文会把下一行吞进注释 —— 4dk）。
    pub publisher_trust: PublisherTrust,
}

/// 带条数上限的记账：敌意容器可以有几十万条目，说明文字本身不能变成内存放大攻击。
///
/// **测量行不参与截断**（`push_measured`，写在保留区里）。起因是 2026-10-22 的实测：
/// enforce 档每条规则的证据都进记账，16 条上限正好把「本件过线 M 条」这一行挤掉 ——
/// 同一个文件 observe 读得到 42 条、enforce 读成"没有这行"。一行**只在产品档消失**的
/// 测量，比没有更糟：它让"没读到"长得像"读到 0"（§8.1aad 那一类，第四次）。
struct Notes {
    lines: Vec<String>,
    /// 保留区已经占了几行（测量行了进来，不占 `MAX_NOTES` 名额）。
    head: usize,
    dropped: usize,
    /// 结构化覆盖缺口。曾经只有中文备注里一句「含加密条目：静态展开覆盖不到」，
    /// 于是融合层照样给 V0、可解释层照样判 auto —— 「没读到」长得跟「读到 0」一样。
    /// 这两个计数器让"我看不进去"成为结果的一部分，而不是给人看的注释。
    encrypted_entries: usize,
    expand_failures: usize,
}

impl Notes {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            head: 0,
            dropped: 0,
            encrypted_entries: 0,
            expand_failures: 0,
        }
    }

    fn mark_encrypted(&mut self, s: impl Into<String>) {
        self.encrypted_entries = self.encrypted_entries.saturating_add(1);
        self.push(s);
    }

    fn mark_expand_failure(&mut self, s: impl Into<String>) {
        self.expand_failures = self.expand_failures.saturating_add(1);
        self.push(s);
    }

    fn coverage(&self) -> Coverage {
        Coverage {
            encrypted_entries: self.encrypted_entries,
            expand_failures: self.expand_failures,
        }
    }

    fn push(&mut self, s: impl Into<String>) {
        if self.lines.len() - self.head < MAX_NOTES {
            self.lines.push(s.into());
        } else {
            self.dropped += 1;
        }
    }

    /// 测量行：进保留区，永远在场。截断标记不许替它说话。
    fn push_measured(&mut self, s: impl Into<String>) {
        self.lines.insert(self.head, s.into());
        self.head += 1;
    }

    fn into_vec(mut self) -> Vec<String> {
        if self.dropped > 0 {
            self.lines
                .push(format!("说明条数已达上限，其余省略 {} 条", self.dropped));
        }
        self.lines
    }
}

#[derive(Default, Clone)]
pub struct Engine {
    sig: SigSet,
    cfg: EngineConfig,
    /// 外部行为证据账本（可选）。沙箱/ETW 在引擎之外产出事实，由编排层装载进来。
    /// `None` = 纯本地轨，判决与注入前逐字节一致（I14）。
    external_behavior: Option<crate::external_behavior::SharedBehaviorLedger>,
}

impl Engine {
    /// 装载外部行为证据。引擎只按 sha256 读事实，**不执行任何沙箱**。
    /// 重复调用以最后一次为准；传 `None` 可清空（可回滚）。
    pub fn set_external_behavior(
        &mut self,
        ledger: Option<crate::external_behavior::SharedBehaviorLedger>,
    ) {
        self.external_behavior = ledger;
    }
}

/// OOXML 里的 Excel 4.0 宏表（`.xlsm/.xltm/.xlam`）：`xl/macrosheets/sheetN.xml`。
fn is_macrosheet_xml(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("xl/macrosheets/sheet") && n.ends_with(".xml")
}

/// XLSB 里的宏表：`xl/macrosheets/sheetN.bin`（同目录还有 binaryIndex，别误当宏表）。
fn is_macrosheet_bin(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("xl/macrosheets/sheet") && n.ends_with(".bin")
}

/// Word 的文本/字段部件（正文、页眉页脚、脚注尾注、批注）。DDE 字段指令在这些 XML 里。
fn is_word_text_part(name: &str) -> bool {
    name.starts_with("word/")
        && name.ends_with(".xml")
        && [
            "document",
            "header",
            "footer",
            "footnotes",
            "endnotes",
            "comments",
        ]
        .iter()
        .any(|k| name.contains(k))
}

impl Engine {
    /// 构造时校验阈值：策略是下发内容（I1），配反了要立刻失败，不能等到扫描时静默降级。
    pub fn new(sig: SigSet, cfg: EngineConfig) -> Result<Self, ScanError> {
        if let Err(why) = cfg.fuse.check() {
            return Err(ScanError::BadPolicy(why));
        }
        Ok(Self {
            sig,
            cfg,
            external_behavior: None,
        })
    }

    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    pub fn signatures(&self) -> &SigSet {
        &self.sig
    }

    /// 规则口径（观察期 / 阻断）。
    pub fn rules_mode(&self) -> RulesMode {
        self.cfg.rules_mode
    }

    /// 发布者信任闸是否开着。调用方据此决定要不要付验签的代价。
    pub fn publisher_trust_enabled(&self) -> bool {
        self.cfg.publisher_trust
    }

    /// 已入账成员的字节和。根不在账上：根受 `max_file_bytes` 管。
    fn expanded_bytes(ledger: &[Scanned]) -> u64 {
        ledger.iter().fold(0u64, |a, m| a.saturating_add(m.size))
    }

    /// 本次展开还剩多少字节预算。用 `u64` 收口再转回 `usize`：`size` 是 `u64`。
    fn expanded_remaining(&self, ledger: &[Scanned]) -> usize {
        (self.cfg.max_total_expanded_bytes as u64)
            .saturating_sub(Self::expanded_bytes(ledger))
            .min(usize::MAX as u64) as usize
    }

    /// 扫描一个完整文件。`sha` 由调用方给出（流式摘要过的同一个值），避免这里再算一遍。
    pub fn scan_with_hash(
        &self,
        data: &[u8],
        sha: &Sha256,
        ctx: &Context,
    ) -> Result<ScanResult, ScanError> {
        if data.len() > self.cfg.max_file_bytes {
            return Err(ScanError::TooLarge {
                size: data.len(),
                max: self.cfg.max_file_bytes,
            });
        }
        let mut ledger = Vec::new();
        let root = self.scan_object(data, sha, ctx, String::new(), 0, &mut ledger)?;
        let detection = root
            .fused
            .to_detection(
                ctx.seq,
                ctx.ts_ms,
                self.cfg.content,
                Some(FileRef {
                    sha256: *sha,
                    size: data.len() as u64,
                    container_path: None,
                }),
            )
            .map_err(ScanError::Detection)?;
        Ok(ScanResult {
            root,
            members: ledger,
            detection,
            publisher_trust: ctx.publisher_trust,
        })
    }

    /// 便捷入口：内部计算 SHA-256。
    pub fn scan(&self, data: &[u8], ctx: &Context) -> Result<ScanResult, ScanError> {
        self.scan_with_hash(data, &sha256(data), ctx)
    }

    fn scan_object(
        &self,
        data: &[u8],
        sha: &Sha256,
        ctx: &Context,
        label: String,
        depth: usize,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Scanned, ScanError> {
        let (mut raw, mut notes, admission, ident, capped_rule_hits, rule_hit_names, structural) =
            self.collect_own(data, sha, ctx);
        // 全局成员预算：嵌套展开的乘法靠它兜底（单层上限只管得住一层）。
        let over_budget = ledger.len() >= self.cfg.max_total_members;
        if over_budget && ident.kind.is_container() {
            notes.mark_expand_failure(format!(
                "成员总数已达上限 {}：这个容器不再展开（不是静默截断）",
                self.cfg.max_total_members
            ));
        }
        // 字节预算与成员计数是两把尺子：计数满了但每个成员都很小，体量仍可能很大。
        let over_bytes = Self::expanded_bytes(ledger) >= self.cfg.max_total_expanded_bytes as u64;
        if over_bytes && ident.kind.is_container() && !over_budget {
            notes.mark_expand_failure(format!(
                "展开字节预算 {} 已用尽（已入账 {} 字节）：这个容器不再展开（不是静默截断）",
                self.cfg.max_total_expanded_bytes,
                Self::expanded_bytes(ledger)
            ));
        }
        if self.cfg.expand_containers
            && depth < self.cfg.max_nesting_depth
            && ident.kind.is_container()
            && !over_budget
            && !over_bytes
        {
            let extra = self.expand_container(data, ident.kind, ctx, depth, &mut notes, ledger)?;
            raw.extend(extra);
        } else if ident.kind.is_container() && !over_budget && !over_bytes {
            // **能力缺口要写下来**（与 L4、zip 截断同一条纪律）：没有这一行，
            // "这个容器没被展开"与"这个容器里什么都没有"在输出上完全一样。
            // 预算挡住的那两种情形上面已经各有一行：这里再说"开关/深度"就是在报错原因。
            notes.mark_expand_failure(format!(
                "容器 {} 未展开（开关关闭或已达嵌套深度 {}）：成员一个都没看",
                ident.kind.tag(),
                self.cfg.max_nesting_depth
            ));
        }
        // 文件内嵌 PE（dropper payload）：外层 EXE 把另一份完整 PE 藏在字节里，
        // 运行时才释放。走**与容器成员完全相同的 fold_member 管线**递归扫描，
        // 让 payload 拿到和单独文件一模一样的判决（模型+规则+结构+证据），
        // 再由 as_contribution 上抛 —— 不另造简化评分，复用全部既有不变量。
        if self.cfg.expand_containers
            && ident.kind == fm::Kind::Pe
            && depth < self.cfg.max_nesting_depth
        {
            self.expand_embedded_pe(data, ctx, depth, &label, &mut notes, ledger, &mut raw)?;
        }
        // —— 宏工程：**不受嵌套深度限制**（M6-4）——
        // OOXML（.docm/.xlsm/.pptm）的宏在 `word/vbaProject.bin` 里，那是 zip 的成员（深度 1），
        // 而它的 VBA 流还要再下一层 —— 通用展开默认只到"根 + 成员"，照深度走会把
        // **现代宏文档的主形态**整个漏掉。所以这一层单独提取：它不再递归展开容器
        // （不会放大），却是整份文档最该看的东西。开关仍受 `expand_containers` 管（I1）。
        if self.cfg.expand_containers
            && ident.kind == fm::Kind::DocOle
            && depth >= self.cfg.max_nesting_depth
        {
            if let Ok(cfb) = r6_cfb::Cfb::parse(data) {
                let prefix = format!("{label}/");
                if cfb.stream("VBA/dir").is_some() {
                    self.scan_vba_project(&cfb, &prefix, ctx, depth, &mut notes, ledger, &mut raw)?;
                }
                self.scan_xlm_workbook(&cfb, &prefix, ctx, depth, &mut notes, ledger, &mut raw)?;
            }
        }
        // 外部行为证据注入（I14）：在 fuse 之前、按当前对象 sha256 查账本，
        // 把 Behavior 层贡献追加进 raw —— 保真所有原始 contributions，
        // fuse 只算一次。账本为空时这一段完全无副作用。
        if let Some(ledger) = &self.external_behavior {
            if !ledger.is_empty() {
                ledger.append_contributions(&sha.hex(), &mut raw);
            }
        }
        let fused = fuse::fuse(&raw, &admission, &self.cfg.fuse);
        Ok(Scanned {
            label,
            sha256: sha.hex(),
            size: data.len() as u64,
            kind: ident.kind,
            confidence: ident.confidence,
            fused,
            coverage: notes.coverage(),
            notes: notes.into_vec(),
            capped_rule_hits,
            rule_hit_names,
            structural,
        })
    }

    /// 本对象自身的结论：特征码（S1/S2/S7）+ PE 静态启发。不碰容器。
    fn collect_own(
        &self,
        data: &[u8],
        sha: &Sha256,
        ctx: &Context,
    ) -> (
        Vec<Contribution>,
        Notes,
        Admission,
        fm::Identified,
        Vec<String>,
        Vec<String>,
        Vec<String>, // L9 结构观测（机器可读）
    ) {
        let head = &data[..data.len().min(fm::MAX_SCAN_HEAD)];
        let ident = fm::identify(head, data.len() as u64);
        let mut out = Vec::new();
        let mut notes = Notes::new();
        let mut admission = Admission::default();
        // 因上限而没进融合的规则名。名字有上限（敌意输入下名字表本身也要有界）。
        let mut capped_rule_hits: Vec<String> = Vec::new();
        // 本对象命中的全部规则名（见 `Scanned::rule_hit_names` 的说明）。
        let mut rule_hit_names: Vec<String> = Vec::new();

        let sv = self
            .sig
            .scan(sha, data, ctx.signers, ctx.path_class, ctx.now);
        admission.allow_reason = sv.allow_listed.clone();
        admission.known_benign = sv.known_benign;
        // 发布者信任闸：签名链可信时，把"纯概率级证据的共识阻断"降为询问档
        // （见 `fuse::Admission::trusted_publisher`）。签名的判定是**本次上下文**
        // 给出的，不在这层重算 —— 与 `solo_strength` 用的是同一个 `ctx.publisher_trust`。
        admission.trusted_publisher = self.cfg.publisher_trust && ctx.publisher_trust.is_trusted();
        if let Some(reason) = &sv.allow_listed {
            notes.push(format!("S7 白名单命中：{reason}"));
        }

        // L9 的静态部分：去混淆。**在 L2 开关之外计算** —— 关掉特征码层不该连带关掉
        // 专项层（I1：每层可独立关停）。它的产出有两个去处：给 L2 提供解码后的明文，
        // 以及自己出一条概率级贡献。
        let script_layers = self.script_layers(data, &ident, &mut notes);

        // PE 只解析一次，供 L2 启发、L3 特征与 L4 仿真共用。把它提到 L2 开关之外是刻意的：
        // 关掉特征码层不该让"能不能脱壳"也跟着变（I1 的独立关停）。
        let looks_pe = ident.kind == fm::Kind::Pe || data.starts_with(b"MZ");
        let parsed: Option<PeView> = if looks_pe {
            PeView::parse(data).ok()
        } else {
            None
        };

        // PE 数据节的单字节 XOR 解码层。**与 script_layers 并列**：
        // 前者只处理文本类对象，后者只在 PE 上生效，两者互不替代。
        let xor_layers = if looks_pe {
            self.xor_layers(data, parsed.as_ref())
        } else {
            Vec::new()
        };

        // L4 受控仿真：同样**在 L2 开关之外**计算。产出有两个去处 —— 给 L2 提供解壳后的字节，
        // 以及为自己观察到的结构性事实出一条封顶的贡献。
        let unpacked = self.unpack(data, parsed.as_ref(), &mut notes);

        // L2 可被单独关停；L1 的放行裁决不可关（否则白名单失效会造成大面积误拦）。
        if self.cfg.enabled.is_on(Layer::Signature) {
            if let Some(name) = &sv.known_malicious {
                out.push(Contribution::new(
                    Layer::Signature,
                    Strength::Definitive,
                    Score::certain(),
                    Some(name.clone()),
                    vec![Evidence::new(EvidenceKind::HashMatch {
                        source: "S1".into(),
                    })
                    .with_note(format!("已知恶意哈希：{name}"))],
                ));
            } else if sv.known_benign {
                notes.push("S1 命中已知良性哈希");
            }

            // 脚本/文档：S2 打在**解码后的明文**上（层已在 L2 开关之外算好）。
            // 顺序不能反 —— 规则打在 `\x49\x45\x58` 上等于没打。
            let mut all_hits: Vec<(r6_sig::Hit, HitOrigin)> = sv
                .hits
                .iter()
                .map(|h| (h.clone(), HitOrigin::Raw))
                .collect();
            let mut seen: std::collections::BTreeSet<u32> = sv.hits.iter().map(|h| h.id).collect();
            for layer in script_layers.iter().take(MAX_DECODED_LAYERS) {
                let text = layer.text.as_bytes();
                let slice = &text[..text.len().min(MAX_DECODED_SCAN_BYTES)];
                for h in self.sig.literals.scan(slice, MAX_DECODED_HITS_PER_LAYER) {
                    // 同一条规则在原文里已经命中过就不重复计：否则"解码后又命中一次"
                    // 会把弱特征合计推高一倍，那是给刷分留口子。
                    if !seen.insert(h.id) {
                        continue;
                    }
                    all_hits.push((h, HitOrigin::Decoded));
                }
            }
            // 解壳后的内存再过一遍 S2 —— 这就是 §7.7.4 说的"对 dump 重跑 S2"。
            // 分数归属仍是 L2：权重来自内容通道的规则，L4 只是让那些字节变得看得见。
            // 同一条规则已经在文件里命中过就不再计第二次，理由与上面那条完全一样。
            let mut unpack_hits: Vec<(r6_sig::Hit, HitOrigin)> = Vec::new();
            let mut inner: Vec<(u64, u32, &[u8], PeView)> = Vec::new();
            for (i, d) in unpacked
                .iter()
                .flat_map(|u| u.dumps.iter().enumerate())
                .take(MAX_UNPACK_DUMPS)
            {
                let slice = &d.bytes[..d.bytes.len().min(MAX_DUMP_SCAN_BYTES)];
                let region = d.bytes.len().min(u32::MAX as usize) as u32;
                for h in self.sig.literals.scan(slice, MAX_DUMP_HITS) {
                    if !seen.insert(h.id) {
                        continue;
                    }
                    unpack_hits.push((h, HitOrigin::Unpacked { va: d.va, region }));
                }
                // 取回的内容有自己的 PE 头 = 内层镜像。它是一份**独立对象**：S1 精确哈希与
                // S4 导入键都按它自己算，命中归属 L4 —— "文件里根本没有这份内容"正是 L4 提供的。
                if let Ok(ip) = PeView::parse(slice) {
                    inner.push((d.va, region, slice, ip));
                }
                let _ = i;
            }
            for (h, origin) in unpack_hits {
                all_hits.push((h, origin));
            }
            if !inner.is_empty() {
                notes.push(format!(
                    "脱壳取回 {} 份内层镜像：只做 S1/S2/S4 复扫，不再对内层递归仿真（一层为限）",
                    inner.len()
                ));
            }
            for (va, region, bytes, ip) in inner.iter() {
                let isha = sha256(bytes);
                if let Some(e) = self.sig.hashes.lookup(&isha) {
                    if e.verdict == r6_sig::HashVerdict::Malicious {
                        out.push(Contribution::new(
                            Layer::Emulation,
                            Strength::Definitive,
                            Score::certain(),
                            Some(e.name.clone()),
                            vec![Evidence::new(EvidenceKind::HashMatch {
                                source: "S1(脱壳内层)".into(),
                            })
                            .with_note(format!(
                                "内层镜像 @{va:#x}（{region} 字节，sha256 {}）命中已知恶意哈希：{}",
                                isha.hex(),
                                e.name
                            ))],
                        ));
                    } else {
                        // 内层是**已知良性**文件（合法安装包里带着系统 DLL 就是这个形态）。
                        // 只记账、不给外层降分，也不套 S7 的放行：放行身份属于那个被许可的对象本身，
                        // 让宿主文件继承它等于"合法软件自带的一切都被加白"。
                        notes.push(format!(
                            "脱壳内层 @{va:#x} 命中已知良性哈希（{}），外层不因此获得放行",
                            e.name
                        ));
                    }
                }
                let feats = Features {
                    imp_dlls: ip.tables.imp_dlls_key(),
                    imp_funcs: ip.tables.imp_funcs_key(),
                };
                for hit in self.sig.match_anchors(&feats) {
                    let tag = hit.feature.tag();
                    out.push(Contribution::new(
                        Layer::Emulation,
                        Strength::Definitive,
                        Score::from_permille(hit.weight),
                        Some(hit.name.clone()),
                        vec![
                            Evidence::new(EvidenceKind::EmulatedAnchor {
                                offset: *va,
                                len: *region,
                            }),
                            Evidence::new(EvidenceKind::FeatureMatch {
                                feature: tag.to_string(),
                                digest: hit.digest,
                            })
                            .with_note(format!(
                                "{}（内层镜像的 S4 {tag} 权重 {}，脱壳 @{va:#x}）",
                                hit.name, hit.weight
                            )),
                        ],
                    ));
                }
            }

            let mut weak_sum: u16 = 0;
            let mut weak_evidence: Vec<Evidence> = Vec::new();
            let mut observe_hits: usize = 0;
            let mut observe_evidence: Vec<Evidence> = Vec::new();
            let mut strong: usize = 0;
            let mut literal_overflow_said = false;
            for (h, origin) in &all_hits {
                let origin = *origin;
                let note = format!("{}（S2 权重 {}，{}）", h.name, h.weight, origin.label());
                if h.weight >= STRONG_LITERAL_WEIGHT {
                    if strong >= MAX_STRONG_HITS {
                        if !literal_overflow_said {
                            notes.push(format!(
                                "精确级字面串命中超过 {MAX_STRONG_HITS} 条，其余仅记账（这条只说一次）"
                            ));
                            literal_overflow_said = true;
                        }
                        if capped_rule_hits.len() < MAX_CAPPED_RULE_NAMES {
                            capped_rule_hits.push(h.name.clone());
                        }
                        continue;
                    }
                    strong += 1;
                    out.push(Contribution::new(
                        Layer::Signature,
                        solo_strength(ctx),
                        Score::from_permille(h.weight),
                        Some(h.name.clone()),
                        origin
                            .evidence(h)
                            .into_iter()
                            .map(|e| e.with_note(note.clone()))
                            .collect(),
                    ));
                } else {
                    weak_sum = weak_sum.saturating_add(h.weight).min(MAX_WEAK_LITERAL_SUM);
                    if weak_evidence.len() < MAX_WEAK_EVIDENCE {
                        weak_evidence.extend(
                            origin
                                .evidence(h)
                                .into_iter()
                                .map(|e| e.with_note(note.clone())),
                        );
                    }
                }
            }
            // —— 条件规则（v2，M5-1；M5-3b 补齐求值面）——
            // 与字面串共用同一套强/弱记账（都是"字节对上了"这一类内容面结论），
            // 但证据是 `RuleHit`（规则名 + 过线的变量计数），不是 `Literal`（某处的字面量）。
            //
            // **求值面与字面串对齐**：原始字节 → 解码层明文 → 脱壳 dump。不接那两个面的话，
            // 打包样本与混淆脚本上"规则不命中"读起来会像"那段内容不存在"，而实际是"没看"。
            // 记账同字面串那条路：**同一条规则跨面只计一次**（否则加一层壳/一层混淆就成了刷分开关）。
            if let Some(rm) = self.sig.rules_matcher.as_ref() {
                let enforce_rules = self.cfg.rules_mode == RulesMode::Enforce;
                notes.push(format!(
                    "v2 条件规则 {} 条：求值面 = 原始字节 + 解码层 + 脱壳 dump（同一条规则跨面只计一次；模式={}）",
                    rm.rules().len(),
                    if enforce_rules { "enforce" } else { "observe" }
                ));
                if !enforce_rules {
                    notes.push(
                        "v2 规则处于观察期：命中只记录、计 0‰、不进融合；保护环需显式 --rules-v2-mode enforce"
                            .to_string(),
                    );
                }
                let mut rule_hits: Vec<(r6_sig::RuleMatch, HitOrigin)> = rm
                    .eval(data)
                    .into_iter()
                    .map(|h| (h, HitOrigin::Raw))
                    .collect();
                let mut seen_rules: std::collections::BTreeSet<String> =
                    rule_hits.iter().map(|(h, _)| h.name.clone()).collect();
                for layer in script_layers.iter().take(MAX_DECODED_LAYERS) {
                    let text = layer.text.as_bytes();
                    let slice = &text[..text.len().min(MAX_DECODED_SCAN_BYTES)];
                    for h in rm.eval(slice) {
                        if seen_rules.insert(h.name.clone()) {
                            rule_hits.push((h, HitOrigin::Decoded));
                        }
                    }
                }
                // PE 数据节的单字节 XOR 解码层（第四个求值面）。
                // 口径见 `LocalScanner::xor_layers`：只解熵居中的数据节窗口，
                // 解出来的字节交给同一套内容规则判 —— 本层不自己下结论（I1）。
                if !xor_layers.is_empty() {
                    notes.push(format!(
                        "XOR 解码层：{} 个窗口还原后像文本，已作为额外求值面（不单独计分）",
                        xor_layers.len()
                    ));
                }
                for dec in xor_layers.iter() {
                    let slice = &dec[..dec.len().min(MAX_DECODED_SCAN_BYTES)];
                    for h in rm.eval(slice) {
                        if seen_rules.insert(h.name.clone()) {
                            rule_hits.push((h, HitOrigin::Decoded));
                        }
                    }
                }
                for d in unpacked
                    .iter()
                    .flat_map(|u| u.dumps.iter())
                    .take(MAX_UNPACK_DUMPS)
                {
                    let slice = &d.bytes[..d.bytes.len().min(MAX_DUMP_SCAN_BYTES)];
                    let region = d.bytes.len().min(u32::MAX as usize) as u32;
                    for h in rm.eval(slice) {
                        if seen_rules.insert(h.name.clone()) {
                            rule_hits.push((h, HitOrigin::Unpacked { va: d.va, region }));
                        }
                    }
                }
                // 命中数**无条件**都要说：0 命中与"规则包没载进来"在一线看起来是同一张脸。
                // 2026-10-22 那次实测就是靠这句才看得见 —— 上线包在 400 件 Dike 恶意上命中 0 件
                // （判决全部由 L3 出），而此前这一行只在**有**命中时才印，"空的"是沉默的。
                let rule_total = rule_hits.len();
                let mut rule_strong = 0usize;
                let mut rule_weak = 0usize;
                // 超限那句话**只说一次**：以前每条超限规则都推一行，20 条超限就把 16 行的
                // 记账额度全占了（这正是"本件过线"那行在 enforce 下消失的直接原因）。
                let mut strong_overflow_said = false;
                // 全部命中规则名（去重、首次出现序）。**在报告挑主命中之前**取全 ——
                // 否则这份名单就只是"主命中那几条"，仪器又要靠猜（2026-11-04 的假阳闸教训）。
                {
                    let mut seen = std::collections::BTreeSet::new();
                    for (hit, _origin) in &rule_hits {
                        if seen.insert(hit.name.clone())
                            && rule_hit_names.len() < MAX_RULE_HIT_NAMES
                        {
                            rule_hit_names.push(hit.name.clone());
                        }
                    }
                }
                for (hit, origin) in rule_hits {
                    let author = if hit.author.is_empty() {
                        "未署名".to_string()
                    } else {
                        hit.author.clone()
                    };
                    let witness = hit
                        .witness
                        .iter()
                        .map(|(v, n)| format!("{v}×{n}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    // 单串规则命中一个**签名可信**的厂商二进制时不足以定罪 ⇒ 降为询问档。
                    // 合取规则（两段互不相干的字面量同时成立）不受影响：那是两路证据。
                    let solo = rm.rules().rules[hit.rule_idx].is_solo();
                    let trusted_solo = solo && ctx.publisher_trust.is_trusted();
                    let note = format!(
                        "{}（v2 规则，权重 {}，作者 {}；过线变量 {}；{}{}{}）",
                        hit.name,
                        hit.weight,
                        author,
                        witness,
                        origin.label(),
                        if enforce_rules {
                            ""
                        } else {
                            "；观察期：不计 Definitive"
                        },
                        if trusted_solo {
                            "；该文件签名链到本机信任根 ⇒ 单串证据不足以定罪，降为询问档"
                                .to_string()
                        } else if solo {
                            match ctx.publisher_trust {
                                PublisherTrust::Untrusted(code) => format!(
                                    "；发布者签名未通过验证（HRESULT 0x{code:08X}）⇒ 单串证据仍可定罪"
                                ),
                                PublisherTrust::Unknown => {
                                    "；本次未做发布者验签 ⇒ 单串证据仍可定罪".to_string()
                                }
                                PublisherTrust::Trusted => String::new(),
                            }
                        } else {
                            String::new()
                        }
                    );
                    let mut ev = vec![Evidence::new(EvidenceKind::RuleHit {
                        rule_id: hit.name.clone(),
                        module_version: ContentVersion::new(0, 0, 1),
                    })
                    .with_note(note)];
                    // 命中在脱壳内存里：锚点必须跟着走 —— 只留规则名会让人以为命中的是文件自己的字节
                    if let HitOrigin::Unpacked { va, region } = origin {
                        ev.insert(
                            0,
                            Evidence::new(EvidenceKind::EmulatedAnchor {
                                offset: va,
                                len: region,
                            })
                            .with_note("规则命中在仿真取回的内存块里，不是文件字节"),
                        );
                    }
                    if enforce_rules && hit.weight >= STRONG_LITERAL_WEIGHT {
                        if strong >= MAX_STRONG_HITS {
                            if !strong_overflow_said {
                                notes.push(format!(
                                    "强命中超过 {MAX_STRONG_HITS} 条，其余仅记账（这条只说一次）"
                                ));
                                strong_overflow_said = true;
                            }
                            if capped_rule_hits.len() < MAX_CAPPED_RULE_NAMES {
                                capped_rule_hits.push(hit.name.clone());
                            }
                            continue;
                        }
                        strong += 1;
                        rule_strong += 1;
                        out.push(Contribution::new(
                            Layer::Signature,
                            if trusted_solo {
                                Strength::Indicative
                            } else {
                                Strength::Definitive
                            },
                            Score::from_permille(hit.weight),
                            Some(hit.name.clone()),
                            ev,
                        ));
                    } else if !enforce_rules {
                        // 观察期：命中只入证据表。**一分不给**是对"不动作"的硬保证：
                        // 只要规则分进了融合，它就能和别的层凑够阈值，或替后者补上证据。
                        observe_hits += 1;
                        if observe_evidence.len() < MAX_WEAK_EVIDENCE {
                            observe_evidence.extend(ev);
                        }
                    } else {
                        rule_weak += 1;
                        weak_sum = weak_sum
                            .saturating_add(hit.weight)
                            .min(MAX_WEAK_LITERAL_SUM);
                        if weak_evidence.len() < MAX_WEAK_EVIDENCE {
                            weak_evidence.extend(ev);
                        }
                    }
                }
                notes.push_measured(format!(
                    "v2 规则：载入 {} 条，本件过线 {rule_total} 条（进融合强 {rule_strong}、弱 {rule_weak}、观察期 {observe_hits}）",
                    rm.rules().len()
                ));
            } else {
                // 三态必须各有话：**没载规则包** / 载了但本件 0 命中 / 载了且有命中。
                // 少第一句的话，"这条判决里没有内容面规则"就只能靠读旗标反推。
                notes.push_measured(
                    "v2 规则：未装载规则包（0 条在场）⇒ 本件的内容面没有规则这一路".to_string(),
                );
            }

            if observe_hits > 0 {
                notes.push(format!(
                    "v2 规则观察期命中 {observe_hits} 条：只记录、计 0‰（不参与判决）"
                ));
                out.push(
                    Contribution::new(
                        Layer::Signature,
                        Strength::Indicative,
                        Score::zero(),
                        None,
                        observe_evidence,
                    )
                    .record_only(),
                );
            }
            if weak_sum > 0 {
                out.push(Contribution::new(
                    Layer::Signature,
                    Strength::Indicative,
                    Score::from_permille(weak_sum),
                    None,
                    weak_evidence,
                ));
            }

            // PE 静态启发：只出概率级结论。结构信号再多也只够到 V2（§7.10 第 2 条）。
            if looks_pe {
                match parsed.as_ref() {
                    Some(pe) => {
                        // 可控/不可变**分成两条贡献**，而不是打成一个数再整体标记。
                        // 旧的写法只在"每条信号都可控"时才标 mutable_only —— 一条 25‰ 的
                        // 缺 GuardCF 就能让 60‰ 的可控刷分披上"不可变"的外衣。分开以后，
                        // 可控部分走融合层那道全局上限（跨所有层合计 ≤ MUTABLE_ONLY_CAP‰），
                        // 于是"V2 以上必须有不可变依据"是实现出来的，不是碰巧成立的。
                        let split = pe.heuristic_split();
                        let ev_of = |want_mutable: bool| -> Vec<Evidence> {
                            pe.signals
                                .iter()
                                .filter(|s| s.is_mutable() == want_mutable)
                                .take(MAX_PE_EVIDENCE)
                                .map(|s| {
                                    Evidence::new(EvidenceKind::Anomaly {
                                        code: s.code.as_str().to_string(),
                                        mutable: s.is_mutable(),
                                    })
                                    .with_note(s.detail.unwrap_or(s.code.as_str()).to_string())
                                })
                                .collect()
                        };
                        if split.fixed.value() > 0 {
                            out.push(Contribution::new(
                                Layer::Signature,
                                Strength::Indicative,
                                split.fixed,
                                None,
                                ev_of(false),
                            ));
                        }
                        if split.mutable_counted > 0 {
                            out.push(
                                Contribution::new(
                                    Layer::Signature,
                                    Strength::Indicative,
                                    Score::from_permille(split.mutable_counted),
                                    None,
                                    ev_of(true),
                                )
                                .mutable_only(),
                            );
                        }
                        // S4 结构化锚点：键由引擎算（口径在 r6-pe，由独立 Python oracle 钉住），
                        // 规则本身从内容通道下发 —— 引擎里不硬编码任何具体样本的键（I1）。
                        // 命中记精确级：泛化特征不看字节看行为面结构，改名/改时间戳/重排节表
                        // 都动不了它，这是它比 S2 字面串更耐变形、也更够格单独定性的原因。
                        let feats = Features {
                            imp_dlls: pe.tables.imp_dlls_key(),
                            imp_funcs: pe.tables.imp_funcs_key(),
                        };
                        for hit in self.sig.match_anchors(&feats) {
                            let tag = hit.feature.tag();
                            out.push(Contribution::new(
                                Layer::Signature,
                                Strength::Definitive,
                                Score::from_permille(hit.weight),
                                Some(hit.name.clone()),
                                vec![Evidence::new(EvidenceKind::FeatureMatch {
                                    feature: tag.to_string(),
                                    digest: hit.digest,
                                })
                                .with_note(format!(
                                    "{}（S4 {tag} 权重 {}）",
                                    hit.name, hit.weight
                                ))],
                            ));
                        }
                        // 导入表意图（L6 行为面）：把"程序具备哪些能力"接进主判决。
                        //
                        // 为什么需要这一路：v8 的两万条规则是从已知样本派生的字节签名，
                        // 对"结构干净、语义恶意"的样本零命中；316 维模型全是结构特征。
                        // 于是一个真实病毒只要不加壳、不导入被规则写死的字节片段，
                        // 就能落进 V1 安全通道（红队 74/74 实测）。
                        //
                        // 误报面被数据钉过：1600 件真实良性（NuGet）+162 件原生 mingw 工具
                        // +40 件 System32 的 triage_prior 全部 ≤9；而具备 ≥2 个计分族或
                        // 出现致命组合的样本 prior ≥30。30 是这两堆数据之间的空隙，不是拍的。
                        //
                        // 强度刻意只给 Indicative：导入表证明"程序**能**做这些事"，
                        // 不证明"它**正在**做"。调试器/安装器/备份软件会合法导入这些 API。
                        // 所以它单独最多到询问档（V2），要阻断必须与另一路证据交叉
                        // （融合层的 consensus 门槛要求 total≥800 且非 ML 层≥300，
                        // 且**受信发布者不参与** —— 带合法签名的正常软件因此天然豁免，
                        // 这是这条通道敢给到 800 的安全网）。
                        //
                        // 系数 ×8 与阈值 20 的标定依据（2026-11-17 实测，非拍脑袋）：
                        // · 良性侧最高读数 **19**（System32/OneDriveSetup.exe，合法安装器：
                        //   加密 + 目录操作都合法），其余约 1,970 件良性（1600 NuGet +
                        //   162 原生 mingw 工具 + 150 System32 + 59 红队良性）全部 ≤9；
                        // · 恶意侧 Round2 有 11 件落在 **26**（crypto 14 + discovery 3 +
                        //   致命组合"先枚举再加密" 9）—— 真实勒索形态的加密+删目录链。
                        // 20 是这两堆数据之间的分界（19 与 26 之间），不是拍的。
                        //
                        // 曲线：prior=20→160（V1 记账）、prior=26→208（仍不到 prompt_min 300，
                        // 导入表单独不定罪）、prior=40→320（V2 起疑）、prior=100→800（封顶）。
                        // 要到 V3 仍须另一路证据交叉（consensus 门槛 800 + 非 ML ≥300）。
                        // 勒索四元组：CryptEncrypt + CryptGenKey + 文件枚举 + 删除目录/文件。
                        //
                        // 为什么单独拎出来：这四个原语合起来就是"生成密钥 → 遍历文件 →
                        // 加密 → 删原件"的完整勒索动作。Round3 红队样本正是这个形态
                        // （`svchost_update.exe` 等 11 件），但导入意图 prior 只有 19，
                        // 卡在阈值下，于是整批 V0 放行。
                        //
                        // 强度与分数：Indicative + 400‰ ⇒ 与结构底噪（73）合计 473，
                        // 落在 prompt_min(300) 之上、block_min(600) 之下 = **V2 询问档**。
                        // 不给阻断，是因为 400 件 System32 里有 2 件命中（WinSAT、certutil，
                        // 都是微软签名的真工具：它们确实会加密+枚举+删除）。误伤它们的代价
                        // 比放过一个勒索样本更高 —— 这也是引擎"宁可多问不可错拦"的既有纪律。
                        if let Some(combo) = ransomware_triad(pe) {
                            if self.cfg.enabled.is_on(Layer::Behavior) {
                                out.push(Contribution::new(
                                    Layer::Behavior,
                                    Strength::Indicative,
                                    Score::from_permille(W_RANSOM_TRIAD),
                                    None,
                                    vec![Evidence::new(EvidenceKind::Anomaly {
                                        code: "pe.ransomware_triad".into(),
                                        mutable: false,
                                    })
                                    .with_note(combo)],
                                ));
                            }
                        }
                        // 空壳大节（"填充膨胀"）：大节里几乎只有同一个字节值 ⇒ 那是填充不是数据。
                        // 红队 Round2 用这招把 `.rdata` 撑到 1.6 MB / 99.9% 零，完全绕过结构信号。
                        // 判据与真实 PE 的间隔见 `HOLLOW_DOMINANT_PERMILLE` 的注释（良心上限 82.8%）。
                        // 强度是 Indicative（结构类结论按引擎纪律最多到共识阻断），
                        // 但分给得高：它单独能把 total 推过 consensus_block_min(800)，
                        // 因为"250 KB 以上几乎全是同一个字节"在真实软件里确实罕见。
                        if let Some((sec_name, sec_len, dominant_permille)) =
                            hollow_large_section(data, pe)
                        {
                            let extreme = sec_len >= HOLLOW_EXTREME_SECTION
                                && dominant_permille >= HOLLOW_EXTREME_PERMILLE;
                            let score = if extreme {
                                W_HOLLOW_SECTION_EXTREME
                            } else {
                                W_HOLLOW_SECTION
                            };
                            out.push(Contribution::new(
                                Layer::Signature,
                                Strength::Indicative,
                                Score::from_permille(score),
                                None,
                                vec![Evidence::new(EvidenceKind::Anomaly {
                                    code: "pe.hollow_large_section".into(),
                                    mutable: false,
                                })
                                .with_note(format!(
                                    "空壳大节：{sec_name} 原始体积 {} KiB，最常见字节占比 {}‰ \
                                     （真实软件上限约 828‰）⇒ 该节大部分是填充而非数据",
                                    sec_len / 1024,
                                    dominant_permille
                                ))],
                            ));
                        }
                        let has_code = pe.sections.iter().any(|s| s.is_executable());
                        let intent = r6_pe::import_intent::analyze(&pe.tables, has_code);
                        // I1：每一层都必须可单独关停。Behavior 层关掉时这条不生效。
                        if self.cfg.enabled.is_on(Layer::Behavior) && intent.triage_prior >= 20 {
                            let fams = intent
                                .families
                                .iter()
                                .filter(|f| f.scoring_rules > 0)
                                .map(|f| format!("{}({})", f.family.tag(), f.scoring_rules))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let pairs = if intent.lethal_pairs.is_empty() {
                                "无".to_string()
                            } else {
                                intent
                                    .lethal_pairs
                                    .iter()
                                    .map(|(why, _)| *why)
                                    .collect::<Vec<_>>()
                                    .join("+")
                            };
                            let mut note = format!(
                                "导入表意图 prior={}（{}）：计分族 {fams}，致命组合 {pairs}",
                                intent.triage_prior, intent.band
                            );
                            if intent.coverage.resolution_hidden {
                                note.push_str(
                                    "；存在动态解析原语 ⇒ 静态导入表可能不完整（不计分的那部分看不见）",
                                );
                            }
                            out.push(Contribution::new(
                                Layer::Behavior,
                                Strength::Indicative,
                                Score::from_permille(
                                    intent.triage_prior.saturating_mul(8).min(800),
                                ),
                                None,
                                vec![Evidence::new(EvidenceKind::Anomaly {
                                    code: "pe.import_intent".into(),
                                    mutable: false,
                                })
                                .with_note(note)],
                            ));
                        }
                    }
                    None => out.push(Contribution::new(
                        Layer::Signature,
                        Strength::Indicative,
                        Score::from_permille(W_PE_UNPARSEABLE),
                        None,
                        vec![Evidence::new(EvidenceKind::Anomaly {
                            code: "pe.unparseable".into(),
                            mutable: false,
                        })
                        .with_note("MZ 头在但结构解析失败")],
                    )),
                }
            }
        } else {
            notes.push("L2 特征码层已被关停");
        }

        // L3 模型：**在 L2 开关之外**算 —— 关掉特征码层不该连带关掉机器学习层（I1 的独立关停）。
        // 它原先嵌在 L2 分支里，于是 `--disable L2` 会顺手把模型也关掉，而输出上看不出差别。
        //
        // 融合布局的模型要**仿真执行事实**：那不是 PE 字节的一部分，
        // 所以把 `unpacked`（本轮 L4 仿真的结果）一并传进去。
        // 仿真没跑（`unpacked = None`）时融合抽取器按"缺席"处理（`mask.emu_ran=0`），
        // 不补零、不假装观测到。
        out.extend(self.ml_contributions(
            parsed.as_ref(),
            data,
            self.feature_clock(ctx),
            unpacked.as_ref(),
            &mut notes,
        ));

        // L9 **非 PE 结构判据层**（2026-11-21 架构改动）。
        //
        // 用户点名的问题：不能拿「模型只吃 PE」当挡箭牌，把 ELF/Mach-O/脚本整片留成
        // 「没看」。这里给这些面补一条**独立观测线**：解析程序头/load command/文本游程，
        // 产出可解释事实、覆盖缺口声明与一条封顶的 Indicative 贡献。
        // 它不进模型、不改 GBDT 布局、不做字面串匹配（那是 L2 的活），也不单独阻断。
        let structural_obs = if self.cfg.enabled.is_on(Layer::Specialized) {
            crate::nonpe::analyze(data, data.len() as u64)
        } else {
            None
        };
        let structural = structural_obs
            .as_ref()
            .map(crate::nonpe::structural_lines)
            .unwrap_or_default();
        if let Some(o) = structural_obs.as_ref() {
            if o.score > 0 {
                let ev: Vec<Evidence> = o
                    .facts
                    .iter()
                    .filter(|c| c.starts_with("w_"))
                    .take(MAX_PE_EVIDENCE)
                    .map(|c| {
                        Evidence::new(EvidenceKind::Anomaly {
                            code: (*c).to_string(),
                            mutable: o.mutable_only,
                        })
                        .with_note(format!("结构观测（L9，{}）：{c}", o.fmt))
                    })
                    .collect();
                let mut c = Contribution::new(
                    Layer::Specialized,
                    Strength::Indicative,
                    Score::from_permille(o.score),
                    None,
                    ev,
                );
                // ELF/Mach-O 头字段是攻击者可单方修改的 ⇒ 受 MUTABLE_ONLY_CAP=60 压制，
                // 且单独会触发 no_immutable_basis，只能停在 V1(Record)。
                if o.mutable_only {
                    c = c.mutable_only();
                }
                // **控制闸**：一条 3–6 bit 的弱观测不得充当共识阻断的"第二层"。
                // 它仍进总分与证据表，能把 V0 抬到 V1/V2，但不能靠"多一个可解释层"
                // 让 930 分的 V2 直接变 V3（实测见 fuse.rs 的注释）。
                c = c.consensus_ineligible();
                out.push(c);
            }
            notes.push(format!(
                "L9 结构层：{} 已解析，{} 条事实，最强轴 {}（{} bit → {}‰，V1 上限）；{}",
                o.fmt,
                o.facts.len(),
                o.best_axis.unwrap_or("无"),
                o.best_llr,
                o.score,
                o.detail
            ));
            for g in &o.gaps {
                notes.push(format!("L9 结构层覆盖缺口：{g}"));
            }
        }

        // L4 自己的贡献：**只为自己观察到的结构性事实**出分，且合计压在询问档之下。
        // "解开一个包"这件事本身不是罪证 —— 合法加壳软件满地都是（§7.7.1 把壳类型作为 ML
        // 特征而不是惩罚项就是这个道理）。所以这里出的是"它直接发 syscall""它动态解析 API"
        // "它来探测我们在不在仿真里"这类**行为形态**，不是"它被加壳了"。
        if let Some(u) = unpacked.as_ref() {
            let mut ev: Vec<Evidence> = Vec::new();
            let mut score: u16 = 0;
            let add = |code: &str, w: u16, ev: &mut Vec<Evidence>, score: &mut u16| {
                *score = score.saturating_add(w).min(MAX_EMU_STRUCT_SCORE);
                if ev.len() < MAX_PE_EVIDENCE {
                    ev.push(
                        Evidence::new(EvidenceKind::Anomaly {
                            code: code.to_string(),
                            mutable: false,
                        })
                        .with_note(format!("仿真观察（L4，{w}‰）：{code}")),
                    );
                }
            };
            if u.direct_syscall() {
                add(
                    "emu.direct_syscall",
                    W_EMU_DIRECT_SYSCALL,
                    &mut ev,
                    &mut score,
                );
            }
            if u.count_trigger(|t| matches!(t, r6_emu::Trigger::DynamicResolve { .. })) > 0 {
                add(
                    "emu.api_hashing",
                    W_EMU_DYNAMIC_RESOLVE,
                    &mut ev,
                    &mut score,
                );
            }
            // 自解码：仿真亲眼看到"向已可执行页写指令"（写后执行 / 边写边执行），
            // 与中性的"解开一个包"不同——后者写 RW 页再切 RX，这条写的时候页已可执行。
            // 真实 PE 分母恶意 14 / 良性 0，判据与读数见对应规格。
            if u.has_self_decoding() {
                add("emu.self_decode", W_EMU_SELF_DECODE, &mut ev, &mut score);
            }
            // 共现闸：光探测环境不算"在躲检测"，必须与 DynamicResolve / DirectSyscall
            // 之一共现才升级为 emu.evasion_probe。判据唯一来源在 r6-emu，两处消费者共用。
            if u.evasion_probe_confirmed() {
                add("emu.evasion_probe", W_EMU_ANTIPROBE, &mut ev, &mut score);
            }
            if score > 0 {
                out.push(Contribution::new(
                    Layer::Emulation,
                    Strength::Indicative,
                    Score::from_permille(score),
                    None,
                    ev,
                ));
            }

            // 加密链**行为**探针（可选、默认关）：仿真确实执行了"获取上下文+生成密钥+
            // 加/解密"这条链时，出一条 Behavior 层 Indicative 贡献，走 fuse 的共识阻断。
            // 双闸门：静态导入完整链（触发仿真，见 unpack）+ 动态真实执行（这里确证），
            // 缺一不可 —— 合法证书 DLL 导入了这些 API 却不会执行，被这道动态闸排除。
            // 它是可解释行为、mutable=false（API 执行事实不可事后篡改），受 I1 独立关停约束。
            if self.cfg.unpack.crypto_chain_probe
                && self.cfg.enabled.is_on(Layer::Behavior)
                && executed_crypto_execution_chain(u)
            {
                let chain = [
                    "CryptAcquireContext",
                    "CryptGenKey",
                    "CryptEncrypt/CryptDecrypt",
                ]
                .join(" → ");
                out.push(Contribution::new(
                    Layer::Behavior,
                    Strength::Indicative,
                    Score::from_permille(W_CRYPTO_CHAIN_EXECUTED),
                    None,
                    vec![Evidence::new(EvidenceKind::Anomaly {
                        code: "behavior.crypto_chain_executed".into(),
                        mutable: false,
                    })
                    .with_note(format!(
                        "仿真确证完整加密执行链（行为探针，+{W_CRYPTO_CHAIN_EXECUTED}‰）：{chain}"
                    ))],
                ));
                notes.push(format!("加密链行为探针：仿真确证执行完整链（{chain}）"));
            }
        }

        // L9 自己的贡献：混淆程度。概率级，且 `obfuscation_score` 的上限压在阻断档之下 ——
        // 混淆不是罪，minified 的合法前端脚本同样是高混淆形态。
        if self.cfg.enabled.is_on(Layer::Specialized) && !script_layers.is_empty() {
            let score = r6_script::obfuscation_score(&script_layers);
            if score > 0 {
                out.push(Contribution::new(
                    Layer::Specialized,
                    Strength::Indicative,
                    Score::from_permille(score),
                    None,
                    r6_script::evidence_for(&script_layers, MAX_OBFUSCATION_EVIDENCE),
                ));
            }
        }

        self.scan_text_office(data, &mut out, &mut notes);
        if ident.kind == fm::Kind::Lnk {
            self.scan_lnk(data, &mut out, &mut notes);
        }
        (
            out,
            notes,
            admission,
            ident,
            capped_rule_hits,
            rule_hit_names,
            structural,
        )
    }

    /// L3 机器学习的两条臂：线性评分卡（`model`，v1 特征表）与 GBDT（`trees`，当前布局 r6-vec3 + 校准表）。
    ///
    /// 三条判决纪律都在这一个函数里落地，而不是散在调用点：
    /// 1. **默认 `Indicative`** —— §7.10.1 第 1 条把"单一 ML 源不得独立触发 V3"一般化了。
    ///    **§4.6 的修订不是取消这条，而是给它加了一个几乎打不开的门**：模型只有在
    ///    `model_gate` 的三关全过时才升 `Definitive`（输入面=内容面且有元数据变体实测、
    ///    校准阈值+回归集 FPR 上界、归因条数够），而今天没有任何模型带这种主张。
    ///    即便升了级，它给融合总分的贡献仍受装载期 `cap < BLOCK_MIN` 限制
    ///    （`r6_ml::calibration`）—— **升级改变的是"能不能当确证依据"，不是"能不能单独抬到阻断线"**。
    /// 2. **黑箱分数不进证据链**（§7.9.2 第 4 条）—— 证据永远是 Top-K 特征贡献。GBDT 的
    ///    Top-K 来自沿决策路径的整数归因，`Σ 归因 + base == 原始分` 精确成立
    ///    （`r6_ml::trees::Attribution`），所以解释与分数不可能各说各话。
    /// 3. **只有可控列撑着的分数不算依据** —— 如果一份 GBDT 读数的正向归因**全部**来自攻击者
    ///    可单方改写的列（时间戳、版本号、入口节名分类、junk import 计数），这条贡献就标
    ///    `mutable_only`，于是在融合层被 `MUTABLE_ONLY_CAP` 压住。这就是 M2-13 那条
    ///    "V2 以上必须有不可变依据"在 ML 层的写法；逐列封顶不做（那会削掉模型最有用的部分），
    ///    只在"再没有别的依据"时整体降级。
    /// 特征时钟：**唯一取值点**。
    ///
    /// 规则只有一条 —— 谁扫描谁给时刻：`ctx.now > 0` 用它（显式指定，可复现），
    /// 否则取扫描时刻的系统时间（生产路径）。模型的 `ref_unix` **不参与**这里：
    /// 它是元数据、不是第二个时钟源。两处各取一个时刻，就会出现"评测里和线上不同分"。
    fn feature_clock(&self, ctx: &Context) -> Option<i64> {
        if ctx.now > 0 {
            return Some(ctx.now);
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64)
    }

    fn ml_contributions(
        &self,
        pe: Option<&PeView>,
        data: &[u8],
        now: Option<i64>,
        emu: Option<&r6_emu::emu::Outcome>,
        notes: &mut Notes,
    ) -> Vec<Contribution> {
        if self.cfg.model.is_none() && self.cfg.trees.is_none() {
            // 没有模型是**正常状态**（§8.2 的自足定义），不记账也不报错。
            return Vec::new();
        }
        if !self.cfg.enabled.is_on(Layer::MachineLearning) {
            notes.push("L3 模型层已被关停".to_string());
            return Vec::new();
        }
        let Some(pe) = pe else {
            // 如实记账："这一层没评"与"评了没发现问题"在输出上必须能分开。
            notes.push("L3 未评分：不是可解析出头的 PE（模型只看 PE 结构特征）".to_string());
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(model) = self.cfg.model.as_ref() {
            let v = r6_ml::extract(pe, data);
            let score = model.score(&v);
            if score > 0 {
                out.push(Contribution::new(
                    Layer::MachineLearning,
                    Strength::Indicative,
                    Score::from_permille(score as u16),
                    None,
                    vec![Evidence::new(EvidenceKind::ModelFeatures {
                        model: format!("{}@v{}", model.name, model.version),
                        top_features: model.explain(&v),
                    })
                    .with_note(format!(
                        "模型 {} 给出 {score}/1000（特征表 v{}）",
                        model.name,
                        r6_ml::FEATURE_SPEC_VERSION
                    ))],
                ));
            }
        }
        if let Some(t) = self.cfg.trees.as_ref() {
            // 记账：这次用的哪个时刻。只在模型真的依赖时钟列（训练纪元 > 0）时写一行，
            // 否则每份扫描都多一条噪声。可复现性靠的就是这一行 —— 有了时刻，同一文件
            // 可以在任何时候逐位重放。
            if t.reference_time() > 0 {
                if let Some(n) = now {
                    notes.push(format!(
                        "证书有效性按参考时刻 {n}（Unix 秒）判定；模型训练纪元 {}",
                        t.reference_time()
                    ));
                    // 证书只会越来越过期 ⇒ 分布单向下移。超期只提示，**不改分**：
                    // 按日期改分等于另一种不可复现，正是本轮要避免的。
                    if n - t.reference_time() > 365 * 86_400 {
                        notes.push(format!(
                            "模型纪元已超期：距训练时刻 {} 超过 12 个月，sig.* 列可能漂移，建议重训",
                            t.reference_time()
                        ));
                    }
                }
            }
            // 阶段 1：按模型声明的布局路由抽取器，而不是永远走 vec2::extract。
            // 未注册的布局**不补零、不退回旧抽取器** —— 那是「同名同序不同义」
            // 的静默偏斜，正是 r6-vec2→vec3 升号要防的失效。此处是本函数最后一段，
            // 直接返回 out（v1 线性卡的贡献已经在里面）。
            //
            // **路由只有这一份**（`layouts::extract_routed`）：融合布局的主干是仿真执行事实，
            // 不在 PE 字节里，必须走 `dyn_extractor`。以前这里写死 `extract_for`（PE 抽取器），
            // 对融合布局会命中 `vecdyn::panic_extractor` ⇒ 引擎扫到融合模型直接 panic。
            let fusion = r6_ml::layouts::get(t.layout()).is_some_and(|d| d.is_fusion());
            let dyn_inputs = fusion.then(|| r6_ml::vecdyn::DynInputs { emu, cloud: None });
            let Some(v) = r6_ml::layouts::extract_routed(
                t.layout(),
                true,
                Some(pe),
                data,
                now,
                dyn_inputs.as_ref(),
            ) else {
                notes.push(format!(
                    "L3 GBDT 未评分：布局 {} 没有内置抽取器（fail-closed，不补零）",
                    t.layout()
                ));
                return out;
            };
            match t.read(&v) {
                Ok(r) => {
                    if r.contribution == 0 {
                        // 低于最低锚点：模型"什么都不说"。这也是一种结论，要写下来 ——
                        // 否则"校准表把大多数良性压到 0"与"模型没跑"看起来一样。
                        notes.push(format!(
                            "GBDT {} 概率 {}‰ 低于最低锚点，不贡献分数",
                            t.label(),
                            r.probability_permille
                        ));
                    } else {
                        let note = format!(
                            // 模型身份在 `model` 字段里，说明里就不再重复一遍（渲染出来是
                            // "模型 X：…" —— 再写一次 X 只让人多读一遍）
                            "概率 {}‰ → 校准贡献 {}‰（锚点 {}，cap {}‰）；\
                             原始分 {}（起点 {}）；正向归因中可控列占 {}‰{}",
                            r.probability_permille,
                            r.contribution,
                            t.anchors_text(),
                            t.cap(),
                            r.raw,
                            r.base,
                            r.mutable_share_permille,
                            if r.rests_only_on_mutable() {
                                "（正向依据全部来自可控列，按可控贡献计）"
                            } else {
                                ""
                            }
                        );
                        // §4.6：模型**可以**是确证级，但只有三关全过才是。判据不许在这儿复制一份，
                        // 一律走 `model_gate`（两处实现 = 将来一定有一处是过时的）。
                        let mut strength = Strength::Indicative;
                        let mut kind = EvidenceKind::ModelFeatures {
                            model: t.label(),
                            top_features: r.top.clone(),
                        };
                        if let Some(att) = self.cfg.model_attestation.as_ref() {
                            let claim = att.claim(r.probability_permille, r.top.len());
                            let miss = crate::model_gate::missing_gates(&claim);
                            if miss.is_empty() {
                                strength = Strength::Definitive;
                                let inv = att
                                    .invariance
                                    .expect("第一关要求有实测，缺它就不可能走到这里");
                                kind = EvidenceKind::ModelDefinitive {
                                    model: t.label(),
                                    // 记的是**判据实际用的那两个数**（可判定带 51–949‰），不是全体比例：
                                    // 账本要能回答"当时凭什么算确证"，而全体比例里混着 0→0 与 1000→1000 的对。
                                    invariance_ratio_permille: inv.decisive_ratio_permille(),
                                    invariance_pairs: inv.pairs,
                                    invariance_decisive: inv.decisive,
                                    threshold_permille: att.threshold_permille,
                                    fpr_permille: att.fpr_permille,
                                    top_features: r.top.clone(),
                                };
                            } else {
                                // 有主张但没过：把缺项写进记账，让运维看得见"为什么仍只是询问档"。
                                notes.push(format!("模型确证三关未过：{}", miss.join("；")));
                            }
                        }
                        let c = Contribution::new(
                            Layer::MachineLearning,
                            strength,
                            Score::from_permille(r.contribution),
                            None,
                            vec![Evidence::new(kind).with_note(note)],
                        )
                        // 原始概率要带给融合层：校准贡献被封顶 400‰，看不出"满置信"与"刚过锚点"的差别，
                        // 而高置信阻断路径（FusePolicy::model_conf_block_min）正是按原始概率判的。
                        //
                        // **曾经在这里按文件体积压过独断权，已撤回。** 理由：
                        // 19 KB 的 UWP 启动器被模型判 925‰ 确实是误报（本机 2000 件白里有 2 件），
                        // 但 OOD 黑样本里同样有一大批 6~32 KB 的真恶意件，靠"小于 32 KiB 就不许独断"
                        // 一刀切会把它们一起放过：实测 OOD 黑从 99.28% 掉到 88.45%，丢 30 件。
                        // 体积在这个区间没有区分力 —— 正确的修法是把这类白样本补进训练集，
                        // 让模型自己学会，而不是在判决层拉一道会误伤召回的闸。
                        .with_model_confidence(r.probability_permille);
                        out.push(if r.rests_only_on_mutable() {
                            c.mutable_only()
                        } else {
                            c
                        });
                    }
                }
                // 维数不符在装载期已经拒掉了（`CalibratedTrees::parse`），走到这里只能是
                // 提取器与布局的维数契约破了。fail-open：不评分、记账、不中断扫描（I3）。
                Err(e) => notes.push(format!("L3 GBDT 未评分：{e}")),
            }
        }
        out
    }

    /// 脚本/文档类对象的去混淆。不是这类对象、或内容不像文本时返回空（并如实记账）。
    fn script_layers(
        &self,
        data: &[u8],
        ident: &fm::Identified,
        notes: &mut Notes,
    ) -> Vec<r6_script::Decoded> {
        if !self.cfg.enabled.is_on(Layer::Specialized) {
            return Vec::new();
        }
        // OneNote（MS-ONESTORE）：恶意投递把 downloader 脚本明文藏在 revision 流尾部
        // （2023-02 OneNote 攻击潮，实测 41/41 样本含脚本 token、30/41 是 hex 字节串）。
        // 二进制整体不像文本，走不到下面通用 deobfuscate，这里单独把内嵌脚本段找出来。
        if ident.kind == fm::Kind::DocOneNote {
            let layers = onenote_script_layers(data, notes);
            return layers;
        }
        // 判据是"内容像文本"，不是"L0 说它是脚本"：引擎拿不到文件名，`.ps1` 这种扩展名
        // 线索在这里根本不存在；而且真实投递经常用 .txt/.log/无扩展名。按类型放行等于
        // 把混淆检测的覆盖面绑在识别器的猜测上。
        let text_like = ident.kind.is_script()
            || matches!(
                ident.kind,
                fm::Kind::DocOle
                    | fm::Kind::DocPdf
                    | fm::Kind::DocRtf
                    | fm::Kind::Html
                    | fm::Kind::Xml
                    | fm::Kind::Text
                    | fm::Kind::IniRegistry
            );
        if !text_like {
            return Vec::new();
        }
        if !r6_script::looks_like_text(data) {
            notes.push(format!(
                "{} 类对象内容不像文本，跳过去混淆（二进制投递形态需要 L5 动态那一半）",
                ident.kind.tag()
            ));
            return Vec::new();
        }
        let limits = r6_script::Limits {
            max_input: data.len().min(MAX_DEOBFUSCATE_INPUT),
            max_decoded: MAX_DECODED_SCAN_BYTES,
            ..Default::default()
        };
        // P1-1：迭代到不动点——每层明文回喂 finder，直到没有新层。
        // 下游 for-layer 循环已把所有层拿去匹配 S2，这里换入口即可让深层明文进规则面。
        let result = r6_script::deobfuscate_fixed_point(data, &limits);
        if result.capped {
            notes.push(format!(
                "{} 类对象反混淆未收敛（{} 轮 / 深度 {} / {} 层触顶）：不宣布覆盖完整，按未展开记账",
                ident.kind.tag(), result.rounds, result.max_depth, result.layers.len()
            ));
        }
        if result.layers.is_empty() {
            notes.push(format!("{} 类对象未发现可还原的混淆形态", ident.kind.tag()));
        }
        result.layers
    }

    /// PE 数据节的**单字节 XOR 解码层**（2026-11-17 红队对抗 Round2 补）。
    ///
    /// ## 为什么需要这一面
    /// v2 规则的求值面原本只有三种：原始字节 / 脚本解码层 / 脱壳 dump。前两者对
    /// "PE 里用单字节 XOR 加密的配置"完全盲：`script_layers` 只处理文本类对象，
    /// `unpack` 只在 `looks_packed` 为真时才跑（而对抗样本故意做成结构干净的良性形态）。
    /// 结果是「字符串层看不见、模型层只认结构」，一份加密的勒索配置可以完全隐形。
    ///
    /// ## 边界（I1：这一层只提供"解码能力"，什么算恶意由内容通道判）
    /// 本函数**不判断恶意**，只把可能的 XOR 密文还原成候选明文，交给现有内容规则去匹配。
    /// 解码器本身不含任何"恶意特征"。
    ///
    /// ## 代价控制（为什么不是"256 个 key 全试一遍"）
    /// 单字节 key 只有 256 种，但**逐 key 全文重扫**在 4.9MB 样本上会变成 CPU 拒绝服务。
    /// 这里的口径：
    /// - 只扫**非可执行**节（配置通常放 `.rdata`/`.data`/`.rsrc`），且节熵落在
    ///   [`XOR_MIN_ENTROPY`]..=[`XOR_MAX_ENTROPY`]（太低是填充，太高是真随机/压缩）；
    /// - 按 [`XOR_WINDOW`] 切片，**先用可打印率挑 key**（对每片只做一次 256×N 的计数，
    ///   再对通过阈值的少数 key 做整片还原），不是"每个 key 都还原整节"；
    /// - 总预算 [`XOR_SCAN_BUDGET`]，超了如实记账停手（不静默截断）。
    fn xor_layers(&self, data: &[u8], pe: Option<&PeView>) -> Vec<Vec<u8>> {
        let Some(pe) = pe else { return Vec::new() };
        // 候选按"最长可读串"排序后再取前 N 个，不是先来先得。
        // 2026-11-17 实测：先来先得会被 6 个垃圾窗口（20-30 字节的偶然可读串）占满，
        // 真正含 243 字节配置的那一片反而没被选上，规则 0 命中。
        let mut cands: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut budget = XOR_SCAN_BUDGET;
        for s in pe.sections.iter() {
            if budget == 0 {
                break;
            }
            // **执行节也要扫**。原本这里写着"可执行节里的字节是机器码，跳过"，
            // 2026-11-17 实测证明这个假设是错的：gcc 把 `static volatile const`
            // 加密配置放进了 `.text`（文件偏移 0x2a80 落在 .text 的 0x400..0x2c00 内），
            // 于是整段配置从来没被解过。真实恶意软件也常把配置塞代码段。
            // 代价用下面的 `XOR_TEXT_BUDGET` 单独封顶，不和数据节抢预算。
            let start = s.raw_pointer as usize;
            let len = s.raw_size as usize;
            if len == 0 || start >= data.len() {
                continue;
            }
            let end = (start + len).min(data.len());
            let sec = &data[start..end];
            if sec.len() < XOR_MIN_WINDOW {
                continue;
            }
            let e = r6_pe::analyze::shannon(sec);
            if !(XOR_MIN_ENTROPY..=XOR_MAX_ENTROPY).contains(&e) {
                continue;
            }
            // **所有节统一封顶**。原本只有执行节有上限，于是 741 KiB 的 .rdata
            // 会扫出 2900 个窗口（实测把单件耗时抬到 228 ms）。配置块就那么几百字节，
            // 每个节扫前 64 KiB 已经足够；真靠后的配置本来就是极少数。
            let scan_len = sec.len().min(XOR_SECTION_BUDGET).min(budget);
            // 按 XOR_WINDOW_STEP 步进、窗口 XOR_WINDOW 重叠切片：密文块不对齐窗口边界，
            // 不重叠就会让"跨界的半个块"每次都落空。
            let mut off = 0usize;
            while off < scan_len {
                if budget == 0 || cands.len() >= MAX_XOR_CANDIDATES {
                    break;
                }
                let take = XOR_WINDOW.min(scan_len - off);
                if take < XOR_MIN_WINDOW {
                    break;
                }
                let win = &sec[off..off + take];
                off += XOR_WINDOW_STEP;
                budget = budget.saturating_sub(win.len());
                // 对每片：统计"哪个 key 能让这一片变成可打印文本"。
                // 只做一遍 256 计数，再挑最好的少数 key 还原 —— 不是 256 次全文还原。
                for &k in best_xor_keys(win).iter() {
                    // **验收用窗口本身，输出用宽区域** —— 两件事分开：
                    // · 验收：只在 `win`（512 B）上看"像不像文本"。密文通常只占宽区域的一小段，
                    //   拿宽区域算可打印率会被周围的机器码稀释掉（实测 243 B 密文 + 1293 B
                    //   机器码 = 16%，直接判负，而它明明是对的）。
                    // · 输出：用同一个 key 解一片更宽的区域，因为密文块常跨窗口边界，
                    //   只解窗口会把一条完整的配置串从中间切断，规则匹配不到。
                    let dec_win: Vec<u8> = win.iter().map(|b| b ^ k).collect();
                    let Some(run) = longest_readable_run(&dec_win) else {
                        continue;
                    };
                    let wide_start = off.saturating_sub(XOR_WINDOW_STEP * 2);
                    let wide_end = (off + take + XOR_WINDOW).min(sec.len());
                    let wide: Vec<u8> = sec[wide_start..wide_end].iter().map(|b| b ^ k).collect();
                    cands.push((run, wide));
                    if cands.len() >= MAX_XOR_CANDIDATES {
                        break;
                    }
                }
            }
        }
        // 按最长可读串从长到短排，取前 MAX_XOR_LAYERS 个。
        // 真实配置块的可读串通常几十到几百字节；噪声窗口只有刚过门槛的 20-30 字节。
        cands.sort_by(|a, b| b.0.cmp(&a.0));
        cands
            .into_iter()
            .take(MAX_XOR_LAYERS)
            .map(|(_, d)| d)
            .collect()
    }

    /// L4 受控仿真（§7.7.4）。返回 `None` = 这一轮**没跑**；`Some(o)` = 跑过，无论有没有取回东西。
    /// 把这两者分开是必须的：报告里"零 dump"如果被读成"这个文件干净"，就等于给加壳样本开了
    /// 一条免检通道 —— 而它恰恰是这一层要处理的对象。
    fn unpack<'a>(
        &self,
        data: &'a [u8],
        pe: Option<&PeView<'a>>,
        notes: &mut Notes,
    ) -> Option<r6_emu::emu::Outcome> {
        if !self.cfg.enabled.is_on(Layer::Emulation) {
            if pe.is_some() {
                notes.push("L4 仿真层已被关停：加壳样本解壳后的内容这一轮不看".to_string());
            }
            return None;
        }
        let pe = pe?;
        let crypto_gate = self.cfg.unpack.crypto_chain_probe && imports_crypto_execution_chain(pe);
        // **融合模型加载时必须每次都仿真**（2026-11-21）。
        //
        // 理由是**口径一致**，不是"多看看更安全"：语料是用
        // `astra model --vec-tsv --layout r6-vecdyn` 采的，那条路对**每个**可解析 PE 都仿真
        // （等价 `unpack.always = true`）。若引擎按默认闸门只仿真"像壳"的样本，
        // 那么服务期绝大多数正常 PE 的 `mask.emu_ran = 0`（缺席），
        // 而语料里这些样本是 `mask.emu_ran = 1`（有观测）——
        // **训练/服务口径漂移**，且漂移的方向是让模型在"没观测"上做了决策。
        // 那种漂移会伪装成"模型效果不好"，而实际是喂进去的东西不一样。
        let fusion_model = self
            .cfg
            .trees
            .as_ref()
            .is_some_and(|t| r6_ml::layouts::get(t.layout()).is_some_and(|d| d.is_fusion()));
        if !self.cfg.unpack.always && !fusion_model && !looks_packed(pe) && !crypto_gate {
            // 静态形态不像被保护过、且（探针开启时）也没声明完整加密链 → 不花仿真预算。
            // 这是设计里的闸门，不是漏检，所以不占一条 note（每个正常 PE 都写一行会把
            // 真正有价值的记账挤掉）。要全盘强制仿真（取证/评测）就设 `unpack.always = true`。
            return None;
        }
        if fusion_model && !self.cfg.unpack.always {
            // 只写一次（每个文件都会走到这里）：说明本轮为什么破了默认闸门。
            notes.push(
                "L4 仿真：已装载融合布局模型 ⇒ 本轮对每个可解析 PE 都仿真（训练/服务口径一致）"
                    .to_string(),
            );
        }
        if crypto_gate && !looks_packed(pe) {
            notes.push(
                "L4 加密链探针命中静态闸门（导入完整加密执行链）：进入仿真做动态确证".to_string(),
            );
        }
        let o = r6_emu::emu::emulate(pe, data, &self.cfg.unpack.budget);
        notes.push(format!(
            "L4 仿真 {} 步：取回 {} 块，停在{}",
            o.steps,
            o.dumps.len(),
            o.stop.describe()
        ));
        // L5：IL 不是 x86，L4 停在这里是对的；托管代码的意图改由静态调用图来读。
        // **只发证据**：这一层不进 fuse、不改 tier，sink 是"调用了什么"不是"有罪"。
        if matches!(&o.stop, r6_emu::emu::Stop::NotEmulable { name, .. } if *name == "CLR/.NET IL")
        {
            match r6_il::summarize(pe, data) {
                Ok(s) => {
                    notes.push(s.summary_line());
                    // `Partial` 只允许报已见 sink；`Refused` 连这个都不给。
                    if s.evidence() != r6_il::Evidence::Refused {
                        for line in s.top_sink_details(2) {
                            notes.push(format!("L5 sink：{line}"));
                        }
                        // v2：带参数的调用证据。这是"写哪个键/连哪个地址/起什么命令"，
                        // 也是这层存在的理由 —— 没有参数，sink 只说明"碰过注册表"。
                        for line in s.call_lines(2) {
                            notes.push(format!("L5 参数：{line}"));
                        }
                        // v3：解释器**算出来**的字符串（Base64/编码/异或循环产物）。
                        // 与字面量分开标注：这一栏是推演结果，不是文件里的字节。
                        for line in s.recovered_lines(2) {
                            notes.push(format!("L5 还原：{line}"));
                        }
                    }
                }
                Err(e) => notes.push(format!("L5 托管层未产出：{e}")),
            }
        }
        if o.stop.is_capability_gap() {
            notes.push(format!(
                "L4 能力边界：{}（{}）",
                o.stop.describe(),
                if o.stop.needs_dynamic_review() {
                    "预算到点，该转动态那一半"
                } else {
                    "子集未覆盖，该扩仿真指令/API 面"
                }
            ));
        }
        Some(o)
    }

    /// zip 的 stored 成员就地展开并各扫一层；其余压缩方式如实记账。
    /// 展开**不取决于特征库是否为空**：结构检查（zip-slip、清单截断记账）和成员 PE 的
    /// 静态启发都是引擎自有能力，拿"这次没 rules 可跑"当理由跳过它们，等于让内容通道的
    /// 空缺悄悄降低保护面 —— 那是 I1 想防的反面。
    /// 容器分派。**未实现与"里面没东西"必须是两回事**：识别成 rar/7z 却静默返回空清单，
    /// 下游就会把"零成员"当成事实，那等于给这类容器开了免检通道（I1 的反面）。
    fn expand_container(
        &self,
        data: &[u8],
        kind: fm::Kind,
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        match kind {
            fm::Kind::ArkZip => self.expand_zip(data, ctx, depth, notes, ledger),
            fm::Kind::ArkCab => self.expand_cab(data, ctx, depth, notes, ledger),
            fm::Kind::DocOle => self.expand_ole(data, ctx, depth, notes, ledger),
            fm::Kind::Email => self.expand_eml(data, ctx, depth, notes, ledger),
            // 单流压缩与 tar：2026-11-20 之前它们只被识别、不被打开（见 r6-archive 的模块文档）。
            fm::Kind::ArkGzip
            | fm::Kind::ArkTar
            | fm::Kind::ArkXz
            | fm::Kind::ArkBzip2
            | fm::Kind::ArkSevenZ
            | fm::Kind::ArkZstd => self.expand_archive(data, kind, ctx, depth, notes, ledger),
            other => {
                notes.push(format!(
                    "{} 容器的展开未实现：只看容器整体，成员一个都没看",
                    other.tag()
                ));
                Ok(Vec::new())
            }
        }
    }

    /// 单流压缩（gzip/xz/bzip2）与 tar / 7z 的展开。
    ///
    /// 与 zip 的分工：zip 的目录解析在 `r6-filemagic`、成员解压在 `r6-engine` 的
    /// `zip_member`（因为要跟 ZipCrypto 口令表联动）；这几类格式的解包整体在
    /// `r6-archive` 里，这里只负责"预算 → 解包 → 逐成员折叠 → 记账"。
    ///
    /// **未实现与"里面没东西"是两回事**：解包失败、方法不支持、零成员，
    /// 三种情况分别记不同的账，都不许静默返回空清单（I1）。
    fn expand_archive(
        &self,
        data: &[u8],
        kind: fm::Kind,
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        let remaining = self.expanded_remaining(ledger);
        if remaining == 0 {
            notes.mark_expand_failure(format!(
                "展开字节预算 {} 已用尽：{} 未展开（不是静默截断）",
                self.cfg.max_total_expanded_bytes,
                kind.tag()
            ));
            return Ok(Vec::new());
        }
        let limit = self.cfg.max_member_bytes.min(remaining);
        let unpacked = match kind {
            fm::Kind::ArkGzip => r6_archive::gzip::gunzip(data, limit),
            fm::Kind::ArkTar => r6_archive::tar::untar(data, limit),
            fm::Kind::ArkXz => r6_archive::xz::unxz(data, limit),
            fm::Kind::ArkBzip2 => r6_archive::bzip2::bunzip2(data, limit),
            fm::Kind::ArkSevenZ => r6_archive::sevenz::extract(data, limit),
            fm::Kind::ArkZstd => r6_archive::zstd::unzstd(data, limit),
            _ => unreachable!("expand_archive 只接受归档类 Kind"),
        };
        let unpacked = match unpacked {
            Ok(u) => u,
            Err(e) => {
                notes.mark_expand_failure(format!(
                    "{} 解包失败：{e}（容器整体仍出结论，但成员内容没看到）",
                    kind.tag()
                ));
                return Ok(Vec::new());
            }
        };
        for n in &unpacked.notes {
            notes.push(format!("{}：{n}", kind.tag()));
        }
        if unpacked.members.is_empty() {
            notes.mark_expand_failure(format!(
                "{} 解包后零成员：内容一个都没看到（不是没有内容）",
                kind.tag()
            ));
            return Ok(Vec::new());
        }
        let shown = unpacked.members.len().min(self.cfg.max_container_entries);
        if unpacked.members.len() > shown {
            notes.mark_expand_failure(format!(
                "{} 成员 {} 个，仅处理前 {} 个",
                kind.tag(),
                unpacked.members.len(),
                shown
            ));
        }
        let mut out = Vec::new();
        for m in unpacked.members.iter().take(shown) {
            if m.encrypted {
                notes.mark_encrypted(format!(
                    "{} 成员 {} 加密且未解开：静态展开覆盖不到（不是没有内容）",
                    kind.tag(),
                    m.name
                ));
                continue;
            }
            if r6_archive::is_path_escape(&m.name) {
                out.push(Contribution::new(
                    Layer::Identify,
                    Strength::Indicative,
                    Score::from_permille(W_PATH_TRAVERSAL),
                    None,
                    vec![Evidence::new(EvidenceKind::ContainerMember {
                        path: m.name.clone(),
                    })
                    .with_note("成员名是绝对路径或含 ..（tar-slip，与 zip-slip 同类）")],
                ));
                continue;
            }
            self.fold_member(
                &m.data,
                m.name.clone(),
                0,
                ctx,
                depth,
                notes,
                ledger,
                &mut out,
            )?;
        }
        Ok(out)
    }

    /// EML（RFC 5322/2045）：正文与附件按 CTE 解码后当成员扫（M6-14）。
    /// 附件是 PE/zip 时沿着通用深度继续展开；附件名里的 `..` 与 zip-slip 同一道门。
    ///
    /// 只扫**解码后的叶子**：原始邮件字节里 base64 附件是编码文本，字面串规则看不见它。
    #[allow(clippy::too_many_arguments)]
    fn expand_eml(
        &self,
        data: &[u8],
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        let email = match r6_mime::parse(data) {
            Ok(e) => e,
            Err(e) => {
                notes.push(format!("邮件解析失败：{e}"));
                return Ok(Vec::new());
            }
        };
        for n in &email.notes {
            notes.push(format!("邮件：{n}"));
        }
        let mut out = Vec::new();
        let (mut bodies, mut attachments, mut traversal) = (0usize, 0usize, 0usize);
        for part in &email.parts {
            if part.attachment {
                attachments += 1;
            } else {
                bodies += 1;
            }
            if part.path_traversal {
                traversal += 1;
                out.push(Contribution::new(
                    Layer::Identify,
                    Strength::Indicative,
                    Score::from_permille(W_PATH_TRAVERSAL),
                    None,
                    vec![Evidence::new(EvidenceKind::ContainerMember {
                        path: part.name.clone(),
                    })
                    .with_note("邮件附件名是绝对路径或含 ..（与 zip-slip 同一道门）")],
                ));
            }
            self.fold_member(
                &part.data,
                format!("邮件成员:{}", part.name),
                0,
                ctx,
                depth,
                notes,
                ledger,
                &mut out,
            )?;
        }
        notes.push(format!(
            "邮件：部件 {} 个（正文 {}、附件 {}），路径穿越附件 {}，截断={}",
            email.parts.len(),
            bodies,
            attachments,
            traversal,
            email.truncated
        ));
        Ok(out)
    }

    /// OLE/CFB（`.msi`/`.doc`/`.xls`/`.msg`）：成员 = 目录里的**流**，名字带路径前缀（`VBA/dir`）。
    ///
    /// 与 zip/cab 的差别：流名不是"文件名"，里面既有真正的载荷（MSI 的 CAB 流、
    /// Office 的 VBA 模块、嵌入对象），也有元数据（`\x05SummaryInformation`）。
    /// **全都当成员扫** —— 元数据里也能藏东西（宏名、作者、指向远端的 URL），
    /// 而"挑着扫"等于把覆盖面押在"我知道哪条流重要"这个假设上。
    ///
    /// 读不出来的流（链坏、迷你流缺失）逐条记账继续走：一个坏流不该让整个文档变成不可判。
    fn expand_ole(
        &self,
        data: &[u8],
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        let cfb = match r6_cfb::Cfb::parse(data) {
            Ok(c) => c,
            Err(e) => {
                // 与 zip 的"截断清单"同一条纪律：**能力缺口要写下来**，
                // 否则"成员一个都没看"与"这个容器里什么都没有"在输出上分不开。
                notes.push(format!("CFB 解析失败（{e}）：成员一个都没看，只看容器整体"));
                return Ok(Vec::new());
            }
        };
        let mut out = Vec::new();
        let mut scanned = 0usize;
        let mut too_many = 0usize;
        let mut too_big = 0usize;
        let mut over_expanded = 0usize;
        let mut unreadable = 0usize;
        for e in cfb.streams() {
            if scanned + too_many >= self.cfg.max_container_entries {
                too_many += 1;
                continue;
            }
            let name = r6_cfb::display_name(&e.path);
            if e.size as usize > self.cfg.max_member_bytes {
                too_big += 1;
                notes.mark_expand_failure(format!(
                    "流 {name} 声明 {} 字节，超过成员上限 {}，未展开",
                    e.size, self.cfg.max_member_bytes
                ));
                continue;
            }
            // 声明的尺寸与实际读出的长度未必一致（CFB 的尺寸字段是敌意可控的），
            // 所以这里按声明值先挡一次，`fold_member` 再按真实长度兜一次。
            let remaining = self.expanded_remaining(ledger);
            if e.size as usize > remaining {
                over_expanded += 1;
                notes.mark_expand_failure(format!(
                    "流 {name} 声明 {} 字节，超过剩余展开预算 {remaining}（单次上限 {}），未展开",
                    e.size, self.cfg.max_total_expanded_bytes
                ));
                continue;
            }
            match cfb.read(e) {
                Ok(bytes) => {
                    scanned += 1;
                    // 流没有 CRC 可对：CFB 不存校验和，所以 `crc_declared = 0`（= 不检查）
                    self.fold_member(&bytes, name, 0, ctx, depth, notes, ledger, &mut out)?;
                }
                Err(err) => {
                    unreadable += 1;
                    notes.push(format!("流 {name} 读失败：{err}"));
                }
            }
        }
        notes.push(format!(
            "OLE 容器：展开 {scanned} 条流（超上限跳过 {too_many}，超成员上限跳过 {too_big}，超展开预算跳过 {over_expanded}，读失败 {unreadable}）"
        ));

        // —— VBA 宏源码（M6-2）——
        // 宏源码**不以明文存在**于流里（MS-OVBA 压缩过），所以必须解出来才扫得到：
        // 关掉容器展开时，这段内容对内容通道是完全不可见的（有专门测试钉住这一点）。
        if cfb.stream("VBA/dir").is_some() {
            self.scan_vba_project(&cfb, "", ctx, depth, notes, ledger, &mut out)?;
        }
        self.scan_xlm_workbook(&cfb, "", ctx, depth, notes, ledger, &mut out)?;

        // —— PPT 里的内嵌工程（M6-3）——
        // `.ppt` 不把宏当 CFB 存储，而是把它当一条 **ExOleObjStg 记录**塞进
        // `PowerPoint Document` 流里（instance=1 时是 zlib 压缩的 CFB）。
        // 剥开记录与 zlib 之后，后面的路与 Word/Excel 完全一样（同一个 VBA 提取器）。
        if let Some(doc) = cfb.stream("PowerPoint Document") {
            match cfb.read(doc) {
                Ok(stream) => {
                    let objects = r6_vba::ppt::extract_objects(&stream);
                    let total = objects.len();
                    let mut as_cfb = 0usize;
                    for (i, obj) in objects.into_iter().enumerate() {
                        let label = format!("PPT内嵌工程#{}", i + 1);
                        match obj {
                            Ok(bytes) => match r6_cfb::Cfb::parse(&bytes) {
                                Ok(inner) => {
                                    as_cfb += 1;
                                    self.scan_vba_project(
                                        &inner,
                                        &format!("{label}/"),
                                        ctx,
                                        depth,
                                        notes,
                                        ledger,
                                        &mut out,
                                    )?;
                                }
                                Err(e) => notes.push(format!("{label} 不是 CFB：{e}")),
                            },
                            Err(e) => notes.push(format!("{label} 解析失败：{e}")),
                        }
                    }
                    notes.push(format!(
                        "PPT 记录流：内嵌对象 {total} 个，可解析为 CFB 的 {as_cfb} 个"
                    ));
                }
                Err(e) => notes.push(format!("PowerPoint Document 读失败：{e}")),
            }
        }
        Ok(out)
    }

    /// 把宏行为信号折成一条贡献（VBA 与 XLM 共用同一条纪律：Indicative、封顶 400、受 L2 管）。
    fn push_macro_behavior(
        &self,
        sig: &[r6_vba::behavior::Signal],
        label_prefix: &str,
        module: &str,
        notes: &mut Notes,
        out: &mut Vec<Contribution>,
    ) {
        if !self.cfg.enabled.is_on(Layer::Signature) {
            notes.push(format!("{label_prefix}宏行为评分已关停（L2 特征码层）"));
            return;
        }
        let w = r6_vba::behavior::total(sig);
        if w == 0 {
            return;
        }
        let detail = sig
            .iter()
            .map(|x| format!("{}（{}）", x.code, x.hits.join("/")))
            .collect::<Vec<_>>()
            .join("；");
        let ev: Vec<Evidence> = sig
            .iter()
            .map(|x| {
                Evidence::new(EvidenceKind::Anomaly {
                    code: x.code.to_string(),
                    mutable: false,
                })
                .with_note(format!(
                    "{module} 宏行为：{} — 命中 {}",
                    x.code,
                    x.hits.join("、")
                ))
            })
            .collect();
        notes.push(format!("{label_prefix}宏行为 {module}：{w}‰（{detail}）"));
        out.push(Contribution::new(
            Layer::Signature,
            Strength::Indicative,
            Score::from_permille(w),
            None,
            ev,
        ));
    }

    /// DDE 命中的统一出口：去重、L2 开关、封顶 400、证据（zip 成员与纯文本/CSV 共用）。
    fn push_dde_hits(
        &self,
        mut hits: Vec<dde::DdeHit>,
        notes: &mut Notes,
        out: &mut Vec<Contribution>,
    ) {
        if hits.is_empty() {
            return;
        }
        hits.sort();
        hits.dedup();
        if !self.cfg.enabled.is_on(Layer::Signature) {
            notes.push("DDE 评分已关停（L2 特征码层）");
            return;
        }
        let (score, codes, summary) = dde::assess(&hits);
        let ev: Vec<Evidence> = codes
            .iter()
            .map(|code| {
                Evidence::new(EvidenceKind::Anomaly {
                    code: (*code).to_string(),
                    mutable: false,
                })
                .with_note(format!("DDE：{summary}"))
            })
            .collect();
        notes.push(format!("DDE：{} 条命中（{summary}）", hits.len()));
        out.push(Contribution::new(
            Layer::Signature,
            Strength::Indicative,
            Score::from_permille(score),
            None,
            ev,
        ));
    }

    /// Windows 快捷方式（M6-12）：目标/参数/图标/管理员标志是结构化事实，不能只扫字节。
    /// 与宏行为同一纪律：Indicative、封顶 400、受 L2 开关管。
    fn scan_lnk(&self, data: &[u8], out: &mut Vec<Contribution>, notes: &mut Notes) {
        let link = match r6_lnk::ShellLink::parse(data) {
            Ok(l) => l,
            Err(e) => {
                notes.push(format!("LNK 解析失败：{e}"));
                return;
            }
        };
        for n in &link.notes {
            notes.push(format!("LNK：{n}"));
        }
        let sig = r6_lnk::analyze(&link);
        let w = r6_lnk::total(&sig);
        if w == 0 {
            return;
        }
        if !self.cfg.enabled.is_on(Layer::Signature) {
            notes.push("LNK 评分已关停（L2 特征码层）");
            return;
        }
        let summary = r6_lnk::summary(&link);
        let detail = sig
            .iter()
            .map(|s| format!("{}（{}）", s.code, s.hits.join("、")))
            .collect::<Vec<_>>()
            .join("；");
        let ev: Vec<Evidence> = sig
            .iter()
            .map(|s| {
                Evidence::new(EvidenceKind::Anomaly {
                    code: s.code.to_string(),
                    mutable: false,
                })
                .with_note(format!("LNK {summary} — 命中 {}", s.hits.join("、")))
            })
            .collect();
        notes.push(format!("LNK：{w}‰（{detail}）— {summary}"));
        out.push(Contribution::new(
            Layer::Signature,
            Strength::Indicative,
            Score::from_permille(w),
            None,
            ev,
        ));
    }

    /// 纯文本形态的两类 Office 内容：SYLK 宏表（`ID;` 开头）与“整份文件就是一个公式”的
    /// CSV（首个非空白字节是 `=`）。它们不是容器，只能在为**叶子对象**取结论时看。
    fn scan_text_office(&self, data: &[u8], out: &mut Vec<Contribution>, notes: &mut Notes) {
        if data.starts_with(b"ID;") {
            if data.len() > 4 * 1024 * 1024 {
                notes.push("XLM：SLK 超过 4MiB，未解析（不做无界文本处理）");
                return;
            }
            let (src, auto_open, auto_close) = r6_vba::xlm::slk_source(data);
            if src.is_empty() && !auto_open && !auto_close {
                return;
            }
            let sig = r6_vba::behavior::analyze_xlm(&src, auto_open, auto_close);
            self.push_macro_behavior(&sig, "", "XLM宏表:SLK", notes, out);
            notes.push(format!(
                "XLM：SLK 宏表 1 张（公式 {} 行），Auto_Open={} Auto_Close={}",
                src.lines().count().saturating_sub(1),
                auto_open,
                auto_close
            ));
            return;
        }
        // 整份文件就是一个公式（CSV 单格）：样例见 oletools 的 `dde-in-csv.csv`。
        // 限定“首个非空白字节是等号 + 有 | + ≤1MiB”，避免把普通文本里的数学公式当 DDE。
        if data.len() > 1024 * 1024 {
            return;
        }
        let Some(first) = data.iter().position(|b| !b.is_ascii_whitespace()) else {
            return;
        };
        if data[first] != b'=' {
            return;
        }
        let text = String::from_utf8_lossy(data);
        let mut hits = Vec::new();
        for line in text.lines().take(64) {
            let t = line.trim();
            if t.starts_with('=') && t.contains('|') {
                if let Some(h) = dde::parse_formula(t, "text") {
                    // 文本形态没有结构化标签，**只收命令执行面**：否则一个以 `=` 开头、
                    // 恰好含 `|` 的二进制成员会被当成 DDE，白送 100‰（本机 260 件
                    // CFB 语料实测撞到过一件：`4e443d91.msi` 的成员）。
                    if h.exec() {
                        hits.push(h);
                    }
                }
            }
        }
        self.push_dde_hits(hits, notes, out);
    }

    /// 把一个 CFB 里的 VBA 工程解出来、逐段当成员扫（M6-2/M6-3 共用）。
    ///
    /// `label_prefix` 用于把"PPT 里嵌的工程"与"文档自己的工程"区分开 ——
    /// 嵌套关系必须在证据里看得出来（否则"这个宏来自哪里"就答不上）。
    // 与 expand_* 的其它兄弟同形：上下文 +（notes, ledger, out）三件累加器，
    // 拆开传没有更清楚，只会让每个分支自己再拼一遍。
    #[allow(clippy::too_many_arguments)]
    fn scan_vba_project(
        &self,
        cfb: &r6_cfb::Cfb<'_>,
        label_prefix: &str,
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
        out: &mut Vec<Contribution>,
    ) -> Result<(), ScanError> {
        match r6_vba::Project::from_cfb(cfb) {
            Ok(proj) => {
                let mut ok = 0usize;
                let mut bad = 0usize;
                for r in proj.extract_sources(cfb) {
                    match r {
                        Ok(m) if !m.source.trim().is_empty() => {
                            ok += 1;
                            // 宏行为层（M6-5）：**只出 Indicative、封顶 400 < 阻断门槛**。
                            // 它回答"会不会自己跑、跑起来会不会动手"，规则/哈希回答"是谁"。
                            // 受 L2 开关管：关掉特征码层就关掉这条评分（I1）。
                            let sig = r6_vba::behavior::analyze(&m.source);
                            self.push_macro_behavior(&sig, label_prefix, &m.name, notes, out);
                            self.fold_member(
                                m.source.as_bytes(),
                                format!("{label_prefix}VBA宏:{}", m.name),
                                0,
                                ctx,
                                depth,
                                notes,
                                ledger,
                                out,
                            )?;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            bad += 1;
                            notes.mark_expand_failure(format!(
                                "{label_prefix}VBA 模块源码解压失败：{e}"
                            ));
                        }
                    }
                }
                notes.push(format!(
                    "{label_prefix}VBA 工程 {} 个模块：解出源码 {ok} 段（失败 {bad}）",
                    proj.modules.len()
                ));
            }
            Err(e) => notes.push(format!("{label_prefix}VBA 工程解析失败：{e}")),
        }
        Ok(())
    }

    /// Excel 4.0 宏表（XLM，M6-10）：宏单元格是 BIFF 的 FORMULA 令牌流，
    /// 不解令牌就不知道它调了 `EXEC` 还是 `HALT`。
    ///
    /// 宏表不受嵌套深度限制（与 VBA 工程同一条理由）：它是文档最该看的内容。
    #[allow(clippy::too_many_arguments)]
    fn scan_xlm_workbook(
        &self,
        cfb: &r6_cfb::Cfb<'_>,
        label_prefix: &str,
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
        out: &mut Vec<Contribution>,
    ) -> Result<(), ScanError> {
        let Some(entry) = cfb.stream("Workbook").or_else(|| cfb.stream("Book")) else {
            return Ok(());
        };
        let bytes = match cfb.read(entry) {
            Ok(v) => v,
            Err(e) => {
                notes.push(format!("{label_prefix}XLM 工作簿流读取失败：{e}"));
                return Ok(());
            }
        };
        // 只有 BIFF 的 BOF（0x0809）才继续；别的流名可能被恶意占用。
        if bytes.len() < 4 || bytes[0] != 0x09 || bytes[1] != 0x08 {
            return Ok(());
        }
        let wb = r6_vba::xlm::extract(&bytes);
        for n in &wb.notes {
            notes.push(format!("{label_prefix}XLM：{n}"));
        }
        if wb.encrypted || wb.sheets.is_empty() {
            return Ok(());
        }
        let mut cells = 0usize;
        let mut incomplete = 0usize;
        for sheet in &wb.sheets {
            cells += sheet.cells.len();
            incomplete += sheet.incomplete_cells;
            let src = r6_vba::xlm::sheet_source(sheet);
            let sig = r6_vba::behavior::analyze_xlm(&src, wb.auto_open, wb.auto_close);
            self.push_macro_behavior(
                &sig,
                label_prefix,
                &format!("XLM宏表:{}", sheet.name),
                notes,
                out,
            );
            self.fold_member(
                src.as_bytes(),
                format!("{label_prefix}XLM宏表:{}", sheet.name),
                0,
                ctx,
                depth,
                notes,
                ledger,
                out,
            )?;
        }
        notes.push(format!(
            "{label_prefix}XLM：宏表 {} 张、单元格 {} 个（不完整 {}），Auto_Open={} Auto_Close={}",
            wb.sheets.len(),
            cells,
            incomplete,
            wb.auto_open,
            wb.auto_close
        ));
        Ok(())
    }

    fn expand_zip(
        &self,
        data: &[u8],
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        let mut out = Vec::new();
        let zip = fm::zip_entries(data);
        if zip.truncated {
            notes.mark_expand_failure("容器条目清单被截断：不得当作完整清单");
        }
        // P0-3 格式歧义：所有合法解释的成员都已进入 `zip.entries`，上层 fuse 取最坏。
        // 解释数本身要记账 —— 它是"看见了几套中央目录"的可观测事实。
        if zip.interpretations > 1 {
            notes.push(format!(
                "zip 格式歧义：枚举到 {} 套中央目录，已全部展开（取最坏成员）",
                zip.interpretations
            ));
        }
        if zip.interpretations_capped {
            notes.mark_expand_failure("zip 中央目录解释数超过上限：未全部展开，不宣布干净");
        }
        if zip.has_encrypted {
            notes.mark_encrypted("含加密条目：静态展开覆盖不到");
        }
        let shown = zip.entries.len().min(self.cfg.max_container_entries);
        if zip.entries.len() > shown {
            notes.mark_expand_failure(format!(
                "条目 {} 个，仅处理前 {} 个",
                zip.entries.len(),
                shown
            ));
        }
        // 先只找 workbook.xml 里的 XLM 触发面（Auto_Open/Auto_Close）。宏表 XML 的公式
        // 本身是明文，但“会不会自己跑”写在 workbook.xml 的 definedName 里。
        let mut xlm_open = false;
        let mut xlm_close = false;
        for entry in zip.entries.iter().take(shown) {
            let lower = entry.name.to_ascii_lowercase();
            // 触发面只读两个小文件；用**剩余预算**封顶，免得在预算耗尽后还继续解压。
            let limit = self
                .cfg
                .max_member_bytes
                .min(self.expanded_remaining(ledger));
            let pair = match lower.as_str() {
                "xl/workbook.xml" => self
                    .zip_member(data, entry, notes, limit)
                    .map(|m| r6_vba::xlm::xml_auto_triggers(&m)),
                "xl/workbook.bin" => self
                    .zip_member(data, entry, notes, limit)
                    .map(|m| r6_vba::xlm::xlsb_auto_triggers(&m)),
                _ => None,
            };
            if let Some((o, c)) = pair {
                xlm_open |= o;
                xlm_close |= c;
            }
        }
        let mut dde_hits: Vec<dde::DdeHit> = Vec::new();
        for entry in zip.entries.iter().take(shown) {
            // 预算耗尽后不再解压任何条目：解出来也进不了账，只是白烧 CPU。
            let limit = self
                .cfg
                .max_member_bytes
                .min(self.expanded_remaining(ledger));
            if limit == 0 {
                notes.mark_expand_failure(format!(
                    "展开字节预算 {} 已用尽：其余条目未展开（不是静默截断）",
                    self.cfg.max_total_expanded_bytes
                ));
                break;
            }
            if entry.path_traversal {
                out.push(Contribution::new(
                    Layer::Identify,
                    Strength::Indicative,
                    Score::from_permille(W_PATH_TRAVERSAL),
                    None,
                    vec![Evidence::new(EvidenceKind::ContainerMember {
                        path: entry.name.clone(),
                    })
                    .with_note("成员名是绝对路径或含 ..（zip-slip）")],
                ));
            }
            let Some(member) = self.zip_member(data, entry, notes, limit) else {
                continue;
            };
            // DDE 公式/字段（M6-11）：**额外的内容面**，不替代原成员的扫描。
            let lower = entry.name.to_ascii_lowercase();
            if lower.starts_with("xl/externallinks/externallink") && lower.ends_with(".xml") {
                dde_hits.extend(dde::from_xlsx_external_link(&member, &entry.name));
            } else if lower.starts_with("xl/externallinks/externallink") && lower.ends_with(".bin")
            {
                dde_hits.extend(dde::from_xlsb_external_link(&member, &entry.name));
            } else if lower.starts_with("xl/worksheets/sheet") && lower.ends_with(".xml") {
                dde_hits.extend(dde::from_xlsx_formulas(&member, &entry.name));
            } else if is_word_text_part(&lower) {
                dde_hits.extend(dde::from_word_instr(&member, &entry.name));
            }
            // OOXML 的 Excel 4.0 宏表（`xl/macrosheets/*.xml`）：公式是明文 XML。
            // 把 `<f>` 还原成伪源码再走行为/规则层；不再把原 XML 当普通文本扫一遍。
            if is_macrosheet_xml(&entry.name) {
                let src = r6_vba::xlm::xml_formula_source(&member);
                if src.trim().is_empty() {
                    notes.push(format!(
                        "XLM 宏表 {} 没解出公式（可能是写保护的宏表）：退回原字节扫描",
                        entry.name
                    ));
                    self.fold_member(
                        &member,
                        entry.name.clone(),
                        entry.crc32_declared,
                        ctx,
                        depth,
                        notes,
                        ledger,
                        &mut out,
                    )?;
                    continue;
                } else {
                    let sig = r6_vba::behavior::analyze_xlm(&src, xlm_open, xlm_close);
                    self.push_macro_behavior(
                        &sig,
                        "",
                        &format!("XLM宏表:{}", entry.name),
                        notes,
                        &mut out,
                    );
                    notes.push(format!(
                        "XLM：宏表 1 张（{}，公式 {} 行），Auto_Open={} Auto_Close={}",
                        entry.name,
                        src.lines().count(),
                        xlm_open,
                        xlm_close
                    ));
                    self.fold_member(
                        src.as_bytes(),
                        entry.name.clone(),
                        0,
                        ctx,
                        depth,
                        notes,
                        ledger,
                        &mut out,
                    )?;
                }
                continue;
            }
            if is_macrosheet_bin(&entry.name) {
                let sheet = r6_vba::xlm::extract_xlsb_sheet(&member, &entry.name);
                if sheet.cells.is_empty() {
                    notes.push(format!(
                        "XLM 宏表 {} 没解出公式（不完整单元格 {}）：退回原字节扫描",
                        entry.name, sheet.incomplete_cells
                    ));
                    self.fold_member(
                        &member,
                        entry.name.clone(),
                        entry.crc32_declared,
                        ctx,
                        depth,
                        notes,
                        ledger,
                        &mut out,
                    )?;
                    continue;
                } else {
                    let src = r6_vba::xlm::sheet_source(&sheet);
                    let sig = r6_vba::behavior::analyze_xlm(&src, xlm_open, xlm_close);
                    self.push_macro_behavior(
                        &sig,
                        "",
                        &format!("XLM宏表:{}", entry.name),
                        notes,
                        &mut out,
                    );
                    notes.push(format!(
                        "XLM：宏表 1 张（{}，单元格 {} 个，不完整 {}），Auto_Open={} Auto_Close={}",
                        entry.name,
                        sheet.cells.len(),
                        sheet.incomplete_cells,
                        xlm_open,
                        xlm_close
                    ));
                    self.fold_member(
                        src.as_bytes(),
                        entry.name.clone(),
                        0,
                        ctx,
                        depth,
                        notes,
                        ledger,
                        &mut out,
                    )?;
                    if sheet.incomplete_cells > 0 {
                        // 没解全的部分不能当"没有"：原字节再扫一遍，至少让字面串/规则可见。
                        notes.push(format!(
                            "XLM 宏表 {} 有 {} 个单元格没解全：原字节也进内容通道",
                            entry.name, sheet.incomplete_cells
                        ));
                        self.fold_member(
                            &member,
                            format!("{}#raw", entry.name),
                            entry.crc32_declared,
                            ctx,
                            depth,
                            notes,
                            ledger,
                            &mut out,
                        )?;
                    }
                }
                continue;
            }
            self.fold_member(
                &member,
                entry.name.clone(),
                entry.crc32_declared,
                ctx,
                depth,
                notes,
                ledger,
                &mut out,
            )?;
        }
        // DDE 只出 Indicative、封顶 400 < 500；受 L2 开关管。没有 DDE 命中就不加任何分。
        self.push_dde_hits(dde_hits, notes, &mut out);
        Ok(out)
    }

    /// 取一个 zip 成员的明文：stored 就地借用，deflate 走自研解码器（M2-2）。
    ///
    /// `limit` 是**这次**允许解出的字节数：单项上限与剩余展开预算取小。解压炸弹在
    /// `inflate` 里就被截住 —— 不会先解出 16 MiB 再判它超没超。
    fn zip_member<'a>(
        &self,
        data: &'a [u8],
        entry: &fm::Entry,
        notes: &mut Notes,
        limit: usize,
    ) -> Option<Cow<'a, [u8]>> {
        let offset = match entry.offset {
            Some(o) => o as usize,
            None => {
                notes.push(format!("成员 {} 数据偏移不可用", entry.name));
                return None;
            }
        };
        let size = entry.size as usize;
        // 取成员的"原始字节"（加密时先解密）。ZipCrypto 有 12 字节加密头，
        // 密文长度 = compressed_size；解密后得到 method 指定的数据。
        let on_disk_len = if entry.encrypted {
            entry.compressed_size as usize
        } else if entry.method == 8 {
            entry.compressed_size as usize
        } else {
            size
        };
        let raw_slice: Cow<[u8]> = match data.get(offset..offset.saturating_add(on_disk_len)) {
            Some(s) => Cow::Borrowed(s),
            None => {
                notes.mark_expand_failure(format!("成员 {} 数据越界，未展开", entry.name));
                return None;
            }
        };
        let owned: Option<Vec<u8>>;
        let member_raw: &[u8] = if entry.encrypted {
            // WinZip AES（method 99 / flag bit 6）：2026-11-20 起支持（zip crate 的
            // aes-crypto，43 件 oracle 对账通过）。口令同样来自 container_passwords。
            if entry.method == 99 {
                match r6_archive::aeszip::decrypt_aes_member(
                    data,
                    &entry.name,
                    &self.cfg.container_passwords,
                ) {
                    Ok(Some((plain, _idx))) => {
                        // zip crate 已验 AES HMAC 并解压 deflate；这里再用成员声明的
                        // CRC32 对账一次，双保险（和 ZipCrypto 路径同一口径）。
                        if entry.crc32_declared != 0
                            && r6_hash::crc32(&plain) != entry.crc32_declared
                        {
                            notes.mark_expand_failure(format!(
                                "成员 {} AES 解密后 CRC32 与声明不符：不采信",
                                entry.name
                            ));
                            return None;
                        }
                        return Some(std::borrow::Cow::Owned(plain));
                    }
                    Ok(None) => {
                        notes.mark_encrypted(format!(
                            "成员 {} 是 WinZip AES，{} 个候选口令均未解开：未展开（不是没有内容）",
                            entry.name,
                            self.cfg.container_passwords.len()
                        ));
                        return None;
                    }
                    Err(e) => {
                        notes.mark_expand_failure(format!("成员 {} AES 解密失败：{e}", entry.name));
                        return None;
                    }
                }
            }
            let mut opened = None;
            for pw in &self.cfg.container_passwords {
                if let Some(dec) = r6_zipcrypto::decrypt_stream(&raw_slice, pw) {
                    opened = Some(dec);
                    break;
                }
            }
            let Some(dec) = opened else {
                if self.cfg.container_passwords.is_empty() {
                    notes.mark_encrypted(format!(
                        "成员 {} 加密且未配置口令表：静态展开覆盖不到（不是没有内容）",
                        entry.name
                    ));
                } else {
                    notes.mark_encrypted(format!(
                        "成员 {} 加密，{} 个候选口令均未解开（CRC 待验）：未展开",
                        entry.name,
                        self.cfg.container_passwords.len()
                    ));
                }
                return None;
            };
            owned = Some(dec);
            owned.as_deref().unwrap()
        } else {
            &raw_slice
        };
        match entry.method {
            0 => {
                // 明文成员已被借用；这里 member_raw 就是原文。
                if entry.encrypted {
                    // 用声明 CRC32 对账：解密正确才会走到这里仍对不上 ⇒ 口令错。
                    let v = member_raw;
                    if entry.crc32_declared != 0 && r6_hash::crc32(v) != entry.crc32_declared {
                        notes.mark_encrypted(format!(
                            "成员 {} 解密后 CRC32 与声明不符（口令不对或数据损坏）：不采信",
                            entry.name
                        ));
                        return None;
                    }
                }
                Some(Cow::Owned(member_raw.to_vec()))
            }
            8 => match r6_inflate::inflate(member_raw, limit) {
                Ok(v) => {
                    if entry.encrypted
                        && entry.crc32_declared != 0
                        && r6_hash::crc32(&v) != entry.crc32_declared
                    {
                        notes.mark_encrypted(format!(
                            "成员 {} 解密解压后 CRC32 与声明不符（口令不对）：不采信",
                            entry.name
                        ));
                        return None;
                    }
                    if entry.encrypted {
                        notes.push(format!(
                            "成员 {} 用内容通道口令解开并展开（CRC32 已对账）",
                            entry.name
                        ));
                    }
                    Some(Cow::Owned(v))
                }
                Err(e) => {
                    notes.mark_expand_failure(format!("成员 {} 解压失败：{e}", entry.name));
                    None
                }
            },
            other => {
                notes.push(format!("成员 {} 压缩方式 {other} 不支持", entry.name));
                None
            }
        }
    }

    /// CAB：一个文件夹是**一条固实压缩流**，成员之间共享滑动窗口，
    /// 所以必须整段解压后再按 `uoffFolderStart` 切片 —— 不能像 zip 那样逐成员就地取。
    /// 解压预算按"整个文件夹的输出"算：成员声明尺寸之和远小于文件夹时也不许靠 slicing 绕过上限。
    fn expand_cab(
        &self,
        data: &[u8],
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
    ) -> Result<Vec<Contribution>, ScanError> {
        let mut out = Vec::new();
        let scan = fm::cab_scan(data);
        if let Some(why) = &scan.malformed {
            notes.push(format!("CAB 目录表不可信：{why}（只按容器整体出结论）"));
            return Ok(out);
        }
        if scan.truncated {
            notes.mark_expand_failure("CAB 清单不完整（截断或跨卷）：不得当作完整清单");
        }
        if let Some(next) = &scan.next_cabinet {
            notes.push(format!(
                "多卷 CAB：下一卷 {next} 不在手上，成员数据可能续在后面那卷"
            ));
        }
        if scan.has_unsupported {
            notes.push(
                "CAB 含未实现的压缩类型（Quantum/未知）：该文件夹一个成员都没看，不等于没有发现"
                    .to_string(),
            );
        }
        let shown = scan.files.len().min(self.cfg.max_container_entries);
        if scan.files.len() > shown {
            notes.mark_expand_failure(format!(
                "CAB 成员 {} 个，仅处理前 {} 个",
                scan.files.len(),
                shown
            ));
        }
        for (fi, folder) in scan.folders.iter().enumerate() {
            if !folder.supported {
                continue; // 已按 has_unsupported 记过账，这里不重复刷
            }
            // 一个文件夹是一整条解压流：预算耗尽时连解压都不做。
            let remaining = self.expanded_remaining(ledger);
            if remaining == 0 {
                notes.mark_expand_failure(format!(
                    "展开字节预算 {} 已用尽：其余 CAB 文件夹未展开（不是静默截断）",
                    self.cfg.max_total_expanded_bytes
                ));
                break;
            }
            let (blocks, truncated) = fm::cab_data_blocks(data, folder, scan.cb_cf_data as usize);
            if truncated {
                notes.push(format!(
                    "CAB 文件夹 {fi} 的 CFDATA 链不完整：跳过，不猜内容"
                ));
                continue;
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut broke = false;
            let win_bits = (folder.type_compress >> 8) as u8;
            if (folder.type_compress & 0xFF) as u8 == fm::CAB_TYPE_LZX
                && (15..=21).contains(&win_bits)
            {
                // —— LZX：**先把所有 CFDATA 载荷拼成一条流**，再整体解码 ——
                // 与 MSZIP 的"每块独立"相反：LZX 的块可以跨 CFDATA 边界。
                // 输出长度取成员在文件夹里的最大末端（成员是连续排布的）。
                let out_len = scan
                    .files
                    .iter()
                    .filter(|f| f.folder == Some(fi))
                    .map(|f| (f.uoff_folder_start + f.size) as usize)
                    .max()
                    .unwrap_or(0)
                    .min(self.cfg.max_member_bytes)
                    .min(remaining);
                if out_len == 0 {
                    notes.push(format!("CAB 文件夹 {fi}：没有成员或成员长度为 0，跳过"));
                    continue;
                }
                let mut stream = Vec::new();
                for b in &blocks {
                    stream.extend_from_slice(&data[b.data_offset..b.data_offset + b.cb_data]);
                }
                match r6_lzx::decompress(&stream, win_bits, out_len) {
                    Ok(v) => buf = v,
                    Err(e) => {
                        notes.mark_expand_failure(format!("CAB 文件夹 {fi}（LZX）解压失败：{e}"));
                        broke = true;
                    }
                }
            } else if folder.type_compress == fm::CAB_TYPE_NONE {
                // —— type 0：CFDATA 里就是原样字节，拼起来即可 ——
                // 本机真实样本：DriverStore 的 dxg_on_android.cab（1677 个 CFDATA、type 0）。
                let out_len = scan
                    .files
                    .iter()
                    .filter(|f| f.folder == Some(fi))
                    .map(|f| (f.uoff_folder_start + f.size) as usize)
                    .max()
                    .unwrap_or(0)
                    .min(self.cfg.max_member_bytes)
                    .min(remaining);
                if out_len == 0 {
                    notes.push(format!("CAB 文件夹 {fi}：没有成员或成员长度为 0，跳过"));
                    continue;
                }
                for b in &blocks {
                    if b.cb_data != b.cb_uncomp {
                        notes.push(format!(
                            "CAB 文件夹 {fi}（type 0）块尺寸不一致：cbData={} cbUncomp={}，不是原样存储",
                            b.cb_data, b.cb_uncomp
                        ));
                        broke = true;
                        break;
                    }
                    let raw = &data[b.data_offset..b.data_offset + b.cb_data];
                    let room = self
                        .cfg
                        .max_member_bytes
                        .min(remaining)
                        .saturating_sub(buf.len());
                    if raw.len() > room {
                        buf.extend_from_slice(&raw[..room]);
                        notes.push(format!(
                            "CAB 文件夹 {fi}（type 0）超过成员上限 {} 或剩余展开预算 {remaining}：只取前缀",
                            self.cfg.max_member_bytes
                        ));
                        break;
                    }
                    buf.extend_from_slice(raw);
                }
                if !broke {
                    buf.truncate(out_len);
                }
            } else {
                for b in &blocks {
                    let raw = &data[b.data_offset..b.data_offset + b.cb_data];
                    if let Err(e) = r6_inflate::inflate_mszip_into(
                        raw,
                        &mut buf,
                        self.cfg.max_member_bytes.min(remaining),
                    ) {
                        notes.mark_expand_failure(format!("CAB 文件夹 {fi} 解压失败：{e}"));
                        broke = true;
                        break;
                    }
                }
            }
            if broke {
                continue;
            }
            for entry in scan
                .files
                .iter()
                .filter(|f| f.folder == Some(fi))
                .take(shown)
            {
                if entry.path_traversal {
                    out.push(Contribution::new(
                        Layer::Identify,
                        Strength::Indicative,
                        Score::from_permille(W_PATH_TRAVERSAL),
                        None,
                        vec![Evidence::new(EvidenceKind::ContainerMember {
                            path: entry.name.clone(),
                        })
                        .with_note("成员名是绝对路径或含 ..（与 zip-slip 同一道门）")],
                    ));
                }
                if let Some(why) = &entry.unresolved {
                    notes.push(format!("成员 {}：{why}，本卷内取不到数据", entry.name));
                    continue;
                }
                let end = entry.uoff_folder_start.saturating_add(entry.size) as usize;
                let slice = match buf.get(entry.uoff_folder_start as usize..end) {
                    Some(s) => s,
                    None => {
                        notes.push(format!(
                            "成员 {} 声明 {}..{} 超出文件夹解压后的 {} 字节：不展开",
                            entry.name,
                            entry.uoff_folder_start,
                            end,
                            buf.len()
                        ));
                        continue;
                    }
                };
                self.fold_member(
                    slice,
                    entry.name.clone(),
                    0,
                    ctx,
                    depth,
                    notes,
                    ledger,
                    &mut out,
                )?;
            }
        }
        Ok(out)
    }

    /// 成员扫一遍并把结论压成一条容器贡献（zip / cab 共用，保证两种容器的语义一致）。
    /// `crc_declared == 0` = 容器没声明，不当异常。
    #[allow(clippy::too_many_arguments)]
    fn fold_member(
        &self,
        member: &[u8],
        name: String,
        crc_declared: u32,
        ctx: &Context,
        depth: usize,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
        out: &mut Vec<Contribution>,
    ) -> Result<(), ScanError> {
        if member.is_empty() {
            return Ok(());
        }
        if member.len() > self.cfg.max_member_bytes {
            notes.push(
                ScanError::MemberTooLarge {
                    name,
                    size: member.len(),
                }
                .to_string(),
            );
            return Ok(());
        }
        // 字节预算兜底：所有容器的成员最终都从这里过，这一关也算"拒绝要记账"。
        let remaining = self.expanded_remaining(ledger);
        if member.len() > remaining {
            notes.mark_expand_failure(format!(
                "成员 {name}（{} 字节）超过剩余展开预算 {remaining}（单次上限 {}）：未展开",
                member.len(),
                self.cfg.max_total_expanded_bytes
            ));
            return Ok(());
        }
        // 声明的 CRC 与解出来的内容对不上：不改变判决，但必须记账 ——
        // 容器被改过、或包里的尺寸字段本身就是骗人的，都是值得知道的事。
        if crc_declared != 0 {
            let got = r6_hash::crc32(member);
            if got != crc_declared {
                notes.push(format!(
                    "成员 {name} 内容与声明 CRC 不符（声明 {crc_declared:08x}，实得 {got:08x}）"
                ));
            }
        }
        let msha = sha256(member);
        // 成员不继承放行身份，理由见模块头；`now` 要继承，否则 TTL 判定失真。
        let mctx = Context {
            signers: &[],
            path_class: None,
            now: ctx.now,
            seq: 0,
            ts_ms: 0,
            // 容器成员**不继承**发布者信任：签名覆盖的是外层那个文件，
            // 签名过的安装包里塞的恶意载荷照样要能被拦。
            publisher_trust: PublisherTrust::Unknown,
        };
        let child = self.scan_object(member, &msha, &mctx, name, depth + 1, ledger)?;
        // 无结论的成员不上抛：否则"融合层自己"会被当成一条概率级依据，
        // 污染 §12 的分层归属统计。
        if child.fused.score.value() > 0 || !child.fused.definitive.is_empty() {
            out.push(child.fused.as_contribution(&child.label));
        }
        ledger.push(child);
        Ok(())
    }

    /// 文件内嵌 PE（dropper payload）递归展开。与 zip/cab 成员走同一条 fold_member 管线：
    /// payload 拿完整判决（模型/规则/结构/证据），上抛强度由 as_contribution 决定
    /// （V3 成员保持 Definitive —— 见 fuse.rs 的 2026-11-17 修复）。
    ///
    /// 为什么复用 fold_member 而不是另造简化评分：任何"轻量版"都会让内嵌 payload
    /// 的判决与它单独出现时不一致，既丢失证据也破坏 §12 的分层归属统计。
    fn expand_embedded_pe(
        &self,
        data: &[u8],
        ctx: &Context,
        depth: usize,
        label: &str,
        notes: &mut Notes,
        ledger: &mut Vec<Scanned>,
        out: &mut Vec<Contribution>,
    ) -> Result<(), ScanError> {
        let ranges = embedded_pe_ranges(data);
        if ranges.is_empty() {
            return Ok(());
        }
        notes.push(format!(
            "发现 {} 份文件内嵌 PE（dropper 载荷候选），逐份按完整管线复扫",
            ranges.len()
        ));
        let mut scanned = 0usize;
        for (i, size) in ranges {
            let end = i.saturating_add(size).min(data.len());
            if end <= i {
                continue;
            }
            let name = if label.is_empty() {
                format!("embedded-pe@{i:#x}")
            } else {
                format!("{label}/embedded-pe@{i:#x}")
            };
            let before = ledger.len();
            self.fold_member(&data[i..end], name, 0, ctx, depth, notes, ledger, out)?;
            if ledger.len() > before {
                scanned += 1;
            }
        }
        if scanned == 0 {
            notes.mark_expand_failure(
                "文件内嵌 PE 全部因预算/体积未被扫描：不是没有载荷，是没看成".to_string(),
            );
        }
        Ok(())
    }
}
