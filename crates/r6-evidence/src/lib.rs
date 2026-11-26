//! 追加式哈希链账本（报告 §6.4"全量动作进审计中心"、§6.5"可逆优先"、§6.6"固证"）。
//!
//! # 为什么三个环要共用同一本账
//!
//! 处置动作的合法性来自"当时为什么这么做"能被事后重建。如果检测、处置、还原各写各的日志，
//! 就没人能证明某次隔离对应的确实是那条判决 —— 而**反击环要的固证**恰恰是这个对应关系。
//! 一本账、一种结构，三个环的说法才互相支撑而不是互相矛盾。
//!
//! # 这条链能证明什么、不能证明什么（别说过头）
//!
//! 每行的 `hash = SHA-256(prev_hash ‖ 规范化正文)`，于是：
//! - ✅ **改一个字节必被发现**（重算即不符），删中间一行会让下一行的 `prev` 断链，
//!   改首行会追不上第二行 —— 这是"篡改可检出"，实现层可测；
//! - ❌ **它不防"整本重做"**：能写这个文件的人也能重写全链并截断。真正的对抗性来自
//!   链头被外部锚定（`merkle_root` 送进上报通道 / 日志异地副本）。因此 `export_proof`
//!   给出的是**包含证明**：不用交出整本账，也能证明"第 k 条在那本账里"。
//! - ❌ 它不是签名：没有密钥就没有"是谁写的"。签名主体属于更新链/服务端（§11），
//!   这里只做完整性可检出的记账。
//!
//! # 追加的唯一入口
//!
//! `Ledger::append` 是**唯一**能改状态的方法，且只允许在末尾追加。没有编辑、没有删除、
//! 没有"修正错别字"的口子 —— 一旦开了，这条链的证明力就等于零。

#![forbid(unsafe_code)]

use std::fmt;

use r6_hash::sha256;
use r6_types::json::JsonValue;

/// 链头：第 0 行的 `prev`。写成 64 个 0 而不是 `None`，是为了让"验证整本"是一条循环。
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// 单条正文的长度上限。账本行是从判决渲染来的，正常远小于此；超限说明调用方把
/// 不该进账的东西（比如整段样本内容）塞进来了 —— 那既是隐私问题也是磁盘放大。
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;

/// 一次记账的动作类别。**闭集**：新增值必须同时改这里的测试与 §6.4 的动作全集表。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// 一条判决落地（检测环写）
    Detection,
    /// 移入隔离区
    Quarantine,
    /// 从隔离区还原
    Restore,
    /// 批量回滚
    Rollback,
    /// 处置被拒绝/失败（失败也必须进账，否则"没做"看起来像"做了"）
    ActionFailed,
    /// 诱饵/蜜罐被触碰（C 环固证）
    DeceptionHit,
    /// 部署诱捕（含登记表哈希 —— 没有这条，改登记表就能静默拆掉整套诱捕）
    CanaryPlant,
    /// 导出取证包（记整包 sha256：这就是可以送到别处去锚定的那个数）
    EvidenceExport,
    /// 预警假设进入终态时进账（`detail.to` = `dismissed` / `confirmed`）。
    /// §6.1 的"dismiss(reason) 必留痕"就是这一条：理由/证据在 detail 里，
    /// 且**已终态的假设不得再转移** —— 第二次转移会覆盖第一次为什么错的留痕。
    WarningDismiss,
    /// 生成事件报告草案（记草案内容与要素完整率的快照，事后能重建"当时知道什么"）
    ReportDraft,
    /// 用户许可记忆生效（§7.11②）。**授予与撤销都必须进账**：许可是一条会放松打扰的动作，
    /// 而"账上没有"在 C 环查账时等于"没做过" —— 不留痕的许可就是没人能审的绕过。
    ConsentGrant,
    /// 撤销一条许可记忆。撤销同样留痕，且 `detail` 记的是被撤销那次的授予行号 ——
    /// 没有这个指回，"先授予后撤销"与"从未授予"在账上就分不开。
    ConsentRevoke,
    /// 改动许可记忆的**全局开关**（§7.11 I13 的"可关"）。它单独一个变体而不是复用撤销：
    /// 一次是"这一条不再生效"，一次是"这一整类能力被改过"——查账时的处置动作不同，
    /// 而且 C 环固证最想知道的恰恰是"谁在什么时候动了这个开关"。
    ConsentConfig,
    /// 许可记忆在某一次真实判决上**起作用**的那一笔（降打扰 / 转人工 / 被确证依据当场否决）。
    /// 授予行只说明"这条许可存在"，说明不了"它今天有没有改变你的机器的行为"。少了这一行，
    /// 用户事后问【我点过允许，为什么这次还拦我】／【这次为什么没问我】在账上都是查无此事 ——
    /// 而这两个问题正是许可类投诉的全部。
    ConsentApply,
    /// 本机流行度/年龄（§7.11①）在一次真实判决上**起作用**的那一笔：把 V0/V1 抬成 V2 询问。
    /// 它与 `ConsentApply` 方向相反，所以必须**分开的变体** —— 混在同一行里，查账的人就分不清
    /// 这台机器今天是被"少问了一次"还是"多问了一次"，而 §7.11 六环里唯一能自愈的那个数正是
    /// 这两种改写的差。
    PrevalenceEscalate,
    /// 清空本机流行度画像（§7.11.6①"一键重置到出厂态"）。单独一笔而不是静默 truncate：
    /// 抹掉画像会让下一份恶意样本重新变成"没见过的新文件"，也就是把这台机器退回零经验。
    /// 谁清的、清了几条、清完开关在哪个位置，都得能在账上指认。
    PrevalenceReset,
    /// 改动流行度/年龄这一整类能力的**全局开关**。与 `ConsentConfig` 分开同理：一次是"放过打扰
    /// 的能力被动过"，一次是"上调询问频率的能力被动过"，查账时要知道动的是哪一类。
    PrevalenceConfig,
    /// 人明确要求留着的那份内容，守护进程本轮**不动手**（§19-Q14a 的裁决落地）。
    ///
    /// 为什么"不动手"也要进账：查账时"这条内容没被处置"有两个完全不同的解释 ——
    /// **人说过要留着它**（这一笔），或者**守护进程没看见/坏了**（那一笔根本不存在）。
    /// 少了这一行，审计只能靠猜，而"猜"在 C 环固证里是不允许的。
    ///
    /// 它**不是**端侧自适应：`r6-adapt` 碰不到这个变体（I13 管的是机器学出来的放松），
    /// 这一笔记的是**一个人**按下 `restore` 之后机器按规矩照办。而且只要本次判决带
    /// 确证类依据（`r6_adapt::veto_label` 认得的那五类），这一笔就不会产生 —— 见 `act.rs`。
    HumanKeep,
    /// 运行中遏制：终止一个（或一棵）已被判决的进程。与 `Quarantine` 分开，
    /// 因为"文件进了隔离区"与"正在跑的那份被停下"是两件可分别失败的事。
    ProcessTerminate,
    /// 运行中挂起：用于止住弹窗洪水，可逆，不等于终止。与 `ProcessTerminate` 分开，
    /// 因为"先冻住、再判断"和"已经杀掉"在事后审计里是两种完全不同的处置。
    ProcessSuspend,
    /// 从挂起恢复（与 `ProcessSuspend` 成对，审计里必须能看见"谁解冻了"）。
    ProcessResume,
    /// 本机网络阻断：为某个镜像添加 Windows 防火墙规则。**出向与入向两条一起加**
    /// （入向那条挡的是"远端再连回来"，不是反打 —— 本产品不向远端发起任何连接，见 I10）。
    NetworkBlock,
    /// 撤销上面那条规则（与 `NetworkBlock` 成对）。单独记账的理由：审计里"挡过"与
    /// "还挡着"是两件事；只有 NetworkBlock 没有 NetworkUnblock 的账本，读起来就是
    /// "这台机器上现在还压着一条规则"，而事实可能早已解除。
    NetworkUnblock,
    /// 固证事件包落盘（进程树/TCP 端点/窗口计数）。与 `EvidenceExport`（账本切片包）分开：
    /// 前者是"当时机器上有什么"，后者是"账本里哪些行被一起证明"。
    IncidentCapture,
    /// 询问环的一次"人决策"（V2 弹窗的答复）。单独记账的理由：放行之后如果出了事，
    /// 审计要能回答"这是谁放的、当时给了哪些证据、二次确认点没点"。少了这一行，
    /// "用户误点允许"和"引擎自己放行"在账本里长得一模一样。
    PromptDecision,
    /// **还原之后对放回盘上的那份内容重扫一次**（§8.4 G8 的 R/R′ 闭环那一截）。
    ///
    /// 为什么单独一行而不是写成 `Restore` 行的一个 detail 键：还原与复扫是**两件
    /// 可以分别失败的事**（还原成功而复扫读不到文件 —— 例如原路径被别的程序占了），
    /// 塞在同一行里就只能表达"我做了两件事其中一件没成"这种没法核对的话。
    /// 为什么这件事必须被记录：`restore` 是人（或回滚）把一份**当时被判定有害**的内容
    /// 放回原位。如果此刻引擎仍给到 V3+，这台机器上就多了一份"我们说过它危险"的文件，
    /// 而唯一能把它变成可见事实的是这条复扫记录本身 —— 没有它，R′ 环（恢复）就
    /// 只是把东西放回去，不看放回去的是什么。
    RestoreRescan,
    /// **云结论迟到后对一条已落地判决的事后补正**（§3.3 语义④ / §8.4 G5）。
    ///
    /// 为什么不直接改那一行 `detection`：账本是追加式的（I6），"改掉旧行"在物理上就等于
    /// 篡改 —— 而且改完之后，"当时我们只看到本地证据、判了 V1"这个事实就消失了，
    /// 事后没法回答"这台机器在云答案回来之前到底是什么状态"。
    /// 为什么要单独一行而不是只在输出里说一句：迟到补正是**唯一**一条能让档位在没有
    /// 新扫描的情况下上移的路径。没有留痕，"文件为什么在扫描之后才被隔离"就只能靠猜。
    /// `detail.prior_seq` 指回被补正的那条判决行号 —— 没有这个指回，
    /// "补正过一次"与"从来就是那个档位"在账上分不开，而幂等性也无处可查。
    RetroCorrection,
    /// **一组内容包被承认为本机当前内容**（§8.4 G11：内容供应链的账）。
    ///
    /// 为什么主键是**整组内容的聚合指纹**而不是某个文件的路径哈希：一次安装的单位是"这一组"
    /// （规则 + v2 + S1 + 锚点 + 模型 + GBDT/校准表），路径会变、单个文件会换，
    /// 而判决要能回答"当时生效的是哪一组"。聚合哈希作主键有两条现成先例：
    /// `canary-plant` 用登记表聚合摘要、`evidence-export` 用整包 sha256。
    /// 为什么这件事必须进账而不是只印在屏幕上：`ContentVersion` 是被盖进判决的常量
    /// （`r6-engine/src/scan.rs` 的 default，全仓**没有一处赋值**），所以判决上的版本号
    /// 分不清"换过内容"与"没换过" —— 唯一能把两次判决区分开的，是这一行的时间戳与它记的指纹。
    /// 一次切换写一行，回滚也写一行（`detail.via = rollback`），**不改写历史行**（I6）。
    ContentInstall,
    /// **常驻回路的一次会话边界**（§8.4 G6 的账本半段；M8-13）。
    ///
    /// 状态文件只是采样窗口：它可被改写、只留 64 轮，而且崩溃时最后那一刻只能从"上一代
    /// 还标着 running"推出来。账本是可核对的那一份 —— `detail.phase = start|stop`，
    /// 收尾行带 `start_seq` 指回它的启动行（与 `retro-correction` 的 `prior_seq` 同一个用法：
    /// 配对靠写侧自己承诺的抓手，不靠猜）。
    ///
    /// 为什么必须两行而不是只记收尾：只有收尾行时，**崩溃死的会话在账上完全不存在** ——
    /// 而这正是"被致盲"最该看得见的那一段。只有启动行时，干净收尾与崩溃在账上长得一样。
    /// 空档 = 上一次 stop 到下一次 start；上一代**没有**收尾行的那一段算不出来，
    /// `metrics` 把它单列成"算不出的空档"，不替它猜一个结束时刻。
    GuardSession,
    /// **开机自启登记生效**（M10-8，§8.4 时限腿）。登记一条计划任务 = 在系统里留下一个
    /// 会在无人操作时启动进程的持久化机制，所以它与 `content-install` 同级：**必须留痕**。
    /// `detail` 带任务名与那条命令的完整内容 —— 事后要能回答"当时登记的是什么"。
    StartupApply,
    /// 撤销一条自启登记。与授予分开一个变体：查账时"这台机器今天会不会自启"与
    /// "曾经会、被谁在什么时候关掉"是两个问题，合成一行就都答不了。
    /// `detail.prior_seq` 指回它撤销的那次授予行（与 `consent-revoke`/`guard-session` 同一个用法）。
    StartupRemove,
    /// 登录时 Run 键腿拉起的开机自检跑过一次（`startup boot`）。单独一个变体：
    /// 它与"人主动登记自启"完全不同——登记行说明"系统会拉起"，这一行说明"它今天真拉起了"。
    /// 少了它，"重启后到底有没有一环起来"在账上永远查不到，只剩注册表里一个静态值。
    /// `detail` 带本次解除了几条到期阻断、内容注册表是否健康。
    StartupBoot,
}

impl Action {
    /// 全集。**三张表必须一致**：`enum` 的变体、`tag()` 的分支、`parse()` 的分支。
    /// 手写清单最容易漏的就是"加了变体忘了加解析"，而漏掉的那一个在读回旧账本时会变成
    /// `Unknown action` —— 也就是说，账本里那条动作在语义上"消失了"。
    /// 由 `tests.rs` 的形状检查守住，不靠人记得住。
    pub const ALL: [Action; 32] = [
        Action::Detection,
        Action::Quarantine,
        Action::Restore,
        Action::Rollback,
        Action::ActionFailed,
        Action::DeceptionHit,
        Action::CanaryPlant,
        Action::EvidenceExport,
        Action::WarningDismiss,
        Action::ReportDraft,
        Action::ConsentGrant,
        Action::ConsentRevoke,
        Action::ConsentConfig,
        Action::ConsentApply,
        Action::PrevalenceEscalate,
        Action::PrevalenceReset,
        Action::PrevalenceConfig,
        Action::HumanKeep,
        Action::ProcessTerminate,
        Action::ProcessSuspend,
        Action::ProcessResume,
        Action::NetworkBlock,
        Action::NetworkUnblock,
        Action::IncidentCapture,
        Action::PromptDecision,
        Action::RestoreRescan,
        Action::RetroCorrection,
        Action::ContentInstall,
        Action::GuardSession,
        Action::StartupApply,
        Action::StartupRemove,
        Action::StartupBoot,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            Action::Detection => "detection",
            Action::Quarantine => "quarantine",
            Action::Restore => "restore",
            Action::Rollback => "rollback",
            Action::ActionFailed => "action-failed",
            Action::DeceptionHit => "deception-hit",
            Action::CanaryPlant => "canary-plant",
            Action::EvidenceExport => "evidence-export",
            Action::WarningDismiss => "warning-dismiss",
            Action::ReportDraft => "report-draft",
            Action::ConsentGrant => "consent-grant",
            Action::ConsentRevoke => "consent-revoke",
            Action::ConsentConfig => "consent-config",
            Action::ConsentApply => "consent-apply",
            Action::PrevalenceEscalate => "prevalence-escalate",
            Action::PrevalenceReset => "prevalence-reset",
            Action::PrevalenceConfig => "prevalence-config",
            Action::HumanKeep => "human-keep",
            Action::ProcessTerminate => "process-terminate",
            Action::ProcessSuspend => "process-suspend",
            Action::ProcessResume => "process-resume",
            Action::NetworkBlock => "network-block",
            Action::NetworkUnblock => "network-unblock",
            Action::IncidentCapture => "incident-capture",
            Action::PromptDecision => "prompt-decision",
            Action::RestoreRescan => "restore-rescan",
            Action::RetroCorrection => "retro-correction",
            Action::ContentInstall => "content-install",
            Action::GuardSession => "guard-session",
            Action::StartupApply => "startup-apply",
            Action::StartupRemove => "startup-remove",
            Action::StartupBoot => "startup-boot",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "detection" => Action::Detection,
            "quarantine" => Action::Quarantine,
            "restore" => Action::Restore,
            "rollback" => Action::Rollback,
            "action-failed" => Action::ActionFailed,
            "deception-hit" => Action::DeceptionHit,
            "canary-plant" => Action::CanaryPlant,
            "evidence-export" => Action::EvidenceExport,
            "warning-dismiss" => Action::WarningDismiss,
            "report-draft" => Action::ReportDraft,
            "consent-grant" => Action::ConsentGrant,
            "consent-revoke" => Action::ConsentRevoke,
            "consent-config" => Action::ConsentConfig,
            "consent-apply" => Action::ConsentApply,
            "prevalence-escalate" => Action::PrevalenceEscalate,
            "prevalence-reset" => Action::PrevalenceReset,
            "prevalence-config" => Action::PrevalenceConfig,
            "human-keep" => Action::HumanKeep,
            "process-terminate" => Action::ProcessTerminate,
            "process-suspend" => Action::ProcessSuspend,
            "process-resume" => Action::ProcessResume,
            "network-block" => Action::NetworkBlock,
            "network-unblock" => Action::NetworkUnblock,
            "incident-capture" => Action::IncidentCapture,
            "prompt-decision" => Action::PromptDecision,
            "restore-rescan" => Action::RestoreRescan,
            "retro-correction" => Action::RetroCorrection,
            "content-install" => Action::ContentInstall,
            "guard-session" => Action::GuardSession,
            "startup-apply" => Action::StartupApply,
            "startup-remove" => Action::StartupRemove,
            "startup-boot" => Action::StartupBoot,
            _ => return None,
        })
    }
}

/// 一条待入账的记录。`detail` 由调用方构造，键序即规范化结果 —— 所以它必须是代码写死的
/// 顺序，不能来自哈希表遍历。
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub action: Action,
    /// 事件时刻（毫秒）。由调用方注入：引擎不读时钟，账本也不该读，否则重放对不上。
    pub ts_ms: i64,
    /// 对象主键（被判决/被隔离文件的 sha256 十六进制）。
    pub subject: String,
    /// 执行者标识（本机口径，如 `cli` / `on-access`），不是"人"。审批人属于 `detail`。
    pub actor: String,
    pub detail: JsonValue,
}

impl Entry {
    pub fn new(action: Action, ts_ms: i64, subject: impl Into<String>, detail: JsonValue) -> Self {
        Self {
            action,
            ts_ms,
            subject: subject.into(),
            actor: "cli".to_string(),
            detail,
        }
    }

    pub fn by(mut self, actor: impl Into<String>) -> Self {
        self.actor = actor.into();
        self
    }

    /// 规范化正文（进哈希的那段）。字段顺序固定。
    fn body(&self, seq: u64, prev: &str) -> String {
        JsonValue::obj(vec![
            ("seq", JsonValue::int(seq as i64)),
            ("prev", JsonValue::str(prev.to_string())),
            ("action", JsonValue::str(self.action.tag())),
            ("ts_ms", JsonValue::int(self.ts_ms)),
            ("subject", JsonValue::str(self.subject.clone())),
            ("actor", JsonValue::str(self.actor.clone())),
            ("detail", self.detail.clone()),
        ])
        .render()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// 正文超出上限
    TooLarge { size: usize },
    /// 主键不是 64 位十六进制：账本要能被别的系统 join，脏键必须在门口拦住
    BadSubject(String),
    /// actor 里出现了换行/制表等会破坏逐行结构的字符
    BadActor(String),
    /// 行不是合法 JSON 或字段缺失
    MalformedLine { line: usize, why: String },
    /// 链不连续：本行的 prev 不等于上一行的行哈希。删行、换序、整段替换都会落到这里。
    BrokenChain {
        line: usize,
        expected_prev: String,
        found_prev: String,
    },
    /// 本行正文与"重新规范化"的结果不一致：说明它不是本模块写出的那一串字节。
    /// 单独一个类别的理由是处置不同——断链要去查少了哪一行，这类要去查谁手改了字段。
    NotCanonical { line: usize },
    /// 本行自己的哈希对不上（重算值与记录值不等）：正文改过一个字节就到这里
    BadRowHash {
        line: usize,
        expected_hash: String,
        found_hash: String,
    },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::TooLarge { size } => {
                write!(f, "账本正文 {size} 字节，超过上限 {MAX_ENTRY_BYTES}")
            }
            LedgerError::BadSubject(s) => write!(f, "账本主键不是 64 位十六进制：{s:?}"),
            LedgerError::BadActor(a) => write!(f, "执行者标识含会破坏逐行结构的字符：{a:?}"),
            LedgerError::MalformedLine { line, why } => write!(f, "第 {line} 行无法解析：{why}"),
            LedgerError::BrokenChain {
                line,
                expected_prev,
                found_prev,
            } => write!(
                f,
                "第 {line} 行断链：prev 期望 {expected_prev} 实为 {found_prev} \
                 ——上一行之后的行被删除、改写或换序过"
            ),
            LedgerError::NotCanonical { line } => write!(
                f,
                "第 {line} 行正文与规范化结果不一致——字段被手改过，或这行不是本模块写出的"
            ),
            LedgerError::BadRowHash {
                line,
                expected_hash,
                found_hash,
            } => write!(
                f,
                "第 {line} 行哈希不符：重算 {expected_hash} 记录 {found_hash} \
                 ——正文改过一个字节就会到这里"
            ),
        }
    }
}

impl std::error::Error for LedgerError {}

/// 一条已入账的记录（含它的序号、prev 与行哈希）。
#[derive(Debug, Clone, PartialEq)]
pub struct Sealed {
    pub seq: u64,
    pub prev: String,
    pub entry: Entry,
    pub hash: String,
}

/// 追加式账本。内存态 + `to_text`/`from_text` 负责落盘，文件 IO 归调用方
/// （谁负责隔离区目录、谁负责 fsync，是部署决定，不该藏在库里）。
#[derive(Debug, Default, Clone)]
pub struct Ledger {
    sealed: Vec<Sealed>,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.sealed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sealed.is_empty()
    }

    pub fn head(&self) -> &str {
        self.sealed
            .last()
            .map(|s| s.hash.as_str())
            .unwrap_or(GENESIS)
    }

    pub fn entries(&self) -> &[Sealed] {
        &self.sealed
    }

    /// **唯一**能改变账本状态的入口。
    pub fn append(&mut self, entry: Entry) -> Result<&Sealed, LedgerError> {
        if !is_hex64(&entry.subject) {
            return Err(LedgerError::BadSubject(entry.subject.clone()));
        }
        if entry
            .actor
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        {
            return Err(LedgerError::BadActor(entry.actor.clone()));
        }
        let seq = self.sealed.len() as u64;
        let prev = self.head().to_string();
        let body = entry.body(seq, &prev);
        if body.len() > MAX_ENTRY_BYTES {
            return Err(LedgerError::TooLarge { size: body.len() });
        }
        // 行哈希覆盖"prev ‖ 正文"：prev 进哈希才叫链，不进哈希只是一堆带摘要的行
        let mut buf = Vec::with_capacity(prev.len() + body.len());
        buf.extend_from_slice(prev.as_bytes());
        buf.extend_from_slice(body.as_bytes());
        let hash = sha256(&buf).hex();
        self.sealed.push(Sealed {
            seq,
            prev,
            entry,
            hash,
        });
        Ok(&self.sealed[self.sealed.len() - 1])
    }

    /// 渲染成整本账的文本（每行一条 JSON）。
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for s in &self.sealed {
            let body = s.entry.body(s.seq, &s.prev);
            // 落盘形态：正文 + 行哈希。解析时按同一规则规范化，不接受"手改过的正文"
            out.push_str(&format!("{body}\t{{\"hash\":\"{}\"}}\n", s.hash));
        }
        out
    }

    /// 读入并**逐行验证**。任何一处不符即报错 —— 静默跳过损坏行等于把篡改当成缺页。
    pub fn load(text: &str) -> Result<Self, LedgerError> {
        let mut led = Self::new();
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            let Some((body, hash_part)) = raw.split_once('\t') else {
                return Err(LedgerError::MalformedLine {
                    line,
                    why: "缺少制表符分隔的行哈希".into(),
                });
            };
            let hash = extract_hash(hash_part).ok_or_else(|| LedgerError::MalformedLine {
                line,
                why: format!("行哈希部分无法解析：{hash_part:?}"),
            })?;
            let root = r6_types::json::parse(body).map_err(|e| LedgerError::MalformedLine {
                line,
                why: e.to_string(),
            })?;
            let seq = root.require("seq").and_then(|v| v.as_i64()).map_err(|e| {
                LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                }
            })?;
            let prev = root.require("prev").and_then(|v| v.as_str()).map_err(|e| {
                LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                }
            })?;
            let action_tag = root
                .require("action")
                .and_then(|v| v.as_str())
                .map_err(|e| LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                })?;
            let action = Action::parse(action_tag).ok_or_else(|| LedgerError::MalformedLine {
                line,
                why: format!("未知动作类别 {action_tag:?}"),
            })?;
            let ts_ms = root
                .require("ts_ms")
                .and_then(|v| v.as_i64())
                .map_err(|e| LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                })?;
            let subject = root
                .require("subject")
                .and_then(|v| v.as_str())
                .map_err(|e| LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                })?;
            let actor = root
                .require("actor")
                .and_then(|v| v.as_str())
                .map_err(|e| LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                })?;
            let detail = root
                .require("detail")
                .map_err(|e| LedgerError::MalformedLine {
                    line,
                    why: e.to_string(),
                })?
                .clone();
            let entry = Entry {
                action,
                ts_ms,
                subject: subject.to_string(),
                actor: actor.to_string(),
                detail,
            };
            // 期望链头 = 已验证部分的最后一行哈希
            let want_prev = led.head();
            if prev != want_prev {
                return Err(LedgerError::BrokenChain {
                    line,
                    expected_prev: want_prev.to_string(),
                    found_prev: prev.to_string(),
                });
            }
            // 重算行哈希：正文必须能被"重新规范化"成写进去的那份
            let rebuilt = entry.body(seq as u64, prev);
            if rebuilt != body {
                return Err(LedgerError::NotCanonical { line });
            }
            let mut buf = Vec::with_capacity(prev.len() + rebuilt.len());
            buf.extend_from_slice(prev.as_bytes());
            buf.extend_from_slice(rebuilt.as_bytes());
            let mine = sha256(&buf).hex();
            if mine != hash {
                return Err(LedgerError::BadRowHash {
                    line,
                    expected_hash: mine,
                    found_hash: hash.to_string(),
                });
            }
            led.append(entry).map_err(|e| LedgerError::MalformedLine {
                line,
                why: e.to_string(),
            })?;
        }
        Ok(led)
    }

    /// 只验证，不返回账本（给"每日巡检"用的轻量入口）。
    pub fn verify(text: &str) -> Result<usize, LedgerError> {
        Ok(Self::load(text)?.len())
    }

    /// 整本账的 Merkle 根（叶子 = 各行哈希）。这是可以被"送到别处"的那个数：
    /// 有了外部锚点，整本重做才变成可检出的事。
    pub fn merkle_root(&self) -> String {
        merkle_root(&self.leaves())
    }

    pub fn leaves(&self) -> Vec<String> {
        self.sealed.iter().map(|s| s.hash.clone()).collect()
    }

    /// 第 `index` 条（0 基）在这本账里的包含证明。不交整本也能验证。
    pub fn export_proof(&self, index: usize) -> Option<Proof> {
        let leaves = self.leaves();
        if index >= leaves.len() {
            return None;
        }
        Some(Proof {
            leaf: leaves[index].clone(),
            path: merkle_path(&leaves, index),
            count: leaves.len(),
            index: index as u64,
        })
    }
}

/// 提取 `{"hash":"..."}` 里的那个值。写得很窄：行哈希部分只允许这一个键。
fn extract_hash(part: &str) -> Option<&str> {
    let rest = part.trim().strip_prefix("{\"hash\":\"")?;
    rest.strip_suffix("\"}")
}

/// 是否是合法主键（64 位十六进制）。公开它，是为了让上层能**用同一条规则**自检，
/// 而不是各自再写一份"看起来是 64 个十六进制字符"——两份规则会漂移。
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hash_pair(a: &str, b: &str) -> String {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a.as_bytes());
    buf.extend_from_slice(b.as_bytes());
    sha256(&buf).hex()
}

/// 一层压一层。**唯一的配对规则**（奇数落单者与自己配对）：根的值依赖这条规则，
/// 所以它只许有一处实现 —— `merkle_path` 也走它，两处不一致就会验证明明明对却过不了。
fn next_level(level: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(level.len().div_ceil(2));
    let mut i = 0;
    while i < level.len() {
        let left = &level[i];
        let right = if i + 1 < level.len() {
            &level[i + 1]
        } else {
            left
        };
        out.push(hash_pair(left, right));
        i += 2;
    }
    out
}

/// 整本账的 Merkle 根（叶子 = 各行哈希）。空账本的根是空串的 SHA-256，不返回 None：
/// "没有账"这件事本身也要有一个可被引用的值。
pub fn merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256(b"").hex();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level.remove(0)
}

/// 包含证明：从叶子到根的兄弟哈希序列，加上"兄弟在左边还是右边"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub leaf: String,
    pub count: usize,
    pub index: u64,
    /// `(兄弟哈希, 兄弟在左)` 的自下而上序列。
    pub path: Vec<(String, bool)>,
}

impl Proof {
    pub fn verify(&self, root: &str) -> bool {
        let mut cur = self.leaf.clone();
        let mut idx = self.index;
        for (sib, sib_left) in &self.path {
            cur = if *sib_left {
                hash_pair(sib, &cur)
            } else {
                hash_pair(&cur, sib)
            };
            idx /= 2;
        }
        idx == 0 && cur == root
    }
}

fn merkle_path(leaves: &[String], index: usize) -> Vec<(String, bool)> {
    let mut level = leaves.to_vec();
    let mut idx = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        // 与 next_level 完全同一条配对规则
        let sib = if idx % 2 == 1 {
            idx - 1
        } else if idx + 1 < level.len() {
            idx + 1
        } else {
            idx // 落单者与自己配对
        };
        path.push((level[sib].clone(), sib < idx));
        idx /= 2;
        level = next_level(&level);
    }
    path
}

pub mod alive;
pub mod hyp;
pub mod metrics;
pub mod package;
pub mod suspend;
pub mod ttl;

pub use hyp::{Hyp, NONE as HYP_NONE, UNAVAILABLE as HYP_UNAVAILABLE};

#[cfg(test)]
mod tests;
