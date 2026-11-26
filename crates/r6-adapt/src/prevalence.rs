//! 端侧可学习量（§7.11）第二块：**本机流行度与年龄**（prevalence / age，§7.11.2）。
//!
//! # 它和许可记忆是**反方向**的那一类
//!
//! ②（[`super::persist`]）是放松方向：人点一次，本机以后少问一次。① 是**收紧**方向：
//! 一份"从没见过、又是从下载/可移动介质/临时目录来的"内容，值得**多问一次用户**、值得优先送去
//! 沙箱与脱壳。所以这一块的类型层表达与 ② 恰好对称：`Pressure` 只有
//! `Nothing / Escalate` 两个变体，而 `Escalate.to` **在类型上只能落在 `Prompt`（V2）** ——
//! 想用它把什么东西打成 V3/V4，没有那个值可返回。这不是重复 I13，这是 I13 的另一半：
//! §7.11.2 那句"新且少见永不单独阻断"必须写成类型，否则它只是一句承诺。
//!
//! # 与 ② 的作用域在类型上互斥
//!
//! `consult`（②）只在 `Prompt` 上生效（降打扰），`pressure`（①）只在 `Allow / Record` 上生效
//! （提询问）。**同一次判决不可能同时被两者改写**，`the_two_learnables_are_disjoint_by_tier`
//! 把这条断言成测试 —— 不是洁癖：如果两条路都能改同一个档位，就会出现"计数器把用户明确点过的
//! 许可顶回去"这种事，而账上两行都写得头头是道。
//!
//! # 记的是什么，不记的是什么
//!
//! §7.11.2 原表把键写成 `(sha256, signer, path_class)`，而它自己的 `PRIMARY KEY` 是 `sha256`。
//! 这里按 **sha256 一条**实现，`signer` 与 `path_class` 是**属性**：同一份内容因为被挪了目录
//! 就变成两个独立计数，会把"从下载目录移到程序目录"看起来像"出现了两个不同文件"，
//! 而前者恰恰是攻击者最省事的洗白路径（见 §7.11.2 的同步修订）。
//!
//! **不存路径**。作用域是 `path_class` 五档枚举（0=系统 1=程序目录 2=下载 3=可移动介质 4=临时），
//! 由调用方分类后传进来 —— 本模块既没有路径参数也没有路径字段。
//!
//! # 时间与判决口径
//!
//! 与账本、许可记忆同一纪律：本模块**不读时钟、不碰文件系统**，`now_ms` 一律由调用方注入，
//! 所以"第 6 天 23 小时还是新的、第 7 天就不是"这种边界能用同一个输入重放出同一个结果。
//! 衰减是**整数半衰期**（每满一个 `HALF_LIFE_MS` 右移一位），不是浮点：浮点会让"同一台机器上
//! 重放同一份观测得到同一个数"这件事依赖 libm，而这块东西的唯一卖点就是可重放。

use super::persist::Row;
use super::AdaptError;
use r6_evidence::{Action, Entry, Sealed};
use r6_types::detection::ContentVersion;
use r6_types::json::{parse, JsonValue};
use r6_types::verdict::ActionTier;

/// 观测行数上限。**§7.11.2 原口径是 500 万行 / ≤300 MB，那是 SQLite 的数**，本实现是
/// 内存里的 Vec + 落盘 JSONL，所以这里给一个当前撑得住的数并在文档里记账（不是设计变了，
/// 是交付物还没到那一层）。
pub const MAX_OBS: usize = 65_536;

/// "新"的界：第一次见到到现在不足 7 天。与 §7.11.2 的 `age < 7d` 同口径。
pub const NEW_AGE_MS: i64 = 7 * 24 * 3600 * 1000;

/// "少见"的界：**这是拍的**（§7.11.2 只写了 `hits < k`，没给 k）。写成常量并由测试钉住，
/// 是为了让下一轮标定能指着这一个数改，而不是在一堆散落的字面量里找。
///
/// **命中数含本次**（`act`/`seen` 是先记这一次、再问要不要抬），所以一份新内容实际最多被抬
/// `RARE_HITS - 1 = 4` 次。这个方向是有意的：问第四次之后就闭嘴，而不是问到第五次再闭嘴。
/// 先后顺序换一下这个数就变成 5，而 `prev_check.py` 的 B 段与单元测试都会红。
pub const RARE_HITS: u32 = 5;

/// 衰减半衰期：满一个就右移一位。`hits=40` 在 4 个半衰期后是 2（40→20→10→5→2）。
pub const HALF_LIFE_MS: i64 = 30 * 24 * 3600 * 1000;

/// 满了先淘汰谁：`hits == 1 ∧ 已老`（§7.11.2 的淘汰口径）。
pub const EVICT_AFTER_MS: i64 = 30 * 24 * 3600 * 1000;

/// 落盘格式版本。
pub const PREVALENCE_VERSION: &str = "r6prev/1";

/// 重置那笔的主键对象（与 `consent:config` 同一手法：整类动作本身，不是某一条记录）。
pub fn reset_subject() -> String {
    super::subject_of("prevalence:reset")
}

/// 开关那笔的主键对象。
pub fn config_subject() -> String {
    super::subject_of("prevalence:config")
}

/// 内容出现在哪一类位置。**六档，没有字符串**：任何"路径"到这一步都必须已经被调用方
/// 折叠成这六个值之一，于是本模块拿不到、也留不下任何路径信息。
///
/// `Unknown` 不是"归不了类就随便塞一档"的垃圾桶，它说的是一件真事：**调用方证明不了**
/// 这份内容落在哪里。它不算通风口（见 [`PathClass::is_ventil`]）—— 证明不了就不多问一次，
/// 免得一个猜出来的落点变成一次弹窗。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathClass {
    System,
    ProgramDir,
    Downloads,
    Removable,
    Temp,
    Unknown,
}

impl PathClass {
    pub fn tag(self) -> &'static str {
        match self {
            PathClass::System => "system",
            PathClass::ProgramDir => "program",
            PathClass::Downloads => "downloads",
            PathClass::Removable => "removable",
            PathClass::Temp => "temp",
            PathClass::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "system" => PathClass::System,
            "program" => PathClass::ProgramDir,
            "downloads" => PathClass::Downloads,
            "removable" => PathClass::Removable,
            "temp" => PathClass::Temp,
            "unknown" => PathClass::Unknown,
            _ => return None,
        })
    }

    pub fn index(self) -> u8 {
        match self {
            PathClass::System => 0,
            PathClass::ProgramDir => 1,
            PathClass::Downloads => 2,
            PathClass::Removable => 3,
            PathClass::Temp => 4,
            PathClass::Unknown => 5,
        }
    }

    /// §7.11.2 里"值得多问一次"的那三类落点。系统与程序目录**不算**：那里的新文件多半是
    /// 更新与安装，把它们当可疑只会在每次打补丁时把用户淹没。
    /// `Unknown` 也不算，但理由不同：**证明不了落点的内容，不值得拿它去打扰用户**。
    /// 要让它参与，调用方得先把它**证明**在某通风口里（`ring6cli act --path-class`）。
    pub fn is_ventil(self) -> bool {
        matches!(
            self,
            PathClass::Downloads | PathClass::Removable | PathClass::Temp
        )
    }
}

/// 一份内容在本机的一次观测。**键是内容摘要**（见模块头那条自我更正）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obs {
    pub sha256: String,
    /// 签名主体（调用方给的，可为空）。**属性，不是键的一部分。**
    pub signer: Option<String>,
    pub path_class: PathClass,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub hits: u32,
    /// 云端判决（§7.11.2 的 `cloud_verdict`）。这里存的是判决**序号**：
    /// 0 = 没查过，1 = 良性，2 = 恶意。存标签字符串会让"未知"与"良性"在文件里长得一样。
    pub cloud_verdict: Option<CloudVerdict>,
    /// 那次判决所属的内容版本。版本一变，判决作废（见 [`Obs::cloud_now`]）。
    pub content_ver: Option<ContentVersion>,
}

/// 云端判决的三态。**刻意不是 `Option<bool>`**：`None`（没查过）与"查过且说良性"是两件事，
/// 而前者不许被读成后者 —— 后者可以参与降级，前者什么都不能说明。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudVerdict {
    Clean,
    Malicious,
}

impl CloudVerdict {
    pub fn tag(self) -> &'static str {
        match self {
            CloudVerdict::Clean => "clean",
            CloudVerdict::Malicious => "malicious",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "clean" => CloudVerdict::Clean,
            "malicious" => CloudVerdict::Malicious,
            _ => return None,
        })
    }
}

impl Obs {
    /// 年龄 = 第一次见到到现在。**倒退的时钟按 0 计**：本模块不许 panic，也不许把
    /// "时钟比上次记录的还早"读成一个负年龄 —— 负数永远小于 `NEW_AGE_MS`，那会让
    /// 一次时间同步错误把所有旧文件都变成"新文件"（多问，不是少问，但这不是设计意图）。
    pub fn age_ms(&self, now_ms: i64) -> i64 {
        now_ms.saturating_sub(self.first_seen_ms).max(0)
    }

    /// 衰减后的命中数：每满一个半衰期右移一位。**整数、可重放、无浮点。**
    pub fn decayed_hits(&self, now_ms: i64) -> u32 {
        let elapsed = now_ms.saturating_sub(self.last_seen_ms);
        if elapsed <= 0 {
            return self.hits;
        }
        let periods = (elapsed / HALF_LIFE_MS).min(64) as u32;
        self.hits >> periods.min(31)
    }

    /// §7.11.2 的 `new_and_rare` 三约束同时成立才算。**它只说明"值得多问一次"，
    /// 不说明"值得拦"。**
    pub fn new_and_rare(&self, now_ms: i64) -> bool {
        self.age_ms(now_ms) < NEW_AGE_MS
            && self.decayed_hits(now_ms) < RARE_HITS
            && self.path_class.is_ventil()
    }

    /// 内容版本变了 ⇒ 那次云端判决**作废**。这条不是装饰：签名/规则内容回滚一次，
    /// 如果本机还拿着回滚前的"云说良性"去降级，就等于把一次已经不存在的判决当真。
    pub fn cloud_now(&self, current: Option<ContentVersion>) -> Option<CloudVerdict> {
        let verdict = self.cloud_verdict?;
        let stored = self.content_ver?;
        match current {
            // 调用方没给当前版本 ⇒ 无法判断是否作废 ⇒ 按作废处理（保守）。
            None => None,
            Some(cur) if cur == stored => Some(verdict),
            Some(_) => None,
        }
    }
}

/// 流行度对一次处置的**全部**影响空间。两个变体，其中一个不带任何动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pressure {
    /// 没有压力（含"整体关闭"、"不是新且少见"、"本来就已经是 V2 以上"）
    Nothing,
    /// 唯一的合法效果：把 V0/V1 抬到 **V2 询问**。`to` 由类型写死不成，就由这里的构造函数写死。
    Escalate {
        from: ActionTier,
        age_ms: i64,
        hits: u32,
        decayed_hits: u32,
        path_class: PathClass,
    },
}

impl Pressure {
    /// 抬档后的落点。`Nothing` 时返回原档 —— 调用方因此**不需要**判分支就能拿到最终档位，
    /// 而拿到的最高档只能是 `Prompt`。
    pub fn applied(&self, from: ActionTier) -> ActionTier {
        match self {
            Pressure::Nothing => from,
            Pressure::Escalate { .. } => ActionTier::Prompt,
        }
    }

    pub fn is_nothing(&self) -> bool {
        matches!(self, Pressure::Nothing)
    }

    pub fn describes_itself(&self) -> String {
        match self {
            Pressure::Nothing => "无流行度压力".to_string(),
            Pressure::Escalate {
                from,
                age_ms,
                hits,
                decayed_hits,
                path_class,
            } => format!(
                "新且少见 ⇒ 询问频率上调：{from} → V2（年龄 {age_ms} ms < {} ms，命中 {hits}（衰减后 {decayed_hits}）< {RARE_HITS}，落点 {}）",
                NEW_AGE_MS,
                path_class.tag()
            ),
        }
    }
}

/// 一次观测的结果。**把"淘汰了谁"交回调用方**：容量淘汰是一件会改变本机状态的事，
/// 静默发生就等于"账上查无此事"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub first: bool,
    pub hits_before: u32,
    pub hits_after: u32,
    /// 因容量上限被淘汰的那条内容摘要（没淘汰就是 None）。
    pub evicted: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub enabled: bool,
    pub rows: usize,
    pub new_and_rare: usize,
    pub with_cloud_verdict: usize,
    /// 存了判决但**内容版本已对不上**（作废）的条数。这个数不为零就说明该重查了。
    pub voided_verdicts: usize,
    pub by_class: [usize; 6],
    pub oldest_age_ms: i64,
}

/// 一次观测的输入。
#[derive(Debug, Clone, Copy)]
pub struct Seen<'a> {
    pub sha256: &'a str,
    pub signer: Option<&'a str>,
    pub path_class: PathClass,
}

/// 自由文本里不许混进路径形态的东西，也不许是空的。**读与写都过这一道**：写侧挡住调用方
/// 塞进来的，读侧挡住手改过的文件 —— 只挡一侧的话，另一侧就是那条没脱敏的后门。
///
/// "空"与"没有"是两件事：`None` 是合法的"这文件没签名"，`Some("")` 是调用方把一个空串
/// 当成了主体名 —— 后者会让两条不同来源的记录在导出里看起来一模一样。
fn check_signer(field: &'static str, v: &str) -> Result<(), AdaptError> {
    if v.trim().is_empty() {
        return Err(AdaptError::EmptyField(field));
    }
    if v.contains('\\') || v.contains('/') {
        return Err(AdaptError::PathShapedField(field));
    }
    Ok(())
}

/// 一次待提交的开关改动。**开关也要收据**：`"关掉"` 这件事必须活得过一次重启、且账上查得到，
/// 否则"是谁把上调询问频率的能力关掉的"在 C 环查账时无解。
#[derive(Debug)]
pub struct PendingSwitch {
    pub entry: Entry,
    pub enabled: bool,
}

/// 一次待提交的画像清空。`rows` 是**准备时**数出来的条数，`apply_reset` 会核对账上那一行
/// 写的就是同一个数 —— 否则"清了 3 条"与"清了 300 条"在收据上是同一件事。
#[derive(Debug)]
pub struct PendingReset {
    pub entry: Entry,
    pub rows: usize,
}

/// 流行度存储。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    obs: Vec<Obs>,
    enabled: bool,
    limit: usize,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            obs: Vec::new(),
            enabled: true,
            limit: MAX_OBS,
        }
    }
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// **生产路径永远不该调这个**（`new()`/`from_text()` 的上限恒为 `MAX_OBS`）。它存在的唯一
    /// 理由：容量分支是这块东西**唯一会删除本机状态**的路径，而在 65536 行上填满它需要
    /// O(n²) 次查找（观测按内容摘要线性定位），单测里跑一次要把整条门禁拖住几十秒。
    /// 于是把上限做成字段，让小夹具能真的走到同一个分支上。
    #[cfg(test)]
    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            obs: Vec::new(),
            enabled: true,
            limit,
        }
    }

    pub fn rows(&self) -> &[Obs] {
        &self.obs
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get(&self, sha: &str) -> Option<&Obs> {
        self.obs.iter().find(|o| o.sha256 == sha)
    }

    /// 记一次见到。**这是整块东西唯一的写路径**，且只可能加计数、不可能放松任何东西。
    ///
    /// 关闭状态下连记录都拒 —— 理由与许可记忆的 `Disabled` 同一条：偷偷记下的数在重新打开的
    /// 那一刻立刻生效，那"关"就不是关。
    pub fn observe(&mut self, s: Seen<'_>, now_ms: i64) -> Result<Observed, AdaptError> {
        if !self.enabled {
            return Err(AdaptError::Disabled);
        }
        if !r6_evidence::is_hex64(s.sha256) {
            return Err(AdaptError::BadSha(s.sha256.to_string()));
        }
        if let Some(sig) = s.signer {
            check_signer("signer", sig)?;
        }
        let idx = self.obs.iter().position(|o| o.sha256 == s.sha256);
        let Some(i) = idx else {
            // 新来的，先腾地方
            let evicted = if self.obs.len() >= self.limit {
                let victim = self.pick_victim(now_ms)?;
                Some(self.obs.swap_remove(victim).sha256)
            } else {
                None
            };
            self.obs.push(Obs {
                sha256: s.sha256.to_string(),
                signer: s.signer.map(str::to_string),
                path_class: s.path_class,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                hits: 1,
                cloud_verdict: None,
                content_ver: None,
            });
            return Ok(Observed {
                first: true,
                hits_before: 0,
                hits_after: 1,
                evicted,
            });
        };
        let before = self.obs[i].hits;
        self.obs[i].last_seen_ms = self.obs[i].last_seen_ms.max(now_ms);
        self.obs[i].hits = before.saturating_add(1);
        // 落点按"最近这一次"记：同一份内容从下载目录被移进临时目录，问的就该是新的落点。
        self.obs[i].path_class = s.path_class;
        if let Some(sig) = s.signer {
            self.obs[i].signer = Some(sig.to_string());
        }
        Ok(Observed {
            first: false,
            hits_before: before,
            hits_after: self.obs[i].hits,
            evicted: None,
        })
    }

    /// 把一次云端结论挂到这份内容上。**版本一并记下**，否则内容回滚后旧判决会一直有效。
    ///
    /// 关闭状态下同样拒（与 [`Store::observe`] 一条纪律）：挂进去的判决在重新打开的那一刻立刻
    /// 参与降级，那"关"就不是关。
    pub fn set_cloud(
        &mut self,
        sha: &str,
        verdict: CloudVerdict,
        ver: ContentVersion,
    ) -> Result<(), AdaptError> {
        if !self.enabled {
            return Err(AdaptError::Disabled);
        }
        if !r6_evidence::is_hex64(sha) {
            return Err(AdaptError::BadSha(sha.to_string()));
        }
        let i = self
            .obs
            .iter()
            .position(|o| o.sha256 == sha)
            .ok_or_else(|| AdaptError::NoObservation(sha.to_string()))?;
        self.obs[i].cloud_verdict = Some(verdict);
        self.obs[i].content_ver = Some(ver);
        Ok(())
    }

    /// 这次判决要不要被流行度**上调询问频率**。
    ///
    /// 四条硬边界，全部由类型/构造保证而不是靠调用方小心：
    /// 1. 只在 `Allow / Record` 上起作用 —— `Prompt` 已经在问，`Block / Contain` **绝不触碰**（I13）；
    /// 2. 落点写死 `Prompt`，没有更高的值可返回；
    /// 3. 云已判**恶意**的内容不给压力：那是检测该做的事，不是"多问一次"该掩盖的事
    ///    （把云端的确证降级成一次可被一键放过的弹窗，等于用端侧统计替人做判决）；
    /// 4. 云在**当前内容版本**上判**良性**的内容也不给压力：① 是"没有更好的东西可依据时"的
    ///    兜底信号，一个更具体的结论摆在面前就不再需要统计。但那次良性**一过时就回来**
    ///    （见 [`Obs::cloud_now`]）—— 规则回滚之后还拿着回滚前的"良性"去静音，
    ///    等于把一次已经不存在的判决当真。
    pub fn pressure(
        &self,
        sha: &str,
        tier: ActionTier,
        now_ms: i64,
        current: Option<ContentVersion>,
    ) -> Pressure {
        if !self.enabled {
            return Pressure::Nothing;
        }
        if !matches!(tier, ActionTier::Allow | ActionTier::Record) {
            return Pressure::Nothing;
        }
        let Some(o) = self.get(sha) else {
            return Pressure::Nothing;
        };
        if o.cloud_now(current).is_some() {
            // 两个方向都退让：恶意⇒不该由端侧把它降级成弹窗；
            // 良性⇒① 只是没有更好依据时的兜底。
            return Pressure::Nothing;
        }
        if !o.new_and_rare(now_ms) {
            return Pressure::Nothing;
        }
        Pressure::Escalate {
            from: tier,
            age_ms: o.age_ms(now_ms),
            hits: o.hits,
            decayed_hits: o.decayed_hits(now_ms),
            path_class: o.path_class,
        }
    }

    /// 满了先淘汰 `(hits == 1 ∧ 已老)` 里**最久没再见到**的那条；一条都不够格就**拒绝新增**，
    /// 而不是悄悄挤掉有用的 —— 挤掉谁必须是一个说得出名字的决定（交回调用方的 `evicted`，
    /// 并出现在导出快照里）。**淘汰本身不写账本**：那会让满仓时的每一次扫描多出一行账，
    /// 与 §19-Q11d 记的是同一类写放大，本轮没做也不声称做了。
    fn pick_victim(&self, now_ms: i64) -> Result<usize, AdaptError> {
        // (last_seen, first_seen, idx) 取**最小**：最久没见的先走，再比谁先出现，最后比行号
        // ⇒ 同一份观测集与同一个 now 只会得出同一个下标（淘汰是可重放的，不是随机的）。
        let mut best: Option<(i64, i64, usize)> = None;
        for (i, o) in self.obs.iter().enumerate() {
            if o.hits != 1 || now_ms.saturating_sub(o.last_seen_ms) < EVICT_AFTER_MS {
                continue;
            }
            let key = (o.last_seen_ms, o.first_seen_ms, i);
            match best {
                None => best = Some(key),
                Some(b) if key < b => best = Some(key),
                Some(_) => {}
            }
        }
        let (_, _, i) = best.ok_or(AdaptError::StoreFull {
            limit: self.limit,
            actual: self.obs.len(),
        })?;
        Ok(i)
    }

    pub fn stats(&self, now_ms: i64, current: Option<ContentVersion>) -> Stats {
        let mut s = Stats {
            enabled: self.enabled,
            rows: self.obs.len(),
            ..Default::default()
        };
        for o in &self.obs {
            if o.new_and_rare(now_ms) {
                s.new_and_rare += 1;
            }
            if o.cloud_verdict.is_some() {
                s.with_cloud_verdict += 1;
                // 这里的口径与 `cloud_now` 完全一致：调用方没给当前内容版本 ⇒ **无法判断是否作废**
                // ⇒ 按作废计。宁可报出一个偏高的"该重查了"，也不报一个看上去很安稳的 0。
                if o.cloud_now(current).is_none() {
                    s.voided_verdicts += 1;
                }
            }
            s.by_class[o.path_class.index() as usize] += 1;
            s.oldest_age_ms = s.oldest_age_ms.max(o.age_ms(now_ms));
        }
        s
    }

    /// 一键重置到出厂态（§7.11.6①）。**先出账，后生效**：账上查无此事的重置等于没发生过。
    pub fn prepare_reset(
        &self,
        now_ms: i64,
        by: impl Into<String>,
    ) -> Result<PendingReset, AdaptError> {
        if !self.enabled {
            // 关着的时候没有东西可清，也不该记这一笔：否则账上会出现"重置了一个本来就
            // 不参与判决的画像"，而查账的人会以为这台机器的画像被动过手脚。
            return Err(AdaptError::Disabled);
        }
        let by = by.into();
        if by.trim().is_empty() {
            return Err(AdaptError::EmptyField("by"));
        }
        let rows = self.obs.len();
        let entry = reset_entry(rows, self.enabled, now_ms, by);
        Ok(PendingReset { entry, rows })
    }

    pub fn apply_reset(&mut self, p: &PendingReset, sealed: &Sealed) -> Result<usize, AdaptError> {
        super::check_receipt("prevalence:reset", Action::PrevalenceReset, sealed)?;
        let want = sealed
            .entry
            .detail
            .get("rows_cleared")
            .and_then(|j| j.as_i64().ok());
        if want != Some(p.rows as i64) {
            return Err(AdaptError::BadReceipt {
                id: "prevalence:reset".to_string(),
                why: format!(
                    "账上写的是清掉 {:?} 条，待生效那笔数出来的是 {} 条",
                    want, p.rows
                ),
            });
        }
        let n = self.obs.len();
        self.obs.clear();
        Ok(n)
    }

    /// 改动这一整类能力的开关。**先出账，后生效**（与 [`Memory::prepare_config`] 同一条纪律）。
    pub fn prepare_switch(
        &self,
        enabled: bool,
        now_ms: i64,
        by: impl Into<String>,
    ) -> Result<PendingSwitch, AdaptError> {
        let by = by.into();
        if by.trim().is_empty() {
            return Err(AdaptError::EmptyField("by"));
        }
        if enabled == self.enabled {
            // 幂等的翻转不该多占一行账：那会让"这个开关被动过几次"变成噪音。
            return Err(AdaptError::NoChange { enabled });
        }
        let entry = Entry::new(
            Action::PrevalenceConfig,
            now_ms,
            config_subject(),
            JsonValue::obj(vec![
                (
                    "to",
                    JsonValue::str(if enabled { "enabled" } else { "disabled" }),
                ),
                ("enabled", JsonValue::Bool(enabled)),
                ("rows_at_change", JsonValue::int(self.obs.len() as i64)),
                ("by", JsonValue::str(by.clone())),
            ]),
        )
        .by(by);
        Ok(PendingSwitch { entry, enabled })
    }

    pub fn apply_switch(&mut self, p: &PendingSwitch, sealed: &Sealed) -> Result<(), AdaptError> {
        super::check_receipt("prevalence:config", Action::PrevalenceConfig, sealed)?;
        let want = if p.enabled { "enabled" } else { "disabled" };
        if sealed.entry.detail.opt_str("to") != Some(want) {
            return Err(AdaptError::BadReceipt {
                id: "prevalence:config".to_string(),
                why: "收据里的目标状态与待生效那个不一致".to_string(),
            });
        }
        self.enabled = p.enabled;
        Ok(())
    }

    // ── 落盘：与许可文件同一条纪律，坏一行拒整本 ──────────────────

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(
            &JsonValue::obj(vec![
                ("v", JsonValue::str(PREVALENCE_VERSION)),
                ("k", JsonValue::str("c")),
                ("enabled", JsonValue::Bool(self.enabled)),
                ("rows_at_write", JsonValue::int(self.obs.len() as i64)),
            ])
            .render(),
        );
        out.push('\n');
        for o in &self.obs {
            let mut pairs = vec![
                ("v", JsonValue::str(PREVALENCE_VERSION)),
                ("k", JsonValue::str("o")),
                ("sha256", JsonValue::str(o.sha256.clone())),
                ("path_class", JsonValue::str(o.path_class.tag())),
                ("first_seen_ms", JsonValue::int(o.first_seen_ms)),
                ("last_seen_ms", JsonValue::int(o.last_seen_ms)),
                ("hits", JsonValue::int(o.hits as i64)),
                (
                    "signer",
                    match &o.signer {
                        Some(s) => JsonValue::str(s.clone()),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "cloud",
                    match o.cloud_verdict {
                        Some(v) => JsonValue::str(v.tag()),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "content_ver",
                    match &o.content_ver {
                        Some(v) => JsonValue::str(v.to_string()),
                        None => JsonValue::Null,
                    },
                ),
            ];
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            out.push_str(&JsonValue::obj(pairs).render());
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> Result<Self, AdaptError> {
        let mut store = Store::default();
        let mut seen_cfg = false;
        let mut declared: Option<i64> = None;
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            if raw.trim().is_empty() {
                continue;
            }
            let v = parse(raw).map_err(|e| AdaptError::Malformed {
                line,
                why: format!("JSON 解析失败：{e}"),
            })?;
            let row = Row::new(line, &v);
            if row.text("v")? != PREVALENCE_VERSION {
                return Err(row.bad("版本不是 r6prev/1：未知版本不得按本版本硬解"));
            }
            match row.text("k")?.as_str() {
                "c" => {
                    if seen_cfg {
                        return Err(row.bad("配置行只能有一行"));
                    }
                    if line != 1 {
                        return Err(row.bad("配置行必须在第一行"));
                    }
                    store.enabled = row.boolean("enabled")?;
                    declared = row.opt_num("rows_at_write")?;
                    seen_cfg = true;
                }
                "o" => {
                    if !seen_cfg {
                        return Err(row.bad(
                            "第一行必须是配置行（缺了它，【关着】与【开着】在文件里分不开）",
                        ));
                    }
                    let sha = row.text("sha256")?;
                    if !r6_evidence::is_hex64(&sha) {
                        return Err(row.bad(format_args!("sha256 不是 64 位十六进制：{sha}")));
                    }
                    if store.obs.iter().any(|o| o.sha256 == sha) {
                        return Err(row.bad(format_args!("同 sha256 的观测出现了第二次：{sha}")));
                    }
                    if store.obs.len() >= MAX_OBS {
                        return Err(row.bad(format_args!("观测行数超过上限 {MAX_OBS}")));
                    }
                    let path_class = PathClass::parse(&row.text("path_class")?)
                        .ok_or_else(|| row.bad("未知落点类别"))?;
                    let first_seen_ms = row.num("first_seen_ms")?;
                    let last_seen_ms = row.num("last_seen_ms")?;
                    // 读回时重跑形状判据：文件可以被手改，而手改出来的"最后见到早于第一次见到"
                    // 会伪造出一个**负的年龄**，负年龄永远小于 NEW_AGE_MS ⇒ 一份老文件被当成新文件。
                    if last_seen_ms < first_seen_ms {
                        return Err(row.bad(format_args!(
                            "last_seen_ms={last_seen_ms} 早于 first_seen_ms={first_seen_ms}"
                        )));
                    }
                    let hits = row.num("hits")?;
                    if hits < 1 || hits > u32::MAX as i64 {
                        return Err(row.bad(format_args!("hits={hits} 不在 1..=u32 内")));
                    }
                    let signer = row.opt_text("signer")?;
                    if let Some(sg) = &signer {
                        // 读侧也过同一道门：只挡写入的话，手改过的文件就是那条没脱敏的后门
                        check_signer("signer", sg).map_err(|e| row.bad(e))?;
                    }
                    let cloud = match row.opt_text("cloud")? {
                        None => None,
                        Some(s) => Some(
                            CloudVerdict::parse(&s)
                                .ok_or_else(|| row.bad(format_args!("未知云端判决 {s:?}")))?,
                        ),
                    };
                    let content_ver = match row.opt_text("content_ver")? {
                        None => None,
                        Some(s) => Some(s.parse::<ContentVersion>().map_err(|e| row.bad(e))?),
                    };
                    if cloud.is_some() != content_ver.is_some() {
                        // 只写判决不写版本 ⇒ "内容回滚后判决作废"这条判据没有输入；
                        // 只写版本不写判决 ⇒ 那个版本号在说明一件没发生过的事。
                        return Err(row.bad("cloud 与 content_ver 必须同时有或同时无"));
                    }
                    store.obs.push(Obs {
                        sha256: sha,
                        signer,
                        path_class,
                        first_seen_ms,
                        last_seen_ms,
                        hits: hits as u32,
                        cloud_verdict: cloud,
                        content_ver,
                    });
                }
                other => return Err(row.bad(format_args!("未知行种 {other:?}"))),
            }
        }
        if let Some(n) = declared {
            if n as usize != store.obs.len() {
                return Err(AdaptError::Malformed {
                    line: 1,
                    why: format!(
                        "配置行声明 {n} 条观测，实际读到 {} 条 —— 少掉的那几条是被删掉的还是没写出的？",
                        store.obs.len()
                    ),
                });
            }
        }
        Ok(store)
    }
}

/// 把一次"流行度确实改变了这台机器的行为"写成一行账。`Nothing` 没有行。
pub fn escalate_entry(
    pressure: &Pressure,
    file_sha: impl Into<String>,
    tier_at_consult: ActionTier,
    now_ms: i64,
    by: impl Into<String>,
) -> Option<r6_evidence::Entry> {
    let Pressure::Escalate {
        from,
        age_ms,
        hits,
        decayed_hits,
        path_class,
    } = pressure
    else {
        return None;
    };
    let by = by.into();
    let pairs = vec![
        ("effect", JsonValue::str("escalate")),
        ("tier", JsonValue::str(tier_at_consult.tag())),
        ("from", JsonValue::str(from.tag())),
        ("to", JsonValue::str(ActionTier::Prompt.tag())),
        ("rule", JsonValue::str("new-and-rare")),
        ("age_ms", JsonValue::int(*age_ms)),
        ("hits", JsonValue::int(*hits as i64)),
        ("decayed_hits", JsonValue::int(*decayed_hits as i64)),
        ("path_class", JsonValue::str(path_class.tag())),
        ("limit_age_ms", JsonValue::int(NEW_AGE_MS)),
        ("limit_hits", JsonValue::int(RARE_HITS as i64)),
        ("by", JsonValue::str(by.clone())),
    ];
    Some(
        r6_evidence::Entry::new(
            r6_evidence::Action::PrevalenceEscalate,
            now_ms,
            file_sha.into(),
            JsonValue::obj(pairs),
        )
        .by(by),
    )
}

/// 重置那一笔账。**清掉多少条**必须写在账上：否则"有人把本机画像抹平了"这件事
/// 只剩下一个空文件可以指认。
pub fn reset_entry(
    rows_cleared: usize,
    enabled: bool,
    now_ms: i64,
    by: impl Into<String>,
) -> r6_evidence::Entry {
    let by = by.into();
    let pairs = vec![
        ("rows_cleared", JsonValue::int(rows_cleared as i64)),
        ("enabled_after", JsonValue::Bool(enabled)),
        ("by", JsonValue::str(by.clone())),
    ];
    r6_evidence::Entry::new(
        r6_evidence::Action::PrevalenceReset,
        now_ms,
        reset_subject(),
        JsonValue::obj(pairs),
    )
    .by(by)
}
