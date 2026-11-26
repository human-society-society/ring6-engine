//! 账本的**度量腿**（报告 §8.4 G6）。
//!
//! # 为什么必须单独有这一层
//!
//! 六环目前"动作"是实的、"观测"几乎是空的：账本一行一行记着发生了什么，但没有任何地方
//! 把它们**加成一个数**。而控制器的定义就是"用观测差决定下一步"—— 没有聚合量，六环就只是
//! 六段流程，闭不上环。所以这一层的产物不是报表，是**反馈信号的源头**。
//!
//! # 三条口径纪律（都是本轮以前踩过或量出来的）
//!
//! 1. **每个读数必须带分母**。`3/4` 和 `3000/4000` 都是 750‰，但只有后者能用来做决定。
//!    分母不足时 `line()` 明说"样本不足，不作结论"，不把它印成一个看起来像结论的百分比。
//! 2. **分母为 0 的比率是 0，不是 100%**（M8-2 的教训：没测过不等于全都通过）。
//!    由 `zero_denominator_is_zero_not_one_hundred` 钉住。
//! 3. **算不出来的必须显式记账**。`not_measured` 不是装饰 —— 一个省略了"没测什么"的度量层
//!    会让读的人以为全都测了。每一项都写清楚为什么现在算不出来，指回报告里的缺口编号。
//!
//! # 不做什么
//!
//! 这里**不读盘、不读时钟、不出网**：输入只有 [`Ledger`]，输出只有纯数据。任何"指标"一旦
//! 需要副作用（打开隔离区看文件还在不在），它就不属于这一层，而属于 `r6-response` 的
//! `audit()` / `verify_objects()` —— 那两条已经在做这件事，重复实现只会得到两个不同的数。

use std::collections::{BTreeMap, BTreeSet};

use crate::{Action, Hyp, Ledger, Sealed};
use r6_types::json::JsonValue;

/// 判定"样本够不够下结论"的默认分母门。取 10 的理由不是统计学，是**这台机器一天做不出
/// 几十次隔离**：低于这个量时任何比率都会被一次误判翻掉，此时唯一诚实的输出是"样本不足"。
pub const MIN_DENOMINATOR: usize = 10;

/// 一个带分母的读数。`name` 是给人看的中文指标名，写成运行时拼接就会长出第二个同名不同义
/// 的指标 —— 所以它是 `&'static str`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub name: &'static str,
    /// 分子（成功侧 / 被撤销侧 / 已处置侧，含义写在构造处的注释里，不允许跨指标复用）。
    pub num: usize,
    pub den: usize,
    pub min_den: usize,
}

impl Reading {
    pub fn new(name: &'static str, num: usize, den: usize) -> Self {
        Self {
            name,
            num,
            den,
            min_den: MIN_DENOMINATOR,
        }
    }

    /// 千分制。**分母为 0 ⇒ 0**：见模块头的纪律 2。上限截到 1000，因为分子永远不该超过
    /// 分母；真超了说明口径写错了，宁可截了让报表里出现一个可疑的 1000，也不要 1500‰。
    pub fn permille(&self) -> u32 {
        if self.den == 0 {
            return 0;
        }
        (self.num as u64 * 1000 / self.den as u64).min(1000) as u32
    }

    pub fn conclusive(&self) -> bool {
        self.den >= self.min_den
    }

    /// 人类可读的一行，带分子/分母/限定。
    pub fn line(&self) -> String {
        let head = format!(
            "{}：{}/{} = {}‰",
            self.name,
            self.num,
            self.den,
            self.permille()
        );
        if self.den == 0 {
            format!("{head}（分母 0 ⇒ 一例都没测到，不作结论）")
        } else if !self.conclusive() {
            format!(
                "{head}（分母 {} < 门 {} ⇒ 样本不足，不作结论）",
                self.den, self.min_den
            )
        } else {
            head
        }
    }

    pub(crate) fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("name", JsonValue::str(self.name)),
            ("num", JsonValue::int(self.num as i64)),
            ("den", JsonValue::int(self.den as i64)),
            ("permille", JsonValue::int(self.permille() as i64)),
            ("min_den", JsonValue::int(self.min_den as i64)),
            ("conclusive", JsonValue::Bool(self.conclusive())),
        ])
    }
}

/// 判决→隔离的时延分布。**取中位数而不是均值**：一次"人不在电脑前"的长尾会把均值拉到
/// 没有意义，而运维想知道的是"典型情况下多久落地"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latency {
    /// 配对成功的主体数（既有判决行又有隔离行）。
    pub matched: usize,
    /// 有判决但没有隔离的主体数 —— 这个数本身就是一条结论："看到了，但没动手"。
    pub unmatched: usize,
    pub median_ms: i64,
    pub max_ms: i64,
}

impl Latency {
    pub fn line(&self) -> String {
        if self.matched == 0 {
            return format!(
                "判决→隔离时延：0 对可配（{} 个判决主体无一落地 ⇒ 未测，不作结论）",
                self.unmatched
            );
        }
        format!(
            "判决→隔离时延：中位 {}ms / 最大 {}ms（{} 对，另有 {} 个主体判决后没有隔离行）",
            self.median_ms, self.max_ms, self.matched, self.unmatched
        )
    }

    fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("matched", JsonValue::int(self.matched as i64)),
            ("unmatched", JsonValue::int(self.unmatched as i64)),
            ("median_ms", JsonValue::int(self.median_ms)),
            ("max_ms", JsonValue::int(self.max_ms)),
        ])
    }
}

/// 还原后复扫的**四态计数**。为什么不合成一个"没复扫"就完事：
/// `skipped`（人要求不扫）、`unreadable`（还原成功了但复扫读不到那份内容）与
/// `missing_key`（这条能力上线前写的行，压根没有 state 键）在"为什么这件内容没被看过"
/// 上是三种不同的原因 —— 把第二种混进第一种，等于把一次真故障记账成一次习惯。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rescan {
    pub ok: usize,
    pub skipped: usize,
    pub unreadable: usize,
    pub missing_key: usize,
}

impl Rescan {
    pub fn line(&self) -> String {
        format!(
            "还原后复扫四态：看成 {}/{}，显式不扫 {}，读不出来 {}，旧行缺 state 键 {}",
            self.ok,
            self.ok + self.skipped + self.unreadable + self.missing_key,
            self.skipped,
            self.unreadable,
            self.missing_key
        )
    }

    fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::int(self.ok as i64)),
            ("skipped", JsonValue::int(self.skipped as i64)),
            ("unreadable", JsonValue::int(self.unreadable as i64)),
            ("missing_key", JsonValue::int(self.missing_key as i64)),
        ])
    }
}

/// 归因边（§8.4 **G12**）的四态计数：一条判决行有没有指回"源于哪条预警"。
///
/// 为什么不压成一个"覆盖率"就完事（与 [`Rescan`] 的四态同一条理由）：
/// * `hit` —— 台账里有一条开放假设的资产与这个文件对得上（判据在 `r6-intel::observe`，
///   与误报候选**共用同一份**）。`ambiguous` 是其中"对得上的一条不止一个"的那些：
///   写侧故意保留歧义（handle 取台账原序第一条 + `hyp_n` 记条数），这里也如实数出来。
/// * `none` —— 台账在场、按资产对过了、没有任何开放假设对得上。这是真的"与预警无关"。
/// * `unavailable` —— **台账读不出**。这一类必须单独看得见：把它算进 `none`，
///   覆盖率会在台账坏掉的时候反而变好，而那正是最坏的读数形状（仪器坏了 ⇒ 指标升）。
/// * `absent` —— 这一行**没有** `hyp` 键：加这条边之前的历史行。它既不进分子也不进分母，
///   但必须报出来 —— 不报的话，"覆盖率突然掉了"会被读成"检测能力掉了"，其实掉的是记账口径。
///
/// 覆盖率的分母是 `hit + none`（= 真的做了归因的那些行），不是全部判决行：
/// 算不出的那些行没有资格进入那个比率（模块头纪律 2/3）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub hit: usize,
    pub ambiguous: usize,
    pub none: usize,
    pub unavailable: usize,
    pub absent: usize,
}

impl Attribution {
    /// 做了归因的行数（分母）。
    pub fn attempted(&self) -> usize {
        self.hit + self.none
    }

    pub fn line(&self) -> String {
        format!(
            "判决行归因四态：指回预警 {}/{}，与预警无关 {}，台账读不出 {}，这条边还不存在的行 {}；\
             其中对得上不止一条假设的 {} 件（没消歧）",
            self.hit,
            self.attempted(),
            self.none,
            self.unavailable,
            self.absent,
            self.ambiguous
        )
    }

    fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("hit", JsonValue::int(self.hit as i64)),
            ("ambiguous", JsonValue::int(self.ambiguous as i64)),
            ("none", JsonValue::int(self.none as i64)),
            ("unavailable", JsonValue::int(self.unavailable as i64)),
            ("absent", JsonValue::int(self.absent as i64)),
        ])
    }
}

/// 迟到云结论对已落地判决的补正（§3.3 语义④ / §8.4 G5）。
///
/// 时延的配对**不靠主体匹配**，靠补正行自己写的 `prior_seq`：那根抓手本来就是为了
/// "补正哪一行"而存在的，用它配对等于把生产侧的承诺也一起量了。不合格分两类记：
/// * `bad_grip` —— 抓手本身坏了：`prior_seq` 缺失/不是整数/账上没有这一行/
///   那一行不是判决类行/那一行讲的是**另一件内容**。这些情况下时延算不出来，
///   所以它们**不进** `paired`，也就不会把中位数拉偏。
/// * `tier_disagree` —— 抓手形式上对，但补正行自称的 `from` 与那一行的 `tier` 不是同一档。
///   这一类最阴：数字算得出来、看着也合理，只是它量的是两件对不上的事。
///
/// 一条补正链里（补正指向另一条补正）每一跳各算一次时延，**不是**从首次判决累计；
/// 要累计就顺着 `prior_seq` 走账本。口径写在这儿而不是藏进名字里。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retro {
    pub rows: usize,
    pub paired: usize,
    pub median_ms: i64,
    pub max_ms: i64,
    pub bad_grip: usize,
    pub tier_disagree: usize,
}

impl Retro {
    pub fn line(&self) -> String {
        if self.rows == 0 {
            return "回溯补正：0 笔（这台机器上还没有迟到云结论抬动过判决）".to_string();
        }
        format!(
            "回溯补正：{} 笔，其中 {} 笔配上了它声称补正的那一行（时延中位 {}ms / 最大 {}ms，\
             每跳各算一次）；抓手不合格 {} 笔，档位与所指向行不一致 {} 笔",
            self.rows, self.paired, self.median_ms, self.max_ms, self.bad_grip, self.tier_disagree
        )
    }

    fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("rows", JsonValue::int(self.rows as i64)),
            ("paired", JsonValue::int(self.paired as i64)),
            ("median_ms", JsonValue::int(self.median_ms)),
            ("max_ms", JsonValue::int(self.max_ms)),
            ("bad_grip", JsonValue::int(self.bad_grip as i64)),
            ("tier_disagree", JsonValue::int(self.tier_disagree as i64)),
        ])
    }
}

/// 常驻回路（`guard`）的**会话边界**读数（§8.4 G6 的账本半段；M8-13）。
///
/// 状态文件是采样窗口（可被改写、只留 64 轮），账本才是跨会话的那一份。两行一次会话：
/// `phase=start` 与 `phase=stop`，收尾行用 `start_seq` 指回启动行 —— 配对靠写侧承诺的抓手，
/// 不靠时间倒推（`ts_ms` 会被 `--now` 摆布，`seq` 不会）。
///
/// 三条口径边界，都是"不猜"：
/// * **未收尾的会话没有结束时刻**。最后一次启动如果没收尾，它可能正在跑；更早的未收尾
///   只能算"非正常结束"。两者都不进覆盖率分子 —— 拿启动时刻当结束时刻会把覆盖率做大。
/// * **空档只在上一代有收尾行时才可测**。没有收尾行的上一代死在哪一刻，账本里没有这个
///   事实，所以那一段进 `unknown_gaps`，不进中位数。
/// * **覆盖率是时间比**，分母 = 第一次启动到最后一次收尾的跨度（只含已收尾时段）。
///   跨度 < [`MIN_GUARD_SPAN_MS`] 时明说样本不足：几秒钟的跨度里覆盖率由 tick 间隔支配，
///   把它当结论没有意义。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardSessions {
    /// `phase=start` 的行数。
    pub starts: usize,
    /// 配上了收尾行的启动数（唯一进覆盖率分子的那些）。
    pub closed: usize,
    /// 未收尾的**最后一次**启动数。它可能正在跑 —— 所以不叫"非正常"。
    pub open_last: usize,
    /// 更早的、没有收尾行的启动数：那些会话在账上明确地"没有干净结束"。
    pub unclean: usize,
    /// 收尾行抓不住启动行（缺 `start_seq`、指向不存在的行、指向另一主体、重复收尾）。
    pub bad_stop: usize,
    /// 已收尾会话的时长之和。
    pub covered_ms: i64,
    /// 第一次启动到最后一次收尾的跨度（下限 0）。
    pub span_ms: i64,
    /// 可测空档的个数（上一代有收尾行）。
    pub gaps: usize,
    /// 算不出的空档个数（上一代没有收尾行）：它们不进中位数。
    pub unknown_gaps: usize,
    pub gap_median_ms: i64,
    pub gap_max_ms: i64,
}

/// 覆盖率的时间门。取 60s 的理由与 [`MIN_DENOMINATOR`] 同族：低于一分钟的跨度里，
/// 覆盖率几乎完全由 tick 间隔与会话时长决定，读它只会得到一个像结论的数。
pub const MIN_GUARD_SPAN_MS: i64 = 60_000;

impl GuardSessions {
    pub fn coverage_permille(&self) -> u32 {
        if self.span_ms <= 0 {
            return 0;
        }
        ((self.covered_ms.max(0) as u64 * 1000 / self.span_ms as u64).min(1000)) as u32
    }

    pub fn conclusive(&self) -> bool {
        self.span_ms >= MIN_GUARD_SPAN_MS
    }

    pub fn line(&self) -> String {
        if self.starts == 0 {
            return format!(
                "常驻会话边界：0 次启动（账上还没有 guard-session 行 ⇒ 跨会话覆盖率与被致盲间隔未测；\
                 收尾行抓手不合格 {} 笔）",
                self.bad_stop
            );
        }
        let mut out = format!(
            "常驻会话边界：{} 次启动、{} 次已收尾；未收尾 {}（最后一次可能正在跑），更早的未收尾 {}；\
             收尾行抓手不合格 {}",
            self.starts, self.closed, self.open_last, self.unclean, self.bad_stop
        );
        if self.gaps + self.unknown_gaps > 0 {
            out.push_str(&format!(
                "；可测空档 {} 个（中位 {}ms / 最大 {}ms），因上一代没有收尾行而算不出的空档 {} 个",
                self.gaps, self.gap_median_ms, self.gap_max_ms, self.unknown_gaps
            ));
        }
        if self.span_ms > 0 {
            out.push_str(&format!(
                "；覆盖率（已收尾时段/跨度）{}/{}ms = {}‰{}",
                self.covered_ms,
                self.span_ms,
                self.coverage_permille(),
                if self.conclusive() {
                    ""
                } else {
                    "（跨度 <60s ⇒ 样本不足，不作结论）"
                }
            ));
        }
        out
    }

    fn json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("starts", JsonValue::int(self.starts as i64)),
            ("closed", JsonValue::int(self.closed as i64)),
            ("open_last", JsonValue::int(self.open_last as i64)),
            ("unclean", JsonValue::int(self.unclean as i64)),
            ("bad_stop", JsonValue::int(self.bad_stop as i64)),
            ("covered_ms", JsonValue::int(self.covered_ms)),
            ("span_ms", JsonValue::int(self.span_ms)),
            ("gaps", JsonValue::int(self.gaps as i64)),
            ("unknown_gaps", JsonValue::int(self.unknown_gaps as i64)),
            ("gap_median_ms", JsonValue::int(self.gap_median_ms)),
            ("gap_max_ms", JsonValue::int(self.gap_max_ms)),
            (
                "coverage_permille",
                JsonValue::int(self.coverage_permille() as i64),
            ),
            ("conclusive", JsonValue::Bool(self.conclusive())),
        ])
    }
}

/// 从会话边界行算出 [`GuardSessions`]。
///
/// 同一本账只允许一个写者（`Quarantine` 的 vault 锁），所以不同 `device`（guard/svc）
/// 的会话在时间上不会重叠；把它们的跨度合起来算覆盖率不会把分子做到分母之外。
/// 空档仍然**按 device 分别配对**：两个回路各自的重启间隔是两件事，而每次会话的主键
/// 是它自己的 id（不是回路名），拿主键分组会让"两次会话之间"永远不存在。
fn guard_sessions(entries: &[Sealed]) -> GuardSessions {
    let mut out = GuardSessions::default();
    // seq -> (ts, subject)
    let mut start_by_seq: BTreeMap<u64, (i64, &str)> = BTreeMap::new();
    // **按 device 分组**，不按主键：每次会话的主键是它自己的 id（由 device/pid/启动时刻推出），
    // 按主键分组会让每次会话各成一组，"两次会话之间"就永远不存在。device 才是"哪一个
    // 常驻回路"—— 空档是同一个回路两次重启之间的距离。
    let mut starts_by_device: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    let mut stop_rows: Vec<&Sealed> = Vec::new();

    for s in entries {
        if s.entry.action != Action::GuardSession {
            continue;
        }
        match detail_str(&s.entry.detail, "phase") {
            Some("start") => {
                start_by_seq.insert(s.seq, (s.entry.ts_ms, s.entry.subject.as_str()));
                starts_by_device
                    .entry(detail_str(&s.entry.detail, "device").unwrap_or(""))
                    .or_default()
                    .push(s.seq);
            }
            Some("stop") => stop_rows.push(s),
            // 既不是 start 也不是 stop：这条边界行读不懂。数出来，不猜。
            _ => out.bad_stop += 1,
        }
    }
    out.starts = start_by_seq.len();

    // 收尾行 -> 启动行。每一条都单独判一次，重复收尾从第二笔起算坏抓手。
    let mut stop_of: BTreeMap<u64, i64> = BTreeMap::new();
    for s in &stop_rows {
        let Some(target) = s
            .entry
            .detail
            .get("start_seq")
            .and_then(|j| j.as_i64().ok())
            .filter(|n| *n >= 0)
        else {
            out.bad_stop += 1;
            continue;
        };
        let target = target as u64;
        let Some(&(start_ts, start_subject)) = start_by_seq.get(&target) else {
            out.bad_stop += 1;
            continue;
        };
        if start_subject != s.entry.subject {
            out.bad_stop += 1;
            continue;
        }
        if stop_of.contains_key(&target) {
            out.bad_stop += 1;
            continue;
        }
        stop_of.insert(target, s.entry.ts_ms);
        out.closed += 1;
        out.covered_ms += (s.entry.ts_ms - start_ts).max(0);
    }

    // 覆盖率的跨度：第一次启动 -> 最后一次收尾（只含已收尾的会话）。
    let first_start = start_by_seq.values().map(|(t, _)| *t).min();
    let last_stop = stop_of.values().copied().max();
    out.span_ms = match (first_start, last_stop) {
        (Some(a), Some(b)) => (b - a).max(0),
        _ => 0,
    };

    // 未收尾：每个 device 的最后一次启动单独算（可能正在跑），更早的未收尾 = 明确没有干净结束。
    let mut gaps: Vec<i64> = Vec::new();
    for seqs in starts_by_device.values() {
        for (i, seq) in seqs.iter().enumerate() {
            let is_last = i + 1 == seqs.len();
            if !stop_of.contains_key(seq) {
                if is_last {
                    out.open_last += 1;
                } else {
                    out.unclean += 1;
                }
            }
            if i == 0 {
                continue;
            }
            let prev = seqs[i - 1];
            let cur_ts = start_by_seq[seq].0;
            match stop_of.get(&prev) {
                Some(stop_ts) => gaps.push((cur_ts - *stop_ts).max(0)),
                None => out.unknown_gaps += 1,
            }
        }
    }
    gaps.sort_unstable();
    out.gaps = gaps.len();
    if !gaps.is_empty() {
        // 与判决→隔离时延同一个百分位口径（最近秩，偶数取中间偏右）
        out.gap_median_ms = gaps[gaps.len() / 2];
        out.gap_max_ms = *gaps.last().unwrap_or(&0);
    }
    out
}

/// 一次全量聚合的结果。**这里没有的指标就是没测**，不要靠"看起来没打印"去理解它。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metrics {
    pub rows: usize,
    /// 账本里出现过的不同主键数（按主体口径的分母上限）。
    pub subjects: usize,
    pub readings: Vec<Reading>,
    pub latency: Latency,
    pub rescan: Rescan,
    /// 常驻回路的会话边界（§8.4 G6 账本半段）：覆盖率、空档、未收尾会话。
    pub guard: GuardSessions,
    /// 迟到云结论的补正（§3.3 语义④）。`rows == 0` 与"这一腿不存在"在两轨未接的部署里等价。
    pub retro: Retro,
    /// 归因边（§8.4 G12）的四态：判决行有多少真的指回了预警假设。
    pub attribution: Attribution,
    /// **缺抓手的固证行数**（`detail.image_sha` 缺失或不是 64 位十六进制）。
    /// 这不是一个比率，所以它不进 `readings`；它说的是"判决后固证率"这个分母里
    /// 有多少行**根本没资格被配对**。M8-8 之前写的旧行全在这里 —— 那个数难看是对的，
    /// 它说的就是"历史上那些包，今天没法从账本指回是哪件内容"。
    pub capture_no_handle: usize,
    /// 固证行总数（缺抓手与否都要数出来：只报缺的那个会把"从来没固证过"掩盖成"都配上了"）。
    pub captures: usize,
    /// 现在算不出来的指标，每项一句为什么。
    pub not_measured: Vec<(&'static str, &'static str)>,
}

impl Metrics {
    pub fn conclusive_count(&self) -> usize {
        self.readings.iter().filter(|r| r.conclusive()).count()
    }

    /// 人话版多行输出（`ring6cli ledger metrics`）。
    pub fn text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "账本 {} 行 / {} 个主体；可结论读数 {}/{}\n",
            self.rows,
            self.subjects,
            self.conclusive_count(),
            self.readings.len()
        ));
        for r in &self.readings {
            out.push_str(&format!("  {}\n", r.line()));
        }
        out.push_str(&format!("  {}\n", self.latency.line()));
        out.push_str(&format!("  {}\n", self.rescan.line()));
        out.push_str(&format!("  {}\n", self.retro.line()));
        out.push_str(&format!("  {}\n", self.attribution.line()));
        out.push_str(&format!("  {}\n", self.guard.line()));
        out.push_str(&format!(
            "  固证行 {} 笔，其中 {} 笔没有 image_sha 抓手（这些行没法与判决配对）\n",
            self.captures, self.capture_no_handle
        ));
        if self.not_measured.is_empty() {
            out.push_str("  未测量：无\n");
        } else {
            out.push_str("  未测量（不是 0，是这条腿根本不存在）：\n");
            for (name, why) in &self.not_measured {
                out.push_str(&format!("    - {name}：{why}\n"));
            }
        }
        out
    }

    /// 机器可读单行。场景脚本断言这一行的**字段**，不靠 `text()` 的措辞。
    pub fn machine(&self) -> String {
        JsonValue::obj(vec![
            ("rows", JsonValue::int(self.rows as i64)),
            ("subjects", JsonValue::int(self.subjects as i64)),
            (
                "readings",
                JsonValue::Array(self.readings.iter().map(|r| r.json()).collect()),
            ),
            ("latency", self.latency.json()),
            ("rescan", self.rescan.json()),
            ("retro", self.retro.json()),
            ("attribution", self.attribution.json()),
            ("guard", self.guard.json()),
            ("captures", JsonValue::int(self.captures as i64)),
            (
                "capture_no_handle",
                JsonValue::int(self.capture_no_handle as i64),
            ),
            (
                "not_measured",
                JsonValue::Array(
                    self.not_measured
                        .iter()
                        .map(|(n, w)| {
                            JsonValue::obj(vec![
                                ("name", JsonValue::str(*n)),
                                ("why", JsonValue::str(*w)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
        .render()
    }

    /// 按名字取读数（脚本与测试都要用名字而不是下标 —— 下标会随指标增删漂移）。
    pub fn reading(&self, name: &str) -> Option<&Reading> {
        self.readings.iter().find(|r| r.name == name)
    }
}

fn detail_str<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|j| j.as_str().ok())
}

/// 从一本账算出全部读数。**纯函数，只依赖 [`Ledger`]**。
pub fn measure(ledger: &Ledger) -> Metrics {
    let entries = ledger.entries();

    // 逐类计数一次扫完：加一个动作变体不该要求改三处计数器。
    let mut quarantine = 0usize;
    let mut restore_batch = 0usize;
    let mut restore_any = 0usize;
    let mut suspend = 0usize;
    let mut resume = 0usize;
    let mut block = 0usize;
    let mut unblock = 0usize;
    let mut terminate = 0usize;
    let mut terminate_ok = 0usize;
    let mut rescan_ok = 0usize;
    let mut rescan_skipped = 0usize;
    let mut rescan_unreadable = 0usize;
    let mut rescan_unknown = 0usize;
    let mut fail_quarantine = 0usize;
    let mut fail_rollback = 0usize;
    let mut detections: BTreeMap<String, i64> = BTreeMap::new();
    let mut first_quarantine: BTreeMap<String, i64> = BTreeMap::new();
    let mut subjects: BTreeSet<String> = BTreeSet::new();
    // 固证行留下的**镜像内容哈希**集合（与判决行主键同源，所以能和 detections 配对）。
    let mut capture_shas: BTreeSet<String> = BTreeSet::new();
    let mut captures = 0usize;
    let mut capture_no_handle = 0usize;
    // 归因边（G12）的四态。判决行是**唯一**带 `hyp` 的那一类行 —— 隔离行故意不重复写：
    // 同一个归因事实写进两行，两处就会漂（与"没有第二份 join"、"没有第二份 TTL"同一条纪律）。
    // 所以"隔离行能不能指回预警"这句话要由**主键配对**去量，不由另一份 footprint。
    let mut att = Attribution {
        hit: 0,
        ambiguous: 0,
        none: 0,
        unavailable: 0,
        absent: 0,
    };

    for sealed in entries {
        let e = &sealed.entry;
        subjects.insert(e.subject.clone());
        match e.action {
            Action::Quarantine => {
                quarantine += 1;
                // 取**最早**那一次：重复隔离不改变"多久开始动手"。
                first_quarantine
                    .entry(e.subject.clone())
                    .and_modify(|t| *t = (*t).min(e.ts_ms))
                    .or_insert(e.ts_ms);
            }
            Action::Restore => {
                restore_any += 1;
                // 旧账本行没有 `via`（这个键是 M8-3 才加的）。缺键**不许**默认算成某一边：
                // 那等于凭空造分子。所以缺键的还原行不参与批量回滚成功率，只参与撤销占比。
                if detail_str(&e.detail, "via") == Some("rollback") {
                    restore_batch += 1;
                }
            }
            Action::RestoreRescan => {
                // 只按 `state` 分类，**不看档位**：这条要量的是"放回去的东西有没有被再看一眼"，
                // 而不是"它现在危不危险"。后者是内容级问题，账上另有一行判决会说。
                match detail_str(&e.detail, "state") {
                    Some("ok") => rescan_ok += 1,
                    // skipped（显式 --no-rescan）与 unreadable（还原成功但复扫读不到）
                    // 都算"这一眼没看成"，但原因分开计数 —— 把后者混进前者就掩盖了
                    // "还原把文件放到了一个读不了的位置"这种真故障。
                    Some("skipped") => rescan_skipped += 1,
                    Some("unreadable") => rescan_unreadable += 1,
                    // 缺键：旧行没有 state（这个键随复扫一起加）。缺键不进任何分子。
                    _ => rescan_unknown += 1,
                }
            }
            Action::ProcessSuspend => suspend += 1,
            Action::ProcessResume => resume += 1,
            Action::NetworkBlock => block += 1,
            Action::NetworkUnblock => unblock += 1,
            Action::ProcessTerminate => {
                terminate += 1;
                if matches!(e.detail.get("ok"), Some(JsonValue::Bool(true))) {
                    terminate_ok += 1;
                }
            }
            Action::ActionFailed => {
                // 失败行按 `attempted` 归到它想成功的那一类；归不到任何一类的（例如
                // stage=prompt 那种）留在账本里但不进这些比率 —— 分母口径必须窄。
                match detail_str(&e.detail, "attempted") {
                    Some("quarantine") => fail_quarantine += 1,
                    Some("rollback") => fail_rollback += 1,
                    _ => {}
                }
            }
            Action::Detection => {
                // 同一主体可能被判多次（on-access 每开一次判一次），取最早那条：
                // 时延要量的是"从第一次看到动手"。
                detections
                    .entry(e.subject.clone())
                    .and_modify(|t| *t = (*t).min(e.ts_ms))
                    .or_insert(e.ts_ms);
                // 归因四态（G12）。非法 handle 已经在 `Hyp::of` 里落进 unavailable ——
                // 一个指不回台账行的 handle 与"台账打不开"是同一件事：这条边没连上。
                match Hyp::of(&e.detail) {
                    Some(h) if h.is_hit() => {
                        att.hit += 1;
                        if h.n > 1 {
                            att.ambiguous += 1;
                        }
                    }
                    Some(h) if h.is_none_state() => att.none += 1,
                    Some(_) => att.unavailable += 1,
                    None => att.absent += 1,
                }
            }
            Action::IncidentCapture => {
                captures += 1;
                // 抓手在 detail 里（`image_sha` = 那份镜像的**内容哈希**，与判决行主键同源）。
                // 空串/缺键的不收：收了就等于把"没留下抓手"算成"留下了"。
                if let Some(h) = detail_str(&e.detail, "image_sha") {
                    if crate::is_hex64(h) {
                        // **归一成小写**再入集合：SHA-256 的十六进制写法大小写都合法，
                        // 而两侧写法不同就永远配不上 —— 那时分子静默变 0，读数看着完全正常。
                        // 同一类事故在 M8-1 撞过一次（规则名由镜像**字符串**哈希而来，
                        // 而 Windows 路径大小写不敏感）。
                        capture_shas.insert(h.to_ascii_lowercase());
                    } else {
                        capture_no_handle += 1;
                    }
                } else {
                    capture_no_handle += 1;
                }
            }
            _ => {}
        }
    }

    // 时延只对两侧都有行的主体求差；未配对的单独计数（那才是"判决了但没动手"）。
    let mut deltas: Vec<i64> = detections
        .iter()
        .filter_map(|(subject, det_ts)| {
            first_quarantine.get(subject).map(|q| (*q - *det_ts).max(0))
        })
        .collect();
    deltas.sort_unstable();
    let latency = if deltas.is_empty() {
        Latency {
            matched: 0,
            unmatched: detections.len(),
            median_ms: 0,
            max_ms: 0,
        }
    } else {
        Latency {
            matched: deltas.len(),
            unmatched: detections.len() - deltas.len(),
            // 偶数取中间偏右那个（最近秩）：本仓库的百分位口径就是这个（r6-eval::separation），
            // 两处不一致就会得出两个"中位数"。
            median_ms: deltas[deltas.len() / 2],
            max_ms: *deltas.last().unwrap_or(&0),
        }
    };

    // 补正行的时延按它自己写的 `prior_seq` 配对，**不按主体**（理由见 `Retro` 的注释）。
    let mut by_seq = BTreeMap::new();
    for s in entries {
        by_seq.insert(s.seq, s);
    }
    let mut retro_rows = 0usize;
    let mut retro_paired = 0usize;
    let mut retro_bad = 0usize;
    let mut retro_disagree = 0usize;
    let mut retro_deltas: Vec<i64> = Vec::new();
    for s in entries {
        if s.entry.action != Action::RetroCorrection {
            continue;
        }
        retro_rows += 1;
        let grip = s
            .entry
            .detail
            .get("prior_seq")
            .and_then(|j| j.as_i64().ok())
            // 账本行号从 **0** 开始（`Ledger::append` 用 `sealed.len()`），所以 0 是合法抓手。
            // 这里曾经写成 `> 0`：它不报错，只是把"补正了第一行判决"那一类**安静地**算成不合格。
            .filter(|n| *n >= 0)
            .map(|n| n as u64);
        let Some(pseq) = grip else {
            retro_bad += 1;
            continue;
        };
        let Some(p) = by_seq.get(&pseq) else {
            retro_bad += 1;
            continue;
        };
        // 抓手必须指向一条**判决类**行，而且讲的是**同一件内容** —— 指向别的主体等于
        // 把 A 的迟到结论记成补正了 B，那种行在账上读起来完全正常。
        if !matches!(p.entry.action, Action::Detection | Action::RetroCorrection)
            || p.entry.subject != s.entry.subject
        {
            retro_bad += 1;
            continue;
        }
        retro_paired += 1;
        // 自述的 `from` 与被指向那一行的 `tier` 必须同档。不一致时**仍然配对**：
        // 时延是真的，坏的是那一行的自述，所以它单独计数而不是被算进 bad。
        if detail_str(&s.entry.detail, "from") != detail_str(&p.entry.detail, "tier") {
            retro_disagree += 1;
        }
        retro_deltas.push((s.entry.ts_ms - p.entry.ts_ms).max(0));
    }
    retro_deltas.sort_unstable();
    let retro = Retro {
        rows: retro_rows,
        paired: retro_paired,
        // 与上面判决→隔离时延同一个百分位口径（最近秩，偶数取中间偏右）
        median_ms: if retro_deltas.is_empty() {
            0
        } else {
            retro_deltas[retro_deltas.len() / 2]
        },
        max_ms: *retro_deltas.last().unwrap_or(&0),
        bad_grip: retro_bad,
        tier_disagree: retro_disagree,
    };

    // 撤销侧 = 还原 + 解冻 + 解除阻断；动作侧 = 隔离 + 挂起 + 阻断。
    let revoke = restore_any + resume + unblock;
    let acted = quarantine + suspend + block;

    let readings = vec![
        Reading::new("隔离成功率", quarantine, quarantine + fail_quarantine),
        Reading::new("终止成功率", terminate_ok, terminate),
        Reading::new(
            "批量回滚成功率",
            restore_batch,
            restore_batch + fail_rollback,
        ),
        // 分母**含**撤销行本身，读作"所有动过手的事件里有多大比例后来被撤回"。分母不含的话，
        // 撤回越多这个数越离谱，而它要量的恰恰是那个上升。
        Reading::new("被撤销动作占比", revoke, acted + revoke),
        // 分母同"判决后固证率"：两个生产者的判决行都算。M8-5 之前它近乎恒等于 1000‰ ——
        // 因为分母只包含"已经决定动手"的那些判决。现在它把**云腿没确证的低档落地判决**
        // 也算进来了，于是这个数第一次带上"看到了、但按规矩不该动手"的成分。
        // 读它必须与下面那行`回溯补正`一起读：低档判决里有一部分是在等云，
        // 那些后来被抬上去的，就是补正行。
        Reading::new("判决后隔离率", latency.matched, detections.len()),
        // R/R′ 闭环那一截：放回去的内容有多少被再看了一眼。
        // 分母是**全部还原行**（含这条能力上线之前的历史），所以这个数在旧账本上必然难听 ——
        // 那正是它的用途：它说"这台机器上有 N 件内容被放回去而没人看过"，
        // 而不是"我们的新代码覆盖率很高"。分子只认 state=ok，
        // skipped/unreadable/缺键都不许混进分子（缺键进分子就是拿"没记"当"做了"）。
        Reading::new("还原后复扫覆盖率", rescan_ok, restore_any),
        // G8 补上的抓手让这句话终于能算：被判过的内容里，有多大比例**留下过固证包**
        // （按镜像内容哈希配对，与判决行主键同源）。分母是判决主体数，不是判决条数 ——
        // 同一件被判十次只该问一次"有没有为它留过证据"。
        // **口径边界必须一起读**：分母只数 `Action::Detection` 行，而这类行有**两个生产者、
        // 写它的条件不同** —— on-access/svc 在决定动手那一刻写；`act`/`guard` 只在
        // **云腿这一轮没确证**时写一条"可被迟到结论补正的落地判决"（M8-5，§3.3 语义④）。
        // 所以它说的是"落了地、且在账上留了名的判决里有多少留下过固证包"，不是"这台机器
        // 上所有见过的内容"（一次性 `scan` 的判决仍然只在屏幕上）。
        // 混这两个生产者是**故意的**：只数 on-access 的话分母里每一条本来就都动了手，
        // 那个数会便宜地绿；把低档落地判决算进来之后它才真的会难听。
        // 两侧都归一小写：写法不同配不上时，这个数会**安静地**变成 0。
        Reading::new(
            "判决后固证率",
            detections
                .keys()
                .filter(|k| capture_shas.contains(&k.to_ascii_lowercase()))
                .count(),
            detections.len(),
        ),
        // 归因覆盖率（§8.4 **G12**）：做了归因的判决行里，有多大比例指回了一条开放预警假设。
        // 分母是 `hit + none`（**真的对过台账**的那些行），不含 `unavailable`（台账读不出，
        // 没资格被问"有没有指回"）也不含 `absent`（这条边上线之前的历史行）。
        // 这两个桶各自在 `attribution` 里数着，所以这个数掉下来时原因看得见。
        // 它说的是"这条边连着多少"，**不是**"预警引起了多少检出" —— 判据是文件路径落在
        // 某条假设的资产射程内（`r6-intel::observe::matches_asset`），不是因果。
        Reading::new("判决行归因覆盖率", att.hit, att.attempted()),
    ];

    Metrics {
        rows: entries.len(),
        subjects: subjects.len(),
        readings,
        latency,
        retro,
        attribution: att,
        guard: guard_sessions(entries),
        rescan: Rescan {
            ok: rescan_ok,
            skipped: rescan_skipped,
            unreadable: rescan_unreadable,
            missing_key: rescan_unknown,
        },
        captures,
        capture_no_handle,
        not_measured: vec![
            (
                "自防护健康度 / 被致盲时长中位数（只剩驱动侧那半段）",
                "用户态的两层都在场：采样窗口由 M8-11 交（`ring6cli alive` 六态，读状态文件，\
                 账本之外）；跨会话的覆盖率与被致盲间隔由 M8-13 交（`guard-session` 边界行进账，\
                 见本报表的「常驻会话边界」那一行 —— 未收尾的会话不算进分子，上一代没有收尾行的\
                 空档单列成【算不出】，不猜结束时刻）。仍算不出来的只有驱动侧：Ob 回调命中/\
                 端口 DACL 拒绝次数在账本里没有来源；§8.4 G3",
            ),
            (
                "证据可用率（包还在不在、还能不能复核）",
                "抓手这一半已由 M8-8 补上（IncidentCapture 带 image_sha，判决↔固证能按内容哈希配对，\
                 读出来就是「判决后固证率」）。剩下这一半不在账本里：账本只能证明「当时写过这份包」，\
                 证明不了「这个文件现在还在盘上且逐字节还是那个哈希」。要量它得做文件系统侧核对\
                 （`ledger check-objects` 对隔离对象干的就是这件事，取证包还没有那一条），§8.4 G8",
            ),
            (
                "执行前拦截率（R→P）",
                "分母应是驱动报上来的 IRP_MJ_CREATE 总数，账本只记我们**决定动手**的那些；§8.4 G1（驱动侧只有一个 create 钩子）",
            ),
            (
                "预警假设的因果自动关闭",
                "G12 交付的是**射程内归因**（判决行的路径落在某条开放假设的资产上，判据与误报候选同一份），\
                 不是因果：账本里没有\"这次检出是由那条预警引起的\"那个机制（规则不带 ATT&CK 号，\
                 台账也不参与判决的产生）。所以关闭仍然要人按下 `warn dismiss --false-positive`；\
                 §8.4 G12 剩下的那一半在因果边，不在覆盖率读数",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Entry, Ledger};
    use r6_types::json::JsonValue;

    const S1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const S2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const S3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn push(l: &mut Ledger, a: Action, ts: i64, subject: &str, detail: Vec<(&str, JsonValue)>) {
        l.append(Entry::new(
            a,
            ts,
            subject.to_string(),
            JsonValue::obj(detail),
        ))
        .expect("入账");
    }

    #[test]
    fn empty_ledger_yields_zero_ratios_and_no_crash() {
        let m = measure(&Ledger::new());
        assert_eq!(m.rows, 0);
        assert_eq!(m.subjects, 0);
        // 分母为 0 的每一条都是 0，而不是 1000。
        for r in &m.readings {
            assert_eq!(r.permille(), 0, "{} 分母 0 却给出非零比率", r.name);
            assert!(!r.conclusive());
        }
        assert_eq!(m.latency.matched, 0);
        assert_eq!(m.latency.unmatched, 0);
    }

    #[test]
    fn zero_denominator_is_zero_not_one_hundred() {
        let r = Reading::new("隔离成功率", 0, 0);
        assert_eq!(r.permille(), 0);
        assert!(r.line().contains("分母 0"));
        assert!(!r.line().contains("100%"));
    }

    #[test]
    fn small_denominator_is_reported_as_insufficient_not_as_a_verdict() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Quarantine,
            10,
            S1,
            vec![("original", JsonValue::str("a"))],
        );
        push(
            &mut l,
            Action::Quarantine,
            20,
            S2,
            vec![("original", JsonValue::str("b"))],
        );
        let m = measure(&l);
        let iso = m.reading("隔离成功率").expect("有这条读数");
        assert_eq!((iso.num, iso.den), (2, 2));
        assert_eq!(iso.permille(), 1000);
        assert!(!iso.conclusive(), "2 例不该被印成结论");
        assert!(iso.line().contains("样本不足"));
    }

    #[test]
    fn quarantine_failures_enter_the_denominator_only_via_attempted() {
        let mut l = Ledger::new();
        // 12 例成功隔离：过得了 MIN_DENOMINATOR，这样这条测试测的是**归集口径**而不是样本量
        // （样本量由 small_denominator_is_reported_as_insufficient 单独测）。
        for i in 0..12 {
            push(&mut l, Action::Quarantine, i, S1, vec![]);
        }
        push(
            &mut l,
            Action::ActionFailed,
            90,
            S2,
            vec![
                ("attempted", JsonValue::str("quarantine")),
                ("why", JsonValue::str("拒绝访问")),
            ],
        );
        // 这条与隔离无关（询问环节失败），不得混进隔离的分母。
        push(
            &mut l,
            Action::ActionFailed,
            91,
            S3,
            vec![
                ("stage", JsonValue::str("prompt")),
                ("error", JsonValue::str("弹窗失败")),
            ],
        );
        let m = measure(&l);
        let iso = m.reading("隔离成功率").expect("有这条读数");
        assert_eq!(
            (iso.num, iso.den),
            (12, 13),
            "分母只应包含 attempted=quarantine 的失败"
        );
        assert_eq!(iso.permille(), 923);
        assert!(iso.conclusive());
    }

    #[test]
    fn restore_rows_written_before_the_via_key_are_not_counted_as_rollbacks() {
        let mut l = Ledger::new();
        // 老行：没有 via。
        push(
            &mut l,
            Action::Restore,
            1,
            S1,
            vec![
                ("original", JsonValue::str("a")),
                ("forced", JsonValue::Bool(false)),
            ],
        );
        // 新行：批量回滚。
        push(
            &mut l,
            Action::Restore,
            2,
            S2,
            vec![("via", JsonValue::str("rollback"))],
        );
        let m = measure(&l);
        let rb = m.reading("批量回滚成功率").expect("有这条读数");
        assert_eq!((rb.num, rb.den), (1, 1), "缺 via 的旧行不得被当成批量回滚");
        let rev = m.reading("被撤销动作占比").expect("有这条读数");
        assert_eq!(rev.num, 2, "两条还原都算撤销");
    }

    #[test]
    fn revoked_share_counts_both_directions_in_its_denominator() {
        let mut l = Ledger::new();
        push(&mut l, Action::Quarantine, 1, S1, vec![]);
        push(&mut l, Action::Quarantine, 2, S2, vec![]);
        push(&mut l, Action::NetworkBlock, 3, S3, vec![]);
        push(&mut l, Action::NetworkUnblock, 4, S3, vec![]);
        push(&mut l, Action::Restore, 5, S1, vec![]);
        let m = measure(&l);
        let rev = m.reading("被撤销动作占比").expect("有这条读数");
        // 动作 3（隔离2+阻断1），撤销 2（还原1+解除1），分母 5。
        assert_eq!((rev.num, rev.den), (2, 5));
        assert_eq!(rev.permille(), 400);
    }

    #[test]
    fn latency_pairs_detection_with_the_earliest_quarantine_of_the_same_subject() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            1_000,
            S1,
            vec![("path", JsonValue::str("a"))],
        );
        push(&mut l, Action::Quarantine, 1_400, S1, vec![]);
        push(&mut l, Action::Quarantine, 1_200, S1, vec![]);
        // 只有判决没有处置的主体：计入 unmatched，也进"判决后隔离率"的分母。
        push(&mut l, Action::Detection, 2_000, S2, vec![]);
        let m = measure(&l);
        assert_eq!(m.latency.matched, 1);
        assert_eq!(m.latency.unmatched, 1);
        assert_eq!(m.latency.median_ms, 200, "取最早那次隔离：1200-1000");
        assert_eq!(m.latency.max_ms, 200);
        let rate = m.reading("判决后隔离率").expect("有这条读数");
        assert_eq!((rate.num, rate.den), (1, 2));
    }

    #[test]
    fn terminate_success_is_read_from_the_ok_flag_not_from_absence_of_failures() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::ProcessTerminate,
            1,
            S1,
            vec![("ok", JsonValue::Bool(true))],
        );
        push(
            &mut l,
            Action::ProcessTerminate,
            2,
            S1,
            vec![
                ("ok", JsonValue::Bool(false)),
                ("why", JsonValue::str("拒绝访问")),
            ],
        );
        let m = measure(&l);
        let t = m.reading("终止成功率").expect("有这条读数");
        assert_eq!((t.num, t.den), (1, 2));
        assert_eq!(t.permille(), 500);
    }

    #[test]
    fn unmeasurable_indicators_are_still_listed_with_a_reason() {
        let m = measure(&Ledger::new());
        assert!(!m.not_measured.is_empty());
        assert!(m
            .not_measured
            .iter()
            .any(|(name, _)| name.contains("执行前拦截率")));
        // 每条都指向一个报告里的缺口编号，否则"没测"会变成一句无法追查的托词。
        for (_, why) in &m.not_measured {
            assert!(why.contains("§8.4"), "{why}");
        }
        assert!(m.machine().contains("not_measured"));
    }

    /// 复扫的四种结局不许塌成一个"没复扫"。`unreadable`（还原成功但复扫读不到）
    /// 混进 `skipped`（人要求不扫）就是把一次真故障记成一次习惯。
    #[test]
    fn rescan_states_are_not_collapsed_into_one_number() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Restore,
            1,
            S1,
            vec![("via", JsonValue::str("single"))],
        );
        push(
            &mut l,
            Action::Restore,
            2,
            S2,
            vec![("via", JsonValue::str("rollback"))],
        );
        push(&mut l, Action::Restore, 3, S1, vec![]);
        push(
            &mut l,
            Action::RestoreRescan,
            4,
            S1,
            vec![("state", JsonValue::str("ok"))],
        );
        push(
            &mut l,
            Action::RestoreRescan,
            5,
            S1,
            vec![("state", JsonValue::str("skipped"))],
        );
        push(
            &mut l,
            Action::RestoreRescan,
            6,
            S2,
            vec![("state", JsonValue::str("unreadable"))],
        );
        // 第四条**没有 state 键**：这条能力上线前写的行就是这样。
        push(&mut l, Action::RestoreRescan, 7, S2, vec![]);
        let m = measure(&l);
        assert_eq!(
            (
                m.rescan.ok,
                m.rescan.skipped,
                m.rescan.unreadable,
                m.rescan.missing_key
            ),
            (1, 1, 1, 1),
            "四态各一条，谁也不许替谁顶数"
        );
        let cov = m.reading("还原后复扫覆盖率").expect("有这条读数");
        assert_eq!(
            (cov.num, cov.den),
            (1, 3),
            "只有 state=ok 进分子；分母是全部还原行（含这条能力之前的历史）"
        );
        assert!(m.text().contains("看成 1/4"), "四态没进人话输出");
        assert!(
            m.machine().contains("\"missing_key\":1"),
            "四态没进机器输出"
        );
    }

    /// 固证行的抓手是**内容哈希**（与判决行主键同源），所以判决↔固证终于能配对；
    /// 而没有抓手的行不许被算成"为某件内容留过证据"。
    #[test]
    fn a_capture_without_handle_cannot_count_as_evidence_for_a_verdict() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            1,
            S1,
            vec![("path", JsonValue::str("a"))],
        );
        push(
            &mut l,
            Action::Detection,
            2,
            S2,
            vec![("path", JsonValue::str("b"))],
        );
        push(
            &mut l,
            Action::IncidentCapture,
            3,
            "a".repeat(64).as_str(),
            vec![("image_sha", JsonValue::str(S1))],
        );
        // 这一行没有 image_sha（M8-8 之前写的旧行就是这样）。
        push(
            &mut l,
            Action::IncidentCapture,
            4,
            "b".repeat(64).as_str(),
            vec![("root_pid", JsonValue::int(9))],
        );
        let m = measure(&l);
        assert_eq!(m.captures, 2, "固证行总数要数出来，包括没抓手的那些");
        assert_eq!(m.capture_no_handle, 1);
        let r = m.reading("判决后固证率").expect("有这条读数");
        assert_eq!(
            (r.num, r.den),
            (1, 2),
            "缺抓手的行既不进分子，也不许被当成「配上了」"
        );
    }

    /// 抓手比较必须**忽略十六进制大小写**：两侧写法不同就永远配不上，
    /// 而那时"判决后固证率"会安静地变成 0 —— 读数看着完全正常，这是最难发现的一类错。
    #[test]
    fn handle_matching_normalizes_hex_case_but_rejects_a_non_hash() {
        let mut l = Ledger::new();
        push(&mut l, Action::Detection, 1, S1, vec![]);
        push(
            &mut l,
            Action::IncidentCapture,
            2,
            "c".repeat(64).as_str(),
            // 同一件内容的大写写法：必须仍然配上。
            vec![("image_sha", JsonValue::str(S1.to_uppercase()))],
        );
        let m = measure(&l);
        assert_eq!(
            m.reading("判决后固证率").expect("有这条读数").num,
            1,
            "大写哈希没归一：分子会静默变 0"
        );
        // 而"看着像哈希其实不是 64 位"的必须拒收（拒收的计数看得见）。
        let mut l2 = Ledger::new();
        push(&mut l2, Action::Detection, 1, S1, vec![]);
        push(
            &mut l2,
            Action::IncidentCapture,
            2,
            "d".repeat(64).as_str(),
            vec![("image_sha", JsonValue::str("deadbeef"))],
        );
        let m2 = measure(&l2);
        assert_eq!(m2.capture_no_handle, 1, "截断的哈希不是抓手");
        assert_eq!(m2.reading("判决后固证率").expect("有这条读数").num, 0);
    }

    #[test]
    fn a_retro_row_is_paired_by_the_grip_it_carries() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            1_000,
            S1,
            vec![("tier", JsonValue::str("V1"))],
        );
        push(
            &mut l,
            Action::RetroCorrection,
            3_400,
            S1,
            vec![
                ("prior_seq", JsonValue::int(0)),
                ("from", JsonValue::str("V1")),
                ("tier", JsonValue::str("V3")),
            ],
        );
        let m = measure(&l);
        assert_eq!((m.retro.rows, m.retro.paired), (1, 1));
        assert_eq!(m.retro.median_ms, 2_400);
        assert_eq!(m.retro.max_ms, 2_400);
        assert_eq!(m.retro.bad_grip, 0);
        assert_eq!(m.retro.tier_disagree, 0);
        // 这一条同时钉住"抓手可以是**第 0 行**"：账本行号从 0 起，
        // 把它当非法值过滤掉的话，第一次判决被补正这一类会永远读成"没配上"。
        assert!(m.retro.line().contains("2400ms"));
    }

    #[test]
    fn broken_grips_are_counted_and_never_enter_the_median() {
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            10,
            S1,
            vec![("tier", JsonValue::str("V1"))],
        );
        push(
            &mut l,
            Action::Quarantine,
            20,
            S2,
            vec![("original", JsonValue::str("x"))],
        );
        let mut retro = |seq: Option<i64>, subj: &str| {
            let mut pairs = vec![
                ("from", JsonValue::str("V1")),
                ("tier", JsonValue::str("V3")),
            ];
            if let Some(s) = seq {
                pairs.push(("prior_seq", JsonValue::int(s)));
            }
            push(&mut l, Action::RetroCorrection, 30, subj, pairs)
        };
        retro(None, S1); // ① 没有抓手
        retro(Some(1), S1); // ② 抓手指向一条隔离行（不是判决类行）
        retro(Some(0), S3); // ③ 抓手形式上对，但那一行讲的是另一件内容
        retro(Some(99), S1); // ④ 账上没有这一行
                             // 一条真的配上：中位数只能由它算出来
        push(
            &mut l,
            Action::RetroCorrection,
            110,
            S1,
            vec![
                ("prior_seq", JsonValue::int(0)),
                ("from", JsonValue::str("V1")),
                ("tier", JsonValue::str("V3")),
            ],
        );
        let m = measure(&l);
        assert_eq!(m.retro.rows, 5);
        assert_eq!(m.retro.paired, 1, "四种坏抓手里有任何一种被当成配上了");
        assert_eq!(m.retro.bad_grip, 4);
        assert_eq!(m.retro.median_ms, 100, "坏抓手混进了中位数");
    }

    #[test]
    fn a_retro_row_that_disagrees_with_the_row_it_grips_is_flagged() {
        // 这一类不会让任何数字算不出来：它只是量着两件对不上的事。
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            100,
            S1,
            vec![("tier", JsonValue::str("V1"))],
        );
        push(
            &mut l,
            Action::RetroCorrection,
            200,
            S1,
            vec![
                ("prior_seq", JsonValue::int(0)),
                ("from", JsonValue::str("V2")),
                ("tier", JsonValue::str("V3")),
            ],
        );
        let m = measure(&l);
        assert_eq!(m.retro.paired, 1);
        assert_eq!(m.retro.median_ms, 100);
        assert_eq!(m.retro.tier_disagree, 1);
        assert!(m.retro.line().contains("档位与所指向行不一致 1 笔"));
    }

    /// 归因边（§8.4 **G12**）的四态各归各桶，且覆盖率的分母只含"真的对过台账"的那些行。
    ///
    /// 这条同时是三个负控制：
    /// * 把 `unavailable`（台账读不出）算进 `none` ⇒ 台账一坏，覆盖率反而好看；
    /// * 把 `absent`（这条边上线前的历史行）算进分母 ⇒ 加一条边会让"能力"看起来掉了，
    ///   而真正掉的只是记账口径；
    /// * 把 `hyp_n>1` 消歧成一条 ⇒ 账上就看不出"这里还有人说得上话"。
    #[test]
    fn the_attribution_states_do_not_collapse_into_each_other() {
        let s4 = "4".repeat(64);
        let s5 = "5".repeat(64);
        let handle = "f".repeat(64);
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            1,
            S1,
            Hyp::hit(handle.clone(), "WH-1", 1).pairs(),
        );
        push(
            &mut l,
            Action::Detection,
            2,
            S2,
            Hyp::hit(handle, "WH-1", 2).pairs(),
        );
        push(&mut l, Action::Detection, 3, S3, Hyp::none().pairs());
        push(
            &mut l,
            Action::Detection,
            4,
            &s4,
            Hyp::unavailable().pairs(),
        );
        push(
            &mut l,
            Action::Detection,
            5,
            &s5,
            vec![("path", JsonValue::str("x"))],
        );
        let m = measure(&l);
        assert_eq!(m.attribution.hit, 2);
        assert_eq!(
            m.attribution.ambiguous, 1,
            "hyp_n=2 的那一行要留在歧义计数里"
        );
        assert_eq!(m.attribution.none, 1);
        assert_eq!(m.attribution.unavailable, 1);
        assert_eq!(m.attribution.absent, 1);
        let r = m.reading("判决行归因覆盖率").expect("有这条读数");
        assert_eq!(
            (r.num, r.den),
            (2, 3),
            "分母 = hit+none，不含 unavailable/absent"
        );
        assert_eq!(r.permille(), 666);
        assert!(m.attribution.line().contains("台账读不出 1"));
    }

    #[test]
    fn a_garbage_handle_is_not_counted_as_a_hit() {
        // handle 不是 64 位十六进制 = 指不回任何台账行。那一行只能算"这条边没连上"。
        let mut l = Ledger::new();
        push(
            &mut l,
            Action::Detection,
            1,
            S1,
            vec![
                ("hyp", JsonValue::str("WH-1")),
                ("hyp_id", JsonValue::str("WH-1")),
                ("hyp_n", JsonValue::int(1)),
            ],
        );
        let m = measure(&l);
        assert_eq!(
            m.attribution.hit, 0,
            "坏 handle 进不了分子： {:?}",
            m.attribution
        );
        assert_eq!(m.attribution.unavailable, 1);
    }

    #[test]
    fn an_unattributed_ledger_reports_the_coverage_as_not_measured() {
        // 全是这条边之前的历史行 ⇒ 分母 0。读数必须说"未测"，不许把 0/0 印成 0‰ 让人读成
        // "一件都没指回预警" —— 那是仪器还没装，不是量出来空。
        let mut l = Ledger::new();
        for i in 0..3 {
            push(
                &mut l,
                Action::Detection,
                i,
                S1,
                vec![("tier", JsonValue::str("V1"))],
            );
        }
        let m = measure(&l);
        let r = m.reading("判决行归因覆盖率").expect("读数本身在");
        assert_eq!((r.num, r.den), (0, 0));
        assert!(r.line().contains("分母 0"), "{}", r.line());
        assert_eq!(m.attribution.absent, 3);
    }

    fn session_start(l: &mut Ledger, ts: i64, subject: &str) -> u64 {
        l.append(Entry::new(
            Action::GuardSession,
            ts,
            subject.to_string(),
            JsonValue::obj(vec![
                ("phase", JsonValue::str("start")),
                ("device", JsonValue::str("guard")),
            ]),
        ))
        .expect("启动行进账")
        .seq
    }

    fn session_stop(l: &mut Ledger, ts: i64, subject: &str, start_seq: u64) {
        push(
            l,
            Action::GuardSession,
            ts,
            subject,
            vec![
                ("phase", JsonValue::str("stop")),
                ("start_seq", JsonValue::int(start_seq as i64)),
                ("device", JsonValue::str("guard")),
            ],
        );
    }

    #[test]
    fn guard_sessions_pair_by_the_start_seq_and_report_the_gap_between_them() {
        let mut l = Ledger::new();
        let a = session_start(&mut l, 1_000, S1);
        session_stop(&mut l, 2_000, S1, a);
        let b = session_start(&mut l, 5_000, S1);
        session_stop(&mut l, 5_500, S1, b);
        let g = measure(&l).guard;
        assert_eq!((g.starts, g.closed, g.open_last, g.unclean), (2, 2, 0, 0));
        assert_eq!(g.bad_stop, 0);
        assert_eq!(g.covered_ms, 1_500);
        assert_eq!(g.span_ms, 4_500);
        assert_eq!(g.gaps, 1, "两次会话之间应当有一个可测空档");
        assert_eq!(g.gap_median_ms, 3_000, "空档 = 上次收尾到下次启动");
        assert_eq!(g.coverage_permille(), 333);
        assert!(!g.conclusive(), "4.5 秒跨度不该被印成结论");
        assert!(g.line().contains("样本不足"), "{}", g.line());
    }

    #[test]
    fn an_unclosed_session_is_never_guessed_an_end_time() {
        // 两次启动、一个收尾都没有：最后一次可能正在跑，更早的那次明确没有干净结束。
        // 两者的结束时刻都不许拿"下一次启动"去补 —— 那会把被致盲时长算小、覆盖率算大。
        let mut l = Ledger::new();
        session_start(&mut l, 1_000, S1);
        session_start(&mut l, 5_000, S1);
        let g = measure(&l).guard;
        assert_eq!((g.starts, g.closed, g.open_last, g.unclean), (2, 0, 1, 1));
        assert_eq!((g.covered_ms, g.span_ms), (0, 0));
        assert_eq!(
            (g.gaps, g.unknown_gaps),
            (0, 1),
            "上一代没有收尾行 ⇒ 空档算不出，不许混进中位数"
        );
        assert!(g.line().contains("算不出"), "{}", g.line());
    }

    #[test]
    fn a_stop_with_a_bad_grip_or_a_duplicate_is_counted_not_used() {
        let mut l = Ledger::new();
        let a = session_start(&mut l, 1_000, S1);
        // 指向不存在的启动行
        session_stop(&mut l, 2_000, S1, 99);
        // 主体不一致：guard 的启动不能被另一个主体的收尾关掉
        session_stop(&mut l, 2_100, S2, a);
        // 合法收尾，然后重复收尾
        session_stop(&mut l, 2_200, S1, a);
        session_stop(&mut l, 2_300, S1, a);
        let g = measure(&l).guard;
        assert_eq!((g.starts, g.closed), (1, 1));
        assert_eq!(g.covered_ms, 1_200);
        assert_eq!(g.bad_stop, 3, "三条坏收尾行必须各自数出来：{:?}", g);
        assert_eq!((g.open_last, g.unclean), (0, 0));
    }

    #[test]
    fn a_ledger_without_session_rows_says_unmeasured_instead_of_a_clean_bill() {
        let m = measure(&Ledger::new());
        assert_eq!(m.guard.starts, 0);
        assert!(m.guard.line().contains("未测"), "{}", m.guard.line());
        assert!(m.machine().contains("\"guard\""));
    }
}
