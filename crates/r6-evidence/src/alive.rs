//! 常驻回路的**活性腿**（报告 §8.4 G6 的用户态半段，M8-11）。
//!
//! # 为什么这一层要存在
//!
//! 账本记的是"发生了什么"，它记不了"它还在不在跑"。而这两件事的失效形状完全不同：
//! 2026-10-18 那次是**一个良性文件把解码器卡成死循环**，守护进程一个 tick 都没走完，
//! 盘上一行新账都没写，于是账本里"什么都没发生"与"防护停了"长得一模一样 —— 最后这件事
//! 是靠人跑全盘遍历撞出来的，不是自监控发现的。I3 让全链 fail-open，对可用性是对的，
//! 代价就是**失效是静默的**。所以"它还在跑"必须从相信变成一个能读的数。
//!
//! # 两份证据，各有各的失效方式
//!
//! - **生产者自己写的时间戳**（`last_now_ms`、`history[].t`）：它说"我这一轮认为是几点"。
//!   单独不能证明活着 —— 一个时钟冻住的循环照样每轮重写这个文件（M8-11 开工时实测到的
//!   正是这一条：装配层把 `now` 读一次就冻住，`last_now_ms` 从头到尾不变）。
//! - **文件在盘上的写入时刻**（mtime，由读侧从文件系统拿）：它说"有一个进程确实在写"。
//!   也不能单独证明活着 —— 循环可以还在写，但每一轮卡了四十分钟。
//!
//! 两侧**一起读**才分得开"死掉／卡住／时钟坏掉／正常收尾"，所以 [`assess`] 把两者都当输入，
//! 并把分歧原样报出来（[`Liveness::claim_gap_ms`]），不折成一个数。
//!
//! # 状态是六态，不是两态
//!
//! `live` / `blind` / `frozen` / `closed` / `unreadable` / `missing` 各有各的处置动作：
//! 把 `unreadable`（文件在但读不出）与 `missing`（从没跑过）混成"不健康"，运维就分不清
//! "该重启"还是"该先跑起来"；把 `frozen`（在写但时间戳不动）算进 `blind`，就会漏掉唯一一个
//! **仪器自己坏了**的信号。缺键与 0 也分开：`gen`/`unclean`/`interval_ms`/`history` 是本轮
//! 新加的键，老状态文件里根本没有 ⇒ 对应读数进"没测"，不许当成 0（G12 四态同一条纪律）。
//!
//! # 这一层不做什么
//!
//! 它**不是账本**：状态文件是进程自己写的、可被任何能写那个目录的人改写的采样窗口，
//! 所以它只能回答"最近这几十轮怎么样"，不能回答"今天防护覆盖率是多少"（那需要不可擦除的
//! 会话边界，G6 的账本半段）。[`assess`] 是纯函数（时间由参数给），[`probe`] 是本模块唯一的
//! 读盘入口 —— 与 `metrics` 那层"不读盘、不读时钟"的纪律保持一致。

use crate::metrics::Reading;
use r6_types::json::{self, JsonValue};
use std::path::Path;

/// 状态文件里保留最近多少轮。64 轮给中位数一个像样的分母，同时让"每轮重写一次"的文件
/// 大小停在几 KB —— 常驻防护不该因为自己的心跳把自己写成磁盘负担。
pub const HISTORY_CAP: usize = 64;

/// 一轮 tick 的间隔容忍度：`间隔 ≤ GAP_TOLERANCE × interval_ms` 算合格。取 2 是因为这一层
/// 看的是"有没有明显跑飞"，不是精确节律 —— 一次正常的文件遍历本来就该有抖动。
pub const GAP_TOLERANCE: u64 = 2;

/// 声称在跑、但状态文件已经这么久没更新 ⇒ 认定停摆。这条门限与"间隔"无关：一个真正的
/// 常驻防护哪怕间隔设成 10 分钟，每轮末尾也会写一次盘。间隔本身就大于 60 秒的配置会被
/// 读成 `blind` —— [`Liveness::reason`] 里原样带着间隔，读的人能看出是配置而不是事故；
/// 要放宽请改这个常量，别改判据。
pub const BLIND_MS: i64 = 60_000;

pub mod state {
    /// 在跑，且两侧证据都说它在跑。
    pub const LIVE: &str = "live";
    /// 它说自己还在跑，但盘上早已不更新（或它自报的时间戳早已不更新）。
    pub const BLIND: &str = "blind";
    /// 文件在更新，但它自报的时间戳一轮都没动过 ⇒ **仪器坏了**，不是防护停了。
    pub const FROZEN: &str = "frozen";
    /// 已收尾，且写了收尾原因（`--once` / `--max-ticks` / 停表）。这不是不健康。
    pub const CLOSED: &str = "closed";
    /// 文件在，但读不出/解析不过 ⇒ 不能猜成活着，也不能猜成从没跑过。
    pub const UNREADABLE: &str = "unreadable";
    /// 状态文件不存在：这台机器上没跑过常驻回路，或者状态写到别处去了。
    pub const MISSING: &str = "missing";

    pub const ALL: [&str; 6] = [LIVE, BLIND, FROZEN, CLOSED, UNREADABLE, MISSING];

    /// 每个状态**该做什么**——写在这里而不是散在调用方，否则六态会退化成三句注释。
    pub fn action(s: &str) -> &'static str {
        match s {
            LIVE => "照常：心跳成立",
            BLIND => "先查进程还在不在，再查是不是卡在某个文件上（把根缩小重跑一次定位）",
            FROZEN => "防护可能还在跑，但**活性证据不可信**：修读时侧，不要重启了事",
            CLOSED => "按需拉起：这是正常收尾，不是事故",
            UNREADABLE => {
                "先看能不能读，再看回路：可能是被改坏，也可能是生产者在文件被别人压住时退一步\
                 直写、这一眼撞上半个（那样的话下一轮就读得通）"
            }
            MISSING => "这台机器上还没有常驻回路：先跑起来，别把'没跑过'读成'跑得健康'",
            _ => "未知状态：不要按任何一种处置",
        }
    }
}

/// 一轮 tick 的采样。键名写死在这里（读写两侧共用），因为状态文件是唯一那个"进程说的话"，
/// 两侧各写一遍必然漂。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tick {
    pub now_ms: i64,
    pub files: usize,
    pub changed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub unreadable: usize,
}

impl Tick {
    fn to_json(self) -> JsonValue {
        JsonValue::obj(vec![
            ("t", JsonValue::int(self.now_ms)),
            ("files", JsonValue::int(self.files as i64)),
            ("changed", JsonValue::int(self.changed as i64)),
            ("skipped", JsonValue::int(self.skipped as i64)),
            ("failed", JsonValue::int(self.failed as i64)),
            ("unreadable", JsonValue::int(self.unreadable as i64)),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Tick> {
        let n = |k: &str| {
            v.get(k)?
                .as_i64()
                .ok()
                .and_then(|x| usize::try_from(x).ok())
        };
        Some(Tick {
            now_ms: v.get("t")?.as_i64().ok()?,
            files: n("files")?,
            changed: n("changed")?,
            skipped: n("skipped")?,
            failed: n("failed")?,
            unreadable: n("unreadable")?,
        })
    }
}

/// 常驻回路自己写下的那一份状态。
///
/// 前 17 个字段是 M8-11 之前就有的键（值语义不变，`guard_check.py` 直接读它们）；
/// `gen`/`unclean`/`interval_ms`/`history`/`prev_*` 是这一轮新加的。新加的都用 `Option`：
/// 老状态文件里没有这些键，而"没有"不等于 0 —— 重启次数读成 0 就是"从没重启过"，
/// 那是造出来绿的。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// 哪一个常驻回路写的：`guard`（用户态轮询）/ `svc`（驱动侧事件循环）。
    /// 老状态文件没有这个键（那时只有 guard 会写），读侧按 `guard` 处理并记一笔。
    pub device: String,
    pub pid: u64,
    pub running: bool,
    pub ticks: u64,
    pub tracked: usize,
    pub files_seen: u64,
    pub handled: u64,
    pub quarantined: u64,
    pub human_kept: u64,
    pub failed: u64,
    pub unreadable: u64,
    pub changed_last: usize,
    pub skipped_last: usize,
    pub last_now_ms: i64,
    /// 收尾原因：`running`（还没收尾）/ `once` / `max-ticks` / `stop-file`。
    pub stopped: String,
    pub roots: Vec<String>,
    /// 第几代进程（每次启动 +1）。`None` = 老状态文件，代数没记。
    pub gen: Option<u64>,
    /// 历代里"声称在跑但没写下收尾状态"的次数 —— 崩溃/被杀的嫌疑计数。
    pub unclean: Option<u64>,
    pub interval_ms: Option<u64>,
    /// 最近若干轮的采样。`None` = 键不在（老格式），与"记了但为空"是两件事。
    pub history: Option<Vec<Tick>>,
    /// 接替上一代时，上一代的 pid 与它自报的最后时刻（"上一代盲了多久"从这里读）。
    pub prev_pid: Option<u64>,
    pub prev_last_now_ms: Option<i64>,
    /// ↓ M9-10：注册表只说"承认过哪组内容"，不说"**现在跑的是哪组**"。这四个键是常驻回路
    /// 对后一句话的自报 —— 由装配层（CLI）在装载完成之后填，不是由状态文件的读侧猜。
    /// 全部 `Option`：老文件里没有这些键，"没有"既不等于空串也不等于 0。
    /// 这一轮**实际带的**那组内容的聚合指纹（与注册表某一行应当逐字相同）。
    pub cfp: Option<String>,
    /// 内容版本（`ContentVersion` 的点分串）。
    pub cver: Option<String>,
    /// 装载进来的模型标签（`名字@版本+校准表@版本`）。`None` = 这个实例根本没有模型。
    pub model: Option<String>,
    /// 在场的确证主张的阈值（千分制）。`None` = **没有主张** ⇒ 模型证据停在询问档 V2，
    /// 而响应环的默认门槛是 V3（§8.1aan 量到的那一站：装了模型但一件也处置不了）。
    pub att_th: Option<u64>,
    /// 写这份文件的构建**有没有**自报能力（M9-10）。这一项存在的唯一理由是把两种 `None` 分开：
    /// 老格式的状态文件里那四个键**根本不在**，而新构建的裸引擎把它们写成 `null` —— 前者我们
    /// 什么都不知道，后者是一个确切的事实（"这一代一项内容都没带"）。缺了这一个键，
    /// 读侧就只能对两者都说"没测到"，把一个已经量到的读数降级成未知。
    /// 由写侧固定填 `Some(true)`：会写这个键的构建就是有自报的构建，它不是调用方给的参数。
    pub reported: Option<bool>,
}

impl Status {
    /// 写侧。**只由这一处拼 JSON**：键序=这份清单的顺序，两轮写出两种字节就没有
    /// "同一份状态"可谈。
    pub fn to_json(&self) -> String {
        let opt = |v: Option<u64>| {
            v.map(|x| JsonValue::int(x as i64))
                .unwrap_or(JsonValue::Null)
        };
        let history = match &self.history {
            None => JsonValue::Null,
            Some(t) => JsonValue::Array(t.iter().map(|x| x.to_json()).collect()),
        };
        let v = JsonValue::obj(vec![
            ("device", JsonValue::str(self.device.clone())),
            ("pid", JsonValue::int(self.pid as i64)),
            ("running", JsonValue::Bool(self.running)),
            ("ticks", JsonValue::int(self.ticks as i64)),
            ("tracked", JsonValue::int(self.tracked as i64)),
            ("files_seen", JsonValue::int(self.files_seen as i64)),
            ("handled", JsonValue::int(self.handled as i64)),
            ("quarantined", JsonValue::int(self.quarantined as i64)),
            ("human_kept", JsonValue::int(self.human_kept as i64)),
            ("failed", JsonValue::int(self.failed as i64)),
            ("unreadable", JsonValue::int(self.unreadable as i64)),
            ("changed_last", JsonValue::int(self.changed_last as i64)),
            ("skipped_last", JsonValue::int(self.skipped_last as i64)),
            ("last_now_ms", JsonValue::int(self.last_now_ms)),
            ("stopped", JsonValue::str(self.stopped.clone())),
            (
                "roots",
                JsonValue::Array(
                    self.roots
                        .iter()
                        .map(|r| JsonValue::str(r.clone()))
                        .collect(),
                ),
            ),
            ("gen", opt(self.gen)),
            ("unclean", opt(self.unclean)),
            ("interval_ms", opt(self.interval_ms)),
            ("history", history),
            ("prev_pid", opt(self.prev_pid)),
            (
                "prev_last_now_ms",
                self.prev_last_now_ms
                    .map(JsonValue::Int)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "cfp",
                self.cfp
                    .clone()
                    .map(JsonValue::Str)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "cver",
                self.cver
                    .clone()
                    .map(JsonValue::Str)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "model",
                self.model
                    .clone()
                    .map(JsonValue::Str)
                    .unwrap_or(JsonValue::Null),
            ),
            ("att_th", opt(self.att_th)),
            (
                "reported",
                self.reported
                    .map(JsonValue::Bool)
                    .unwrap_or(JsonValue::Null),
            ),
        ]);
        let mut out = String::new();
        v.write(&mut out);
        out.push('\n');
        out
    }

    /// 读侧。**类型不对就报错**（不把含糊当结论），未知字段忽略（向前兼容）。
    /// 只有本轮新加的四个键允许缺 —— 缺了就是 `None`，读数走"没测"。
    pub fn parse(text: &str) -> Result<Status, String> {
        let v = json::parse(text).map_err(|e| e.to_string())?;
        if !matches!(v, JsonValue::Object(_)) {
            return Err("状态文件顶层不是对象".into());
        }
        let req_i = |k: &'static str| -> Result<i64, String> {
            v.get(k)
                .ok_or_else(|| format!("状态文件缺键 {k}"))?
                .as_i64()
                .map_err(|e| format!("{k}: {e}"))
        };
        let req_u = |k: &'static str| -> Result<u64, String> {
            req_i(k).and_then(|n| u64::try_from(n).map_err(|_| format!("{k} 是负数")))
        };
        let req_usize = |k: &'static str| -> Result<usize, String> {
            req_i(k).and_then(|n| usize::try_from(n).map_err(|_| format!("{k} 是负数")))
        };
        let opt_u = |k: &'static str| {
            v.get(k)
                .and_then(|x| x.as_i64().ok())
                .map(|n| n.max(0) as u64)
        };
        let running = match v.get("running") {
            Some(JsonValue::Bool(b)) => *b,
            Some(_) => return Err("running 不是布尔值".into()),
            None => return Err("状态文件缺键 running".into()),
        };
        let stopped = v
            .get("stopped")
            .ok_or("状态文件缺键 stopped")?
            .as_str()
            .map_err(|e| format!("stopped: {e}"))?
            .to_owned();
        let roots = match v.get("roots") {
            Some(JsonValue::Array(items)) => items
                .iter()
                .filter_map(|i| i.as_str().ok().map(|s| s.to_owned()))
                .collect(),
            Some(_) => return Err("roots 不是数组".into()),
            None => return Err("状态文件缺键 roots".into()),
        };
        let history = match v.get("history") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    match Tick::from_json(it) {
                        Some(t) => out.push(t),
                        None => return Err("history 里有一项的字段类型不对".into()),
                    }
                }
                Some(out)
            }
            Some(_) => return Err("history 不是数组".into()),
        };
        Ok(Status {
            device: v
                .get("device")
                .and_then(|x| x.as_str().ok())
                .unwrap_or("guard")
                .to_owned(),
            pid: req_u("pid")?,
            running,
            ticks: req_u("ticks")?,
            tracked: req_usize("tracked")?,
            files_seen: req_u("files_seen")?,
            handled: req_u("handled")?,
            quarantined: req_u("quarantined")?,
            human_kept: req_u("human_kept")?,
            failed: req_u("failed")?,
            unreadable: req_u("unreadable")?,
            changed_last: req_usize("changed_last")?,
            skipped_last: req_usize("skipped_last")?,
            last_now_ms: req_i("last_now_ms")?,
            stopped,
            roots,
            gen: opt_u("gen"),
            unclean: opt_u("unclean"),
            interval_ms: opt_u("interval_ms"),
            history,
            prev_pid: opt_u("prev_pid"),
            prev_last_now_ms: v.get("prev_last_now_ms").and_then(|x| x.as_i64().ok()),
            cfp: v
                .get("cfp")
                .and_then(|x| x.as_str().ok())
                .map(str::to_owned),
            cver: v
                .get("cver")
                .and_then(|x| x.as_str().ok())
                .map(str::to_owned),
            model: v
                .get("model")
                .and_then(|x| x.as_str().ok())
                .map(str::to_owned),
            att_th: v
                .get("att_th")
                .and_then(|x| x.as_i64().ok())
                .map(|n| n as u64),
            reported: match v.get("reported") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::Bool(b)) => Some(*b),
                Some(_) => return Err("reported 不是布尔值".into()),
            },
        })
    }

    /// 读一份已存在的状态文件。`Ok(None)` = 文件不存在；解析失败是 `Err`
    /// （生产者要据此决定"这一代从头记"，而不是把坏文件当成空白）。
    pub fn load(path: &Path) -> Result<Option<Status>, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Status::parse(&t).map(Some),
            Err(_) if !path.exists() => Ok(None),
            Err(e) => Err(format!("状态文件读不出：{e}")),
        }
    }

    /// 本模块唯一被允许写状态文件的地方（生产者在 r6-cli，它只负责给字段）。
    ///
    /// **先写临时文件再原子改名**：读侧（`alive` / `doctor`）与生产者是两条独立进程，
    /// 直接截断重写会让读侧撞上"文件在、内容半个"的瞬间 —— 那会被诚实地报成 `unreadable`，
    /// 也就是把一次正常的采样读成一次故障。改名在同一目录内，不会跨卷。
    ///
    /// 改名不是必然成：Windows 上替换目标要求目标已有的把手让出删除权，而常见的读法
    /// （`FileShare.ReadWrite` 这一类）不让。这时**退一步直接截断重写** —— 拿"读侧可能
    /// 撞见半个文件、诚实报一次 `unreadable`"换"心跳不停更"。这两个代价不对称：
    /// 一次坏读数下一轮就好了，永久停更则让"还在跑"与"早死了"在盘上长成同一个样子。
    /// 两条路都写不进去才返回 `Err` —— 生产者必须把它算成一次可见的失败，不许吞。
    pub fn write_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = self.to_json();
        let tmp = tmp_path(path);
        let renamed = std::fs::write(&tmp, &body).and_then(|()| std::fs::rename(&tmp, path));
        match renamed {
            Ok(()) => Ok(()),
            Err(e) => {
                // 没换成名字的临时文件没人会去读，留在盘上只是垃圾（下一轮还会再写一份）。
                let _ = std::fs::remove_file(&tmp);
                std::fs::write(path, body).map_err(|_| e)
            }
        }
    }
}

/// 状态文件的临时兄弟。生产者的"不看清单"里必须也包含它（否则一次 tick 会把自己的
/// 临时文件当成新落地的内容送进处置链）。
pub fn tmp_path(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    std::path::PathBuf::from(s)
}

/// 采样窗口的统计。分母全部原样带出 —— `heartbeat` 不好看时先看 `gaps` 再看那个千分制。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Window {
    ticks: usize,
    gaps: usize,
    gap_ok: usize,
    gap_median_ms: i64,
    gap_max_ms: i64,
    files_median: usize,
    files_max: usize,
    skipped: usize,
    failed: usize,
    unreadable: usize,
}

fn window(s: &Status) -> Window {
    let Some(h) = s.history.as_ref() else {
        return Window::default();
    };
    let files: Vec<usize> = h.iter().map(|t| t.files).collect();
    let skipped = h.iter().map(|t| t.skipped).sum();
    let failed = h.iter().map(|t| t.failed).sum();
    let unreadable = h.iter().map(|t| t.unreadable).sum();
    let mut gaps: Vec<i64> = h.windows(2).map(|w| w[1].now_ms - w[0].now_ms).collect();
    // 间隔记成负的是"时间倒流"：它不可能合格，但也不能把中位数带歪，所以留在样本里
    // 只影响分子（下面 filter 掉负数），不删样本。
    let tol = GAP_TOLERANCE.saturating_mul(s.interval_ms.unwrap_or(0)) as i64;
    let gap_ok = gaps.iter().filter(|g| **g >= 0 && **g <= tol).count();
    gaps.sort_unstable();
    Window {
        ticks: h.len(),
        gaps: gaps.len(),
        gap_ok,
        gap_median_ms: median_i64(&gaps),
        gap_max_ms: gaps.last().copied().unwrap_or(0),
        files_median: median_usize(&files),
        files_max: files.iter().copied().max().unwrap_or(0),
        skipped,
        failed,
        unreadable,
    }
}

fn median_i64(v: &[i64]) -> i64 {
    if v.is_empty() {
        0
    } else {
        v[v.len() / 2]
    }
}

fn median_usize(v: &[usize]) -> usize {
    if v.is_empty() {
        0
    } else {
        let mut s = v.to_vec();
        s.sort_unstable();
        s[s.len() / 2]
    }
}

/// 一份活性读数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Liveness {
    pub state: &'static str,
    pub reason: String,
    /// 状态文件路径（读不出也要带：运维要先知道去看的是哪个文件）。
    pub path: String,
    pub status: Option<Status>,
    /// 生产者自报的最后一轮时刻距今多久。
    pub tick_age_ms: Option<i64>,
    /// 文件系统说的"上一次被写入"距今多久。
    pub write_age_ms: Option<i64>,
    /// 两份证据的分歧：`last_now_ms - written_ms`。它自己就是仪器自检位。
    pub claim_gap_ms: Option<i64>,
    /// 采样窗口里可配对的间隔数（= 窗口轮数 - 1），也就是 `heartbeat` 的分母。
    pub gaps: usize,
    pub gap_ok: usize,
    pub gap_median_ms: i64,
    pub gap_max_ms: i64,
    pub window_ticks: usize,
    pub files_median: usize,
    pub files_max: usize,
    pub skipped_window: usize,
    pub failed_window: usize,
    pub unreadable_window: usize,
    pub heartbeat: Reading,
    /// 上一代没收尾时，它自报的最后时刻距今多久 —— 那一次"盲了多久"的这一版估计。
    pub blind_prev_ms: Option<i64>,
}

impl Liveness {
    fn blank(path: &str, state: &'static str, reason: String) -> Liveness {
        Liveness {
            state,
            reason,
            path: path.to_owned(),
            status: None,
            tick_age_ms: None,
            write_age_ms: None,
            claim_gap_ms: None,
            gaps: 0,
            gap_ok: 0,
            gap_median_ms: 0,
            gap_max_ms: 0,
            window_ticks: 0,
            files_median: 0,
            files_max: 0,
            skipped_window: 0,
            failed_window: 0,
            unreadable_window: 0,
            // 分母 0 ⇒ 0‰，不是 100%（metrics 的纪律 2 在这一层同样成立）
            heartbeat: Reading::new("常驻回路心跳合格率", 0, 0),
            blind_prev_ms: None,
        }
    }

    pub fn conclusive(&self) -> bool {
        self.heartbeat.conclusive()
    }

    pub fn line(&self) -> String {
        format!(
            "[{}] {}：{}（该做的：{}）",
            self.state,
            self.path,
            self.reason,
            state::action(self.state)
        )
    }

    /// 人类可读的整块输出。每一行都带分子/分母，或者明说这一条为什么没测。
    pub fn text(&self) -> String {
        let age = |v: Option<i64>| v.map(|x| format!("{x}ms")).unwrap_or_else(|| "没测".into());
        let mut out = vec![self.line()];
        out.push(format!(
            "  证据两侧：写入时刻距今 {}   自报 tick 时刻距今 {}   两者分歧 {}",
            age(self.write_age_ms),
            age(self.tick_age_ms),
            age(self.claim_gap_ms),
        ));
        out.push(format!(
            "  心跳合格率：{}   （分母 = 采样窗口里 {} 个间隔；窗口 {}/{} 轮）",
            self.heartbeat.line(),
            self.gaps,
            self.window_ticks,
            HISTORY_CAP,
        ));
        if self.gaps > 0 {
            out.push(format!(
                "  tick 间隔：中位 {}ms   最大 {}ms",
                self.gap_median_ms, self.gap_max_ms
            ));
        }
        match &self.status {
            Some(s) if s.history.is_some() => out.push(format!(
                "  遍历量：每 tick 文件中位 {}   最大 {}   窗口内跳过 {} 处置失败 {} 读不出 {}",
                self.files_median,
                self.files_max,
                self.skipped_window,
                self.failed_window,
                self.unreadable_window
            )),
            _ => out.push(
                "  遍历量：这一条没测（状态文件里没有 history 键 ⇒ 老格式，采样从这一轮之后才有）"
                    .into(),
            ),
        }
        if let Some(s) = &self.status {
            let gen = s
                .gen
                .map(|g| format!("第 {g} 代（重启 {} 次）", g.saturating_sub(1)))
                .unwrap_or_else(|| "代数没记（老格式）".into());
            let unclean = s
                .unclean
                .map(|u| format!("{u} 次"))
                .unwrap_or_else(|| "没记（老格式）".into());
            out.push(format!(
                "  会话：{gen}，非正常收尾 {unclean}   pid={} ticks={} 跟踪 {} 件   收尾原因 {}",
                s.pid, s.ticks, s.tracked, s.stopped
            ));
            if let Some(ms) = self.blind_prev_ms {
                out.push(format!(
                    "  上一代没收尾：它自报的最后时刻距今 {ms}ms\
                     （这是那一次盲多久的**估计**；可核对的那一个在账本半段）"
                ));
            }
            if s.interval_ms == Some(0) {
                out.push(
                    "  间隔 = 0ms ⇒ 脚本/自检模式，节律判据不适用（心跳合格率分母因此是 0）".into(),
                );
            }
            out.push(format!("  {}", self_report_line(s)));
        }
        out.join("\n")
    }

    pub fn json(&self) -> String {
        let opt = |v: Option<i64>| v.map(JsonValue::Int).unwrap_or(JsonValue::Null);
        let mut pairs = vec![
            ("path", JsonValue::str(self.path.clone())),
            ("state", JsonValue::str(self.state)),
            ("reason", JsonValue::str(self.reason.clone())),
            ("action", JsonValue::str(state::action(self.state))),
            ("tick_age_ms", opt(self.tick_age_ms)),
            ("write_age_ms", opt(self.write_age_ms)),
            ("claim_gap_ms", opt(self.claim_gap_ms)),
            ("gaps", JsonValue::int(self.gaps as i64)),
            ("gap_ok", JsonValue::int(self.gap_ok as i64)),
            ("gap_median_ms", JsonValue::int(self.gap_median_ms)),
            ("gap_max_ms", JsonValue::int(self.gap_max_ms)),
            ("window_ticks", JsonValue::int(self.window_ticks as i64)),
            ("files_median", JsonValue::int(self.files_median as i64)),
            ("files_max", JsonValue::int(self.files_max as i64)),
            ("skipped_window", JsonValue::int(self.skipped_window as i64)),
            ("failed_window", JsonValue::int(self.failed_window as i64)),
            (
                "unreadable_window",
                JsonValue::int(self.unreadable_window as i64),
            ),
            ("blind_prev_ms", opt(self.blind_prev_ms)),
            ("conclusive", JsonValue::Bool(self.conclusive())),
            ("heartbeat", self.heartbeat.json()),
        ];
        if let Some(s) = &self.status {
            pairs.push(("device", JsonValue::str(s.device.clone())));
            pairs.push(("pid", JsonValue::int(s.pid as i64)));
            pairs.push(("running", JsonValue::Bool(s.running)));
            pairs.push(("ticks", JsonValue::int(s.ticks as i64)));
            pairs.push(("tracked", JsonValue::int(s.tracked as i64)));
            pairs.push(("stopped", JsonValue::str(s.stopped.clone())));
            pairs.push(("gen", opt(s.gen.map(|x| x as i64))));
            pairs.push(("unclean", opt(s.unclean.map(|x| x as i64))));
            pairs.push(("interval_ms", opt(s.interval_ms.map(|x| x as i64))));
            pairs.push(("history_recorded", JsonValue::Bool(s.history.is_some())));
            let sstr =
                |v: &Option<String>| v.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null);
            pairs.push(("cfp", sstr(&s.cfp)));
            pairs.push(("cver", sstr(&s.cver)));
            pairs.push(("model", sstr(&s.model)));
            pairs.push(("att_th", opt(s.att_th.map(|x| x as i64))));
            pairs.push((
                "reported",
                s.reported.map(JsonValue::Bool).unwrap_or(JsonValue::Null),
            ));
        }
        let mut out = String::new();
        JsonValue::obj(pairs).write(&mut out);
        out
    }
}

/// 装载自报的四项（M9-10）。单独成一个类型，是因为它有两个来源：状态文件里读回来的
/// [`Status`]，以及装配层在启动时打印的那一份（那时还没有状态文件）。两处共用一段措辞，
/// 否则"屏幕上说的"与"盘上写的"会漂成两句话。
#[derive(Debug, Clone, Default)]
pub struct SelfReport {
    pub cfp: Option<String>,
    pub cver: Option<String>,
    pub model: Option<String>,
    pub att_th: Option<u64>,
    /// 写这份文件的构建有没有自报能力。`false` = 不知道（老格式）—— 与"知道，而它是空的"分开。
    pub reported: bool,
}

impl SelfReport {
    pub fn from_status(s: &Status) -> SelfReport {
        SelfReport {
            cfp: s.cfp.clone(),
            cver: s.cver.clone(),
            model: s.model.clone(),
            att_th: s.att_th,
            reported: s.reported == Some(true),
        }
    }

    /// 措辞按 `reported` 分岔：老格式里"键不在"与自报"真的是空"是两件事，
    /// 混成一句就把一个已量到的读数（这一代确实没带内容）降回未知。
    pub fn line(&self) -> String {
        // 指纹取前 12 位（它是十六进制，认前缀就够），模型标签**整串**打出来（它是名字，
        // 截断就成了另一个名字）。`None` 有两种说法：不知道（老格式）／知道且它真的是空的。
        let fp = match &self.cfp {
            Some(s) if s.len() >= 12 => format!("{}…", &s[..12]),
            Some(s) => s.clone(),
            None if self.reported => "一项内容都没带".into(),
            None => "没测到（老格式没有自报）".into(),
        };
        let model = match &self.model {
            Some(m) => m.clone(),
            None if self.reported => "没有模型".into(),
            None => "没测到（老格式没有自报）".into(),
        };
        let att = match self.att_th {
            Some(t) => format!("有，阈值 {t}‰"),
            None if !self.reported => "没测到（老格式没有自报）".into(),
            // 没有模型在场时不该套用"停在 V2"那句话 —— 那是给"有模型但没主张"的
            None if self.model.is_none() => "没有（这一代没有模型在场）".into(),
            None => "没有 ⇒ 模型的证据停在询问档 V2，而响应环默认门槛是 V3".into(),
        };
        let cver = match &self.cver {
            Some(v) => v.clone(),
            None if self.reported => "没带内容".into(),
            None => "没测到（老格式没有自报）".into(),
        };
        format!(
            "装载自报（进程自己说的，不是对账结论）：内容指纹 {fp}   内容版本 {cver}   模型 {model}   主张 {att}"
        )
    }
}

/// 状态文件里那一行的措辞（[`SelfReport::line`]）。
fn self_report_line(s: &Status) -> String {
    SelfReport::from_status(s).line()
}

/// **纯函数**：一份状态（可能读不出）+ 两个时刻 ⇒ 一个活性读数。
/// `written_ms` 是文件系统给的写入时刻（拿不到就 `None`，读数会明说这一侧没证据）。
pub fn assess(
    status: Option<Status>,
    err: Option<String>,
    path: &str,
    written_ms: Option<i64>,
    now_ms: i64,
) -> Liveness {
    let Some(s) = status else {
        return match err {
            Some(e) => Liveness::blank(path, state::UNREADABLE, e),
            None => Liveness::blank(
                path,
                state::MISSING,
                "状态文件不存在：这台机器上没跑过常驻回路，或状态写到别处".into(),
            ),
        };
    };
    let w = window(&s);
    let write_age = written_ms.map(|t| now_ms - t);
    // `last_now_ms == 0` 是"一轮都还没跑完"的写法（启动时先落的那一份状态用的就是这之前的
    // 时刻之外的 0）⇒ 没有自报时刻可谈，别把它算成 1970 年。
    let has_claim = s.last_now_ms > 0;
    let tick_age = has_claim.then(|| now_ms - s.last_now_ms);
    let heartbeat = match s.interval_ms {
        // 间隔没记（老格式）或记成 0（脚本模式）：没有节律可核对，这条就是**没测**，
        // 而不是"合格 0 例"或"全都合格"。
        None | Some(0) => Reading::new("常驻回路心跳合格率", 0, 0),
        Some(_) => Reading::new("常驻回路心跳合格率", w.gap_ok, w.gaps),
    };
    let blind_prev_ms = if s.running {
        s.prev_last_now_ms.map(|p| now_ms - p)
    } else {
        None
    };
    let mut l = Liveness {
        state: state::LIVE,
        reason: String::new(),
        path: path.to_owned(),
        status: Some(s.clone()),
        tick_age_ms: tick_age,
        write_age_ms: write_age,
        claim_gap_ms: written_ms.filter(|_| has_claim).map(|t| s.last_now_ms - t),
        gaps: w.gaps,
        gap_ok: w.gap_ok,
        gap_median_ms: w.gap_median_ms,
        gap_max_ms: w.gap_max_ms,
        window_ticks: w.ticks,
        files_median: w.files_median,
        files_max: w.files_max,
        skipped_window: w.skipped,
        failed_window: w.failed,
        unreadable_window: w.unreadable,
        heartbeat,
        blind_prev_ms,
    };
    // 判据顺序：先"已收尾"（那不是事故），再"盘上不写了"（真停摆），再"还在写但时间戳
    // 不动"（仪器坏了），最后才落到"在跑"。
    if !s.running {
        l.state = state::CLOSED;
        l.reason = format!("已收尾，原因 {}（跑过 {} 轮）", s.stopped, s.ticks);
    } else if write_age.map(|a| a > BLIND_MS).unwrap_or(false) {
        l.state = state::BLIND;
        l.reason = format!(
            "声称还在跑，但状态文件已经 {}ms 没写（门限 {}ms；配置间隔 {:?}ms）",
            write_age.unwrap_or(0),
            BLIND_MS,
            s.interval_ms
        );
    } else if frozen(&s) {
        l.state = state::FROZEN;
        l.reason = format!(
            "状态文件在写，但自报时间戳 {} 轮都是 {}ms —— 循环可能还在跑，**活性证据不可用**",
            w.ticks, s.last_now_ms
        );
    } else if tick_age.map(|a| a > BLIND_MS).unwrap_or(false) {
        l.state = state::BLIND;
        l.reason = format!(
            "状态文件在写，但最后一轮自报的时刻距今 {}ms（门限 {}ms）：要么这一轮卡住了，\
             要么写进去的是一个假时钟",
            tick_age.unwrap_or(0),
            BLIND_MS
        );
    } else {
        let ms = |v: Option<i64>| v.map(|a| format!("{a}ms")).unwrap_or_else(|| "没测".into());
        l.reason = if s.ticks == 0 {
            format!("已启动，第一轮还没跑完（写盘距今 {}）", ms(write_age))
        } else {
            format!(
                "在跑：第 {} 轮，写盘距今 {}，自报 tick 距今 {}",
                s.ticks,
                ms(write_age),
                ms(tick_age),
            )
        };
    }
    l
}

/// 时间戳是否一轮都没动。**只有记了非零间隔时才敢这么判**：间隔 0 的两轮本来就可能落在
/// 同一毫秒里，那是正常的，不是仪器坏了。
fn frozen(s: &Status) -> bool {
    if s.interval_ms.unwrap_or(0) == 0 {
        return false;
    }
    match &s.history {
        Some(h) if h.len() >= 2 => h.iter().skip(1).all(|t| t.now_ms == h[0].now_ms),
        _ => false,
    }
}

/// 本模块唯一的读盘入口：拿状态文件 + 它的写入时刻，出读数。
pub fn probe(path: &Path, now_ms: i64) -> Liveness {
    let written_ms = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64);
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            let why = path.exists().then(|| format!("状态文件读不出：{e}"));
            return assess(None, why, &path.to_string_lossy(), written_ms, now_ms);
        }
    };
    match Status::parse(&text) {
        Ok(s) => assess(Some(s), None, &path.to_string_lossy(), written_ms, now_ms),
        Err(e) => assess(
            None,
            Some(format!("状态文件解析不过：{e}")),
            &path.to_string_lossy(),
            written_ms,
            now_ms,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_with_history(n: usize, base_ms: i64, step: i64, iv: u64) -> Status {
        let hist: Vec<Tick> = (0..n)
            .map(|i| Tick {
                now_ms: base_ms + step * i as i64,
                files: 10 + i,
                changed: 1,
                skipped: 2,
                failed: 0,
                unreadable: 1,
            })
            .collect();
        Status {
            device: "guard".into(),
            pid: 4242,
            running: true,
            ticks: n as u64,
            tracked: 7,
            files_seen: 100,
            handled: 9,
            quarantined: 1,
            human_kept: 0,
            failed: 0,
            unreadable: 2,
            changed_last: 1,
            skipped_last: 2,
            last_now_ms: base_ms + step * n.saturating_sub(1) as i64,
            stopped: "running".into(),
            roots: vec!["C:/watch".into()],
            gen: Some(3),
            unclean: Some(1),
            interval_ms: Some(iv),
            history: Some(hist),
            prev_pid: Some(111),
            prev_last_now_ms: Some(base_ms - 5_000),
            cfp: Some("e".repeat(64)),
            cver: Some("1.1.4026531845".into()),
            model: Some("gbdt-vec3@7+cal@3".into()),
            att_th: Some(184),
            reported: Some(true),
        }
    }

    #[test]
    fn the_status_file_round_trips_byte_for_byte() {
        let s = status_with_history(4, 1_000, 100, 100);
        let j = s.to_json();
        let back = Status::parse(&j).expect("读回自己写的状态文件");
        assert_eq!(s, back, "读写两侧键名/键序漂了：{j}");
        assert_eq!(
            j,
            back.to_json(),
            "同一份状态写出两种字节就没有'同一份状态'可谈"
        );
    }

    /// 「改名被挡、但直接重写能成」那一支（Windows 上读侧不授出删除权）在单测里**造不出来**
    /// —— 造它需要第二个真实把手，所以那一支由 `tools/alive_check.py` 的 I 段用 `CreateFileW`
    /// 亲自压住文件来验。不要在单测里假装能触发它，那只会测出一个自己编的前提。
    #[test]
    fn a_status_file_that_cannot_be_written_fails_loudly_and_leaves_no_tmp() {
        let d = std::env::temp_dir().join(format!("r6alive-writeto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("建临时目录");
        // 目标位置被一个**目录**占住：改名进不去，直接截断重写也进不去 ⇒ 必须 Err。
        let blocked = d.join("guard.status.json");
        std::fs::create_dir(&blocked).expect("用目录占住状态文件路径");
        let s = status_with_history(2, 1_000, 100, 100);
        let e = s
            .write_to(&blocked)
            .expect_err("两条路都堵 ⇒ 必须返回 Err，不许报 Ok");
        assert!(
            !tmp_path(&blocked).exists(),
            "没换成名字的临时文件留在盘上就是垃圾（下一轮还会再写一份）：{e}"
        );
        assert!(blocked.is_dir(), "失败的那次写盘不该动目标");
        // 正控：同一个入口写到正常路径必须成 —— 否则"必须失败"那条断言什么也没排除。
        let good = d.join("good.status.json");
        s.write_to(&good).expect("正常路径必须写得进去");
        assert_eq!(Status::load(&good).unwrap().unwrap().ticks, 2);
        assert!(!tmp_path(&good).exists(), "成功路径不该留下临时兄弟");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_live_loop_is_live_and_carries_a_real_denominator() {
        // 5 轮、间隔 100ms、每轮准点：分母是 4 个间隔，不是"5 轮"。
        let s = status_with_history(5, 1_000, 100, 100);
        let l = assess(Some(s), None, "x", Some(1_400), 1_500);
        assert_eq!(l.state, state::LIVE, "{}", l.reason);
        assert_eq!(l.gaps, 4);
        assert_eq!(
            l.heartbeat.den,
            4,
            "分母必须是间隔数：{}",
            l.heartbeat.line()
        );
        assert_eq!(l.heartbeat.num, 4);
        assert_eq!(l.window_ticks, 5);
        assert_eq!(l.gap_median_ms, 100);
        assert!(!l.conclusive(), "4 个间隔 < 门 10 ⇒ 不许印成结论");
    }

    #[test]
    fn blind_is_blind_whether_the_disk_or_the_clock_stopped_reporting() {
        let s = status_with_history(12, 100_000, 100, 100);
        // 盘上早就不写了：写入时刻距今 10 分钟。
        let disk = assess(
            Some(s.clone()),
            None,
            "x",
            Some(100_400 - BLIND_MS - 1),
            100_400,
        );
        assert_eq!(disk.state, state::BLIND);
        assert!(disk.reason.contains("没写"), "{}", disk.reason);
        // 还在写，但自报的每一轮时刻都停在 60 秒以前。
        let mut stale_clock = s.clone();
        stale_clock.last_now_ms = 100_400 - BLIND_MS - 1;
        let clock = assess(Some(stale_clock), None, "x", Some(100_400), 100_400);
        assert_eq!(clock.state, state::BLIND, "{}", clock.reason);
        assert_ne!(
            disk.reason, clock.reason,
            "两种停摆必须给两种说法，否则处置会做错"
        );
    }

    #[test]
    fn a_frozen_clock_is_the_instrument_failing_not_the_guard() {
        // M8-11 开工时实测到的那一条：每轮都写文件，时间戳一个都不动。
        let mut s = status_with_history(6, 1_000, 0, 100);
        s.last_now_ms = 1_000;
        let l = assess(Some(s), None, "x", Some(1_000), 1_000);
        assert_eq!(l.state, state::FROZEN, "{}", l.reason);
        assert!(state::action(l.state).contains("不可信"));
    }

    #[test]
    fn zero_interval_never_gets_flagged_as_frozen() {
        // 脚本模式（interval 0）里两轮落在同一毫秒是正常的，那不是仪器坏了。
        let mut s = status_with_history(6, 1_000, 0, 0);
        s.last_now_ms = 1_000;
        let l = assess(Some(s), None, "x", Some(1_000), 1_000);
        assert_eq!(l.state, state::LIVE, "{}", l.reason);
        assert_eq!(
            l.heartbeat.den, 0,
            "没有节律可核对 ⇒ 这一条是没测，不是全不合格"
        );
    }

    #[test]
    fn missing_unreadable_and_legacy_are_three_different_states() {
        let m = assess(None, None, "x", None, 1_000);
        assert_eq!(m.state, state::MISSING);
        let u = assess(
            None,
            Some("状态文件解析不过：缺键 device".into()),
            "x",
            None,
            1_000,
        );
        assert_eq!(u.state, state::UNREADABLE);
        assert_ne!(m.reason, u.reason);
        // 老格式：新键一个都不在 ⇒ 采样与代数都报"没测"，不许读成 0 轮 / 第 0 代
        let legacy = Status {
            device: "guard".into(),
            pid: 1,
            running: false,
            ticks: 3,
            stopped: "once".into(),
            ..Default::default()
        };
        let l = assess(Some(legacy), None, "x", Some(1_000), 1_000);
        assert_eq!(l.state, state::CLOSED);
        assert_eq!(l.gaps, 0);
        assert!(l.text().contains("这一条没测"), "{}", l.text());
        assert!(l.json().contains("\"history_recorded\":false"));
        assert!(l.json().contains("\"gen\":null"), "缺键不许写成 0 代");
    }

    #[test]
    fn stalled_ticks_lower_the_numerator_without_changing_the_state() {
        // 4 个间隔里有一个卡了 8 倍间隔：读数要掉，但"在不在跑"仍是"在跑"。
        let mut s = status_with_history(5, 1_000, 100, 100);
        let h = s.history.as_mut().unwrap();
        h[3].now_ms = 2_800;
        h[4].now_ms = 2_900;
        s.last_now_ms = 2_900;
        let l = assess(Some(s), None, "x", Some(2_900), 2_900);
        assert_eq!(l.state, state::LIVE, "{}", l.reason);
        assert_eq!(l.gaps, 4);
        assert_eq!(l.heartbeat.num, 3, "卡住那一轮必须进分母不进分子");
        assert_eq!(l.gap_max_ms, 1_600, "100,100,1600,100 ⇒ 最大 1600");
    }

    #[test]
    fn an_unclean_predecessor_shows_up_as_blind_time_estimate() {
        let s = status_with_history(12, 10_000, 100, 100);
        let l = assess(Some(s), None, "x", Some(10_000), 11_100);
        assert_eq!(
            l.blind_prev_ms,
            Some(11_100 - 5_000),
            "上一代自报最后时刻距今"
        );
        assert_eq!(l.status.as_ref().and_then(|s| s.unclean), Some(1));
    }

    #[test]
    fn a_status_file_missing_a_required_key_is_unreadable_not_zero() {
        let j = "{\"pid\":1,\"running\":true,\"ticks\":3,\"stopped\":\"running\"}";
        let e = Status::parse(j).expect_err("缺一半键的文件必须读不过");
        assert!(e.contains("缺键"), "{e}");
        // 类型不对同样不许猜
        let j2 = status_with_history(2, 1_000, 100, 100)
            .to_json()
            .replace("\"ticks\":2", "\"ticks\":\"2\"");
        let e2 = Status::parse(&j2).expect_err("类型不对必须报错");
        assert!(e2.contains("ticks"), "{e2}");
    }

    /// M9-10：装载自报的四个键**允许缺**，缺了读成 `None`（老格式），而 `None` 不许被读成
    /// "没带内容 / 阈值 0‰"。这一条测的是读侧最容易被写错的两个方向：缺键 ⇒ 假造一种能力，
    /// 与把缺键说成"这台机器在用裸引擎" ⇒ 假造一个事实。
    #[test]
    fn a_legacy_status_without_the_self_report_stays_unmeasured() {
        let legacy = r#"{"device":"guard","pid":1,"running":false,"ticks":3,"tracked":0,
            "files_seen":0,"handled":0,"quarantined":0,"human_kept":0,"failed":0,"unreadable":0,
            "changed_last":0,"skipped_last":0,"last_now_ms":0,"stopped":"once","roots":[]}"#;
        let s = Status::parse(legacy).expect("老格式该照常能读");
        assert_eq!(s.cfp, None);
        assert_eq!(s.cver, None);
        assert_eq!(s.model, None);
        assert_eq!(s.att_th, None);
        assert_eq!(
            s.reported, None,
            "键不在 = 这个构建没有自报能力，与\"报了空\"是两件事"
        );
        let l = assess(Some(s), None, "x", Some(1_000), 1_000);
        // 屏幕上出现的必须是"没测到"，而不是空串、0 代或"裸引擎"这种断言
        let t = l.text();
        assert!(t.contains("没测到（老格式没有自报）"), "{t}");
        assert!(!t.contains("裸引擎"), "{t}");
        assert!(!t.contains("一项内容都没带"), "{t}");
        assert!(l.json().contains("\"cfp\":null"), "{}", l.json());
        assert!(l.json().contains("\"att_th\":null"), "{}", l.json());
        // 正控 A：有自报、内容空、装了模型而**没有主张** ⇒ 该行该说"没带/没有"，还要把
        // §8.1aan 那一站的后果原样带出来，并且不许再说"没测到"
        let mut bare = status_with_history(2, 1_000, 100, 100);
        bare.cfp = None;
        bare.cver = None;
        bare.model = Some("gbdt-vec3@7+cal@3".into());
        bare.att_th = None;
        let tb = assess(Some(bare.clone()), None, "x", Some(1_000), 1_000).text();
        assert!(tb.contains("一项内容都没带"), "{tb}");
        assert!(tb.contains("停在询问档 V2"), "{tb}");
        assert!(
            !tb.contains("没测到"),
            "报了空却写成未知 = 把量到的读数降回未知：{tb}"
        );
        // 而"没有模型在场"的那一代，不该被套用"停在 V2"那句只对"有模型没主张"成立的话
        bare.model = None;
        let tn = assess(Some(bare), None, "x", Some(1_000), 1_000).text();
        assert!(tn.contains("没有模型在场"), "{tn}");
        assert!(!tn.contains("停在询问档 V2"), "{tn}");
        // 正控 B：写了的那一份要原样读得回来（同一批键，值在场）
        let reported = status_with_history(2, 1_000, 100, 100);
        let l2 = assess(Some(reported), None, "x", Some(1_000), 1_000);
        assert!(l2.text().contains("eeeeeeeeeeee"), "{}", l2.text());
        assert!(l2.text().contains("阈值 184‰"), "{}", l2.text());
        assert!(l2.json().contains("\"reported\":true"), "{}", l2.json());
    }

    #[test]
    fn every_state_names_a_different_action_for_the_operator() {
        let acts: Vec<&str> = state::ALL.iter().map(|s| state::action(s)).collect();
        let mut uniq = acts.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(acts.len(), uniq.len(), "六个状态该有六种处置：{acts:?}");
        assert_eq!(state::ALL.len(), 6);
    }
}
