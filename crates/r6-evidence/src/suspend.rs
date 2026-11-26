//! 进程挂起的**可对帐与时限腿**（报告 §8.4 G4 的悬空部分）。
//!
//! # 为什么挂起也要进这本账
//!
//! 隔离/终止/防火墙阻断都进主账本，唯独"把进程冻住"曾只活在看门狗的内存里：进程被冻着，
//! 账上没有任何一行，重启后没人知道该恢复谁。那不是"少记一笔"，而是**账实分叉** ——
//! 账上看不出这台机器上压着一个挂起，恢复动作也就没有可核对的依据（与 I2/I3 同一条纪律）。
//!
//! # 配对口径：主键相同，不用 PID 猜
//!
//! 挂起行的主键是固证文件的 sha256；恢复行**沿用同一个主键**（并额外写
//! `detail.suspend_seq`），于是 `ProcessSuspend` 与 `ProcessResume` 是同一对象上的两行。
//! 历史上 `flood --resume` 会为恢复另算一份固证、主键必然不同 —— 那种行在这里**不被**
//! 当作已恢复：按 PID 配对会在 PID 复用后把一次新的挂起读成"早就解除了"，
//! 而那次挂起可能真的还压着。宁可报"算不了"，也不猜。
//!
//! 进程在恢复到期前自己退出时，恢复动作会失败。这条失败只有在**核对过进程已不在**
//! 之后才允许以 `terminal=true` 记入 [`Action::ActionFailed`]；它同样能闭环，
//! 因为"挂起随进程结束"是一个可验证的终态，而不是一次成功的恢复。
//!
//! 纯函数：不读时钟、不碰进程、不写账。动作由调用方执行并写回同一本账。

use crate::{Action, Ledger};

/// 一条仍未解除的挂起。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSuspend {
    pub pid: u32,
    /// 挂起行的行号与主键（恢复行沿用同一主键）。
    pub seq: u64,
    pub at_ms: i64,
    pub subject: String,
    pub threads: usize,
    /// 挂起时的镜像路径。恢复前必须用它核对 PID 没有被复用。
    pub image: Option<String>,
    /// 挂起时的固证文件。恢复行引用同一个文件，不另造一份。
    pub incident: Option<String>,
    /// `None` = 当时没给时限：一直挂着，直到有人显式恢复。
    pub expires_at_ms: Option<i64>,
}

impl OpenSuspend {
    pub fn permanent(&self) -> bool {
        self.expires_at_ms.is_none()
    }

    pub fn line(&self, now_ms: i64) -> String {
        let what = self.image.as_deref().unwrap_or("<镜像未记录>");
        match self.expires_at_ms {
            Some(e) if e <= now_ms => format!(
                "第 {} 行 已到期 {}ms：pid={} {}（仍挂着，等恢复）",
                self.seq,
                now_ms - e,
                self.pid,
                what
            ),
            Some(e) => format!(
                "第 {} 行 仍挂着，剩余 {}ms：pid={} {}",
                self.seq,
                e - now_ms,
                self.pid,
                what
            ),
            None => format!(
                "第 {} 行 **无时限**（直到显式恢复）：pid={} {}",
                self.seq, self.pid, what
            ),
        }
    }
}

/// 一次账本扫描的结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    /// 还没被终态行覆盖的挂起（含已到期的 —— 到期不等于已恢复）。
    pub open: Vec<OpenSuspend>,
    /// 已到期待恢复的（`open` 的子集）。
    pub due: Vec<OpenSuspend>,
    /// 已被恢复行/已核实的终态失败行闭环的挂起行数。
    pub closed: usize,
    /// 缺 `detail.pid` 的挂起行数：算不了，但不静默丢掉。
    pub unjoinable: usize,
}

fn pid_of(detail: &r6_types::json::JsonValue) -> Option<u32> {
    detail
        .get("pid")
        .and_then(|v| v.as_i64().ok())
        .and_then(|i| u32::try_from(i).ok())
        .filter(|p| *p > 0)
}

fn num_of(detail: &r6_types::json::JsonValue, key: &str) -> Option<i64> {
    detail.get(key).and_then(|v| v.as_i64().ok())
}

fn str_of(detail: &r6_types::json::JsonValue, key: &str) -> Option<String> {
    detail
        .get(key)
        .and_then(|v| v.as_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn terminal_of(detail: &r6_types::json::JsonValue) -> bool {
    matches!(
        detail.get("terminal"),
        Some(r6_types::json::JsonValue::Bool(true))
    )
}

/// 这一行能不能闭环一条挂起？返回 `Some(挂在第几行)`。
///
/// 只有两种行算数：
/// - `ProcessResume`：恢复动作真的执行了；
/// - `ActionFailed` 且 `attempted=flood-resume`、`terminal=true`：核对过进程已不在，
///   挂起随进程结束。`terminal=false` 的失败**不**闭环 —— 下一轮还要重试。
fn closing_seq(s: &crate::Sealed, suspend_seq: u64, subject: &str) -> Option<u64> {
    let closes = match s.entry.action {
        Action::ProcessResume => true,
        Action::ActionFailed => {
            str_of(&s.entry.detail, "attempted").as_deref() == Some("flood-resume")
                && terminal_of(&s.entry.detail)
        }
        _ => false,
    };
    if !closes || s.seq <= suspend_seq {
        return None;
    }
    let by_seq = num_of(&s.entry.detail, "suspend_seq")
        .and_then(|v| u64::try_from(v).ok())
        .is_some_and(|v| v == suspend_seq);
    let by_subject = s.entry.subject == subject;
    (by_seq || by_subject).then_some(s.seq)
}

/// 扫一遍账本：还挂着谁、谁到期了。**纯函数。**
pub fn scan(ledger: &Ledger, now_ms: i64) -> Scan {
    let terminals: Vec<&crate::Sealed> = ledger
        .entries()
        .iter()
        .filter(|s| {
            s.entry.action == Action::ProcessResume
                || (s.entry.action == Action::ActionFailed
                    && str_of(&s.entry.detail, "attempted").as_deref() == Some("flood-resume"))
        })
        .collect();

    let mut scan = Scan::default();
    for s in ledger.entries() {
        if s.entry.action != Action::ProcessSuspend {
            continue;
        }
        let Some(pid) = pid_of(&s.entry.detail) else {
            scan.unjoinable += 1;
            continue;
        };
        if terminals
            .iter()
            .any(|t| closing_seq(t, s.seq, &s.entry.subject).is_some())
        {
            scan.closed += 1;
            continue;
        }
        let expires = num_of(&s.entry.detail, "expires_at_ms");
        let open = OpenSuspend {
            pid,
            seq: s.seq,
            at_ms: s.entry.ts_ms,
            subject: s.entry.subject.clone(),
            threads: num_of(&s.entry.detail, "threads")
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            image: str_of(&s.entry.detail, "image"),
            incident: str_of(&s.entry.detail, "incident"),
            expires_at_ms: expires,
        };
        if expires.is_some_and(|e| e <= now_ms) {
            scan.due.push(open.clone());
        }
        scan.open.push(open);
    }
    scan
}

/// 某个 PID 最近一条仍未解除的挂起。`flood --resume` 用它复用主键并核对镜像。
pub fn pending_for_pid(ledger: &Ledger, pid: u32) -> Option<OpenSuspend> {
    scan(ledger, i64::MAX)
        .open
        .into_iter()
        .rev()
        .find(|s| s.pid == pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Entry;
    use r6_types::json::JsonValue;

    const SUBJ: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const IMG: &str = r"C:\Users\me\AppData\Local\Temp\x.exe";

    fn suspend(l: &mut Ledger, pid: u32, subject: &str, ttl: Option<i64>) -> u64 {
        let mut pairs = vec![
            ("pid", JsonValue::int(pid as i64)),
            ("threads", JsonValue::int(3)),
            ("image", JsonValue::str(IMG)),
            ("incident", JsonValue::str(r"C:\vault\incidents\a.json")),
        ];
        if let Some(t) = ttl {
            pairs.push(("ttl_ms", JsonValue::int(t)));
            pairs.push(("expires_at_ms", JsonValue::int(1_000 + t)));
        }
        l.append(Entry::new(
            Action::ProcessSuspend,
            1_000,
            subject,
            JsonValue::obj(pairs),
        ))
        .expect("入账")
        .seq
    }

    fn resume(l: &mut Ledger, subject: &str, suspend_seq: Option<u64>, ts: i64) {
        let mut pairs = vec![
            ("pid", JsonValue::int(42)),
            ("threads", JsonValue::int(3)),
            ("via", JsonValue::str("ttl")),
        ];
        if let Some(s) = suspend_seq {
            pairs.push(("suspend_seq", JsonValue::int(s as i64)));
        }
        l.append(Entry::new(
            Action::ProcessResume,
            ts,
            subject,
            JsonValue::obj(pairs),
        ))
        .expect("入账");
    }

    fn failed(l: &mut Ledger, subject: &str, terminal: bool) {
        l.append(Entry::new(
            Action::ActionFailed,
            2_000,
            subject,
            JsonValue::obj(vec![
                ("attempted", JsonValue::str("flood-resume")),
                ("pid", JsonValue::int(42)),
                ("why", JsonValue::str("进程已退出")),
                ("terminal", JsonValue::Bool(terminal)),
            ]),
        ))
        .expect("入账");
    }

    #[test]
    fn a_suspend_without_ttl_is_open_and_permanent_not_due() {
        let mut l = Ledger::new();
        suspend(&mut l, 42, SUBJ, None);
        let s = scan(&l, 9_999_999);
        assert_eq!(s.open.len(), 1);
        assert!(s.open[0].permanent());
        assert!(s.due.is_empty(), "没给时限的挂起永远不该被算成「该恢复」");
        assert_eq!(s.closed, 0);
    }

    #[test]
    fn a_suspend_with_ttl_becomes_due_only_after_expiry() {
        let mut l = Ledger::new();
        suspend(&mut l, 42, SUBJ, Some(500));
        assert!(scan(&l, 1_499).due.is_empty(), "还没到期就恢复是抖动");
        assert_eq!(scan(&l, 1_500).due.len(), 1, "到期时刻本身算到期");
    }

    #[test]
    fn a_resume_with_the_same_subject_closes_the_suspend() {
        let mut l = Ledger::new();
        let seq = suspend(&mut l, 42, SUBJ, Some(500));
        resume(&mut l, SUBJ, Some(seq), 2_000);
        let s = scan(&l, 3_000);
        assert!(s.open.is_empty());
        assert!(s.due.is_empty());
        assert_eq!(s.closed, 1);
    }

    #[test]
    fn a_legacy_resume_with_a_different_subject_does_not_close_anything() {
        // 这一条是这层的核心风险：旧的 `flood --resume` 另算一份固证，主键必然不同。
        // 按 PID 猜配对会把一次**新的**挂起读成早已解除 —— 那个错看起来是安全的。
        let mut l = Ledger::new();
        suspend(&mut l, 42, SUBJ, Some(500));
        resume(&mut l, OTHER, None, 2_000);
        let s = scan(&l, 3_000);
        assert_eq!(s.open.len(), 1, "主键不同就不算配到对，不许用 PID 猜");
        assert_eq!(s.closed, 0);
    }

    #[test]
    fn a_resume_does_not_close_a_later_suspend() {
        let mut l = Ledger::new();
        let first = suspend(&mut l, 42, SUBJ, None);
        resume(&mut l, SUBJ, Some(first), 2_000);
        let second = suspend(&mut l, 43, SUBJ, None);
        let s = scan(&l, 3_000);
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].seq, second);
        assert_eq!(s.closed, 1);
    }

    #[test]
    fn a_failed_resume_only_closes_when_it_is_verified_terminal() {
        let mut l = Ledger::new();
        suspend(&mut l, 42, SUBJ, Some(500));
        failed(&mut l, SUBJ, false);
        assert_eq!(
            scan(&l, 3_000).open.len(),
            1,
            "没核实终态的失败必须留着重试"
        );

        let mut l2 = Ledger::new();
        suspend(&mut l2, 42, SUBJ, Some(500));
        failed(&mut l2, SUBJ, true);
        let s = scan(&l2, 3_000);
        assert!(s.open.is_empty(), "核实过进程已退出，挂起随进程结束");
        assert_eq!(s.closed, 1);
    }

    #[test]
    fn pending_for_pid_picks_the_latest_open_row() {
        let mut l = Ledger::new();
        suspend(&mut l, 7, SUBJ, None);
        let second = suspend(&mut l, 7, OTHER, None);
        let p = pending_for_pid(&l, 7).expect("有未解除的挂起");
        assert_eq!(p.seq, second);
        assert_eq!(p.subject, OTHER);

        resume(&mut l, OTHER, Some(second), 2_000);
        let p = pending_for_pid(&l, 7).expect("第一条还开着");
        assert_eq!(p.subject, SUBJ);
    }

    #[test]
    fn a_suspend_without_pid_is_counted_not_dropped() {
        let mut l = Ledger::new();
        l.append(Entry::new(
            Action::ProcessSuspend,
            1_000,
            SUBJ,
            JsonValue::obj(vec![("threads", JsonValue::int(1))]),
        ))
        .expect("入账");
        let s = scan(&l, 9_999);
        assert_eq!(s.unjoinable, 1, "缺 PID 的挂起行必须显形");
        assert!(s.open.is_empty());
    }
}
