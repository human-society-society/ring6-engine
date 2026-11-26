//! 临时处置的**时限腿**（报告 §8.4 G4 / G7：没有时限的临时处置，和永久处置在账上长得一样）。
//!
//! # 为什么这条必须是"从账本算"而不是"另开一张表"
//!
//! 隔离区目录里那份 `index.jsonl` 是唯一被审计过的动作记录（I6）。时限如果存在第二个地方
//! （比如一个 `ttl.json`），就会出现两件真相：账本说"挡着"，TTL 表说"到期了"，而到底哪条
//! 规则此刻真的在防火墙里，谁也不知道。所以这里只做一件事：**读账本，算出还压着什么、
//! 什么到期该解除**。解除这个动作本身仍由调用方执行，并且**再写回同一本账**。
//!
//! # join 的口径（这是这一层最容易骗自己的地方）
//!
//! 一条 `NetworkBlock` 行与它后来的 `NetworkUnblock` 行**主键不同**：前者是证据包哈希、
//! 后者是规则名的哈希。所以不能按 subject 配对 —— 按 subject 配对的结果是"永远没有解除过"，
//! 而那是一个**看起来安全**的错。真正两边都带、且由镜像路径确定性导出的字段是
//! `detail.image`，这里就用它当抓手。抓手只解决"配到哪个镜像"，还差"配到哪一次"：
//! 同一镜像会被反复挡、反复解，所以一笔解除只作废**账本顺序在它之前**的阻断行 ——
//! 反过来的话，"解除之后又挡上"的那条会被读成已经不在了，而它真的还压在防火墙上
//! （本轮实测撞上过一次，见 `a_release_does_not_retroactively_clear_a_later_block`）。
//!
//! 拿不到抓手的行（`detail.image` 缺失或为 null）**不静默丢弃**：它们进 [`Scan::unjoinable`]，
//! 由调用方打印出来。"有几条我算不了"必须是可见的，否则这层的输出会被读成完整的账。

use crate::{Action, Ledger};

/// 一条还在生效的临时处置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Active {
    /// 抓手（本机镜像路径）。解除时按它重建规则名。
    pub image: String,
    /// 入账那行的行号与时刻。
    pub seq: u64,
    pub at_ms: i64,
    /// 到期时刻；`None` = **当时没给时限**，即永久，直到有人显式撤销。
    pub expires_at_ms: Option<i64>,
}

impl Active {
    pub fn permanent(&self) -> bool {
        self.expires_at_ms.is_none()
    }
    pub fn line(&self, now_ms: i64) -> String {
        match self.expires_at_ms {
            Some(e) if e <= now_ms => format!(
                "第 {} 行 已到期 {}ms：{}（挡的还是这台机器上的出/入站两条）",
                self.seq,
                now_ms - e,
                self.image
            ),
            Some(e) => format!(
                "第 {} 行 仍压着，剩余 {}ms：{}",
                self.seq,
                e - now_ms,
                self.image
            ),
            None => format!(
                "第 {} 行 **无时限**（永久，直到显式撤销）：{}",
                self.seq, self.image
            ),
        }
    }
}

/// 一次账本扫描的结果。三个列表的语义互斥且**并起来就是全部网络阻断行**。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    /// 还在生效的（含已到期的 —— 到期不等于已解除）。
    pub active: Vec<Active>,
    /// 已到期待解除的（active 的子集，单独给一份是为了让"该动手的"能一眼数出来）。
    pub due: Vec<Active>,
    /// 算不了的行数与原因（缺抓手）。
    pub unjoinable: usize,
    /// 被显式撤销行覆盖掉的阻断行数 —— 这个数不为零才说明"撤销"真的进了账。
    pub superseded: usize,
}

fn image_of(detail: &r6_types::json::JsonValue) -> Option<String> {
    match detail.get("image") {
        Some(r6_types::json::JsonValue::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn num_of(detail: &r6_types::json::JsonValue, key: &str) -> Option<i64> {
    detail.get(key).and_then(|v| v.as_i64().ok())
}

/// 把路径折成"同机同文件"的比较形：反斜杠统一、大小写统一、去掉 `\\?\` 前缀。
/// 这不是 Windows 路径规范的完整实现（8.3 短名、符号链接不在内），
/// 只用来回答"这两条记录说的是不是同一个文件"。
fn fold(p: &str) -> String {
    p.strip_prefix(r"\\?\")
        .unwrap_or(p)
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// 账本上关于这个镜像**原样记过**的那个串（取最近一条阻断行）。
///
/// # 为什么动手前必须回到账本取它
///
/// 规则名是 `Ring6-Block-<sha256(image) 前 16 位>` —— 对**字符串**取哈希，不是对文件取哈希。
/// 而 Windows 路径大小写不敏感：人打的 `C:\Foo\X.exe` 和账上记的 `C:\foo\x.exe` 说的是
/// 同一个文件，却会推出**两条不同的规则名**。
/// 后果不是"删不掉"那么简单：删除打空之后，复查去查的正是那两条不存在的名字，
/// 于是"不在"⇒ 撤销被记成**达成**，而真正的阻断规则还在防火墙上。
/// 这是一个会写进账本的假成功，所以这一层负责把它扭回来。
pub fn recorded_image(ledger: &Ledger, image: &str) -> Option<String> {
    let want = fold(image);
    ledger
        .entries()
        .iter()
        .rev()
        .filter(|s| s.entry.action == Action::NetworkBlock)
        .find_map(|s| {
            let rec = image_of(&s.entry.detail)?;
            (fold(&rec) == want).then_some(rec)
        })
}

/// 扫一遍账本，得出"此刻还压着什么 / 什么到期了"。**纯函数，不读时钟、不碰防火墙。**
///
/// 判定顺序：先收集每个镜像**最后一次**解除在链上的位置，再回头判断每条阻断行是否被覆盖。
///
/// 覆盖必须是**时序**的：`seq` 是账本自己的追加序（I6），比 `ts_ms` 可靠 —— 后者来自可被
/// `--now` 摆布的时钟。一条解除只作废它**之前**的阻断行。不按时间判的话，
/// "解除 → 又挡回去"这一串会被读成"两条都不在了"，而防火墙上第二条规则正压着 ——
/// 本轮实测就是这么撞上的（`superseded=2` 而 netsh 查得到规则）。
pub fn scan(ledger: &Ledger, now_ms: i64) -> Scan {
    let entries = ledger.entries();

    let mut released_at: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for s in entries {
        if s.entry.action == Action::NetworkUnblock {
            if let Some(img) = image_of(&s.entry.detail) {
                let e = released_at.entry(fold(&img)).or_insert(0);
                *e = (*e).max(s.seq);
            }
        }
    }

    let mut scan = Scan::default();
    for s in entries {
        if s.entry.action != Action::NetworkBlock {
            continue;
        }
        let Some(image) = image_of(&s.entry.detail) else {
            // 没有 image 的阻断行**不能说它不在**：它只是一条我们无法核对的记录。
            scan.unjoinable += 1;
            continue;
        };
        if released_at.get(&fold(&image)).is_some_and(|u| *u > s.seq) {
            scan.superseded += 1;
            continue;
        }
        // `expires_at_ms` 缺失 = 当时没给时限。这一件事**不许**被当成"永不过期"以外的任何解释，
        // 也不许被当成"已过期"——那会让人去解除一条本来就该长压的规则。
        let expires = num_of(&s.entry.detail, "expires_at_ms");
        let a = Active {
            image,
            seq: s.seq,
            at_ms: s.entry.ts_ms,
            expires_at_ms: expires,
        };
        if let Some(e) = expires {
            if e <= now_ms {
                scan.due.push(a.clone());
            }
        }
        scan.active.push(a);
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Entry;
    use r6_types::json::JsonValue;

    const IMG: &str = r"C:\Users\me\AppData\Roaming\x.exe";
    const SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const UNSHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn block(l: &mut Ledger, seq_ts: i64, ttl: Option<i64>, image: Option<&str>) {
        let mut pairs = vec![("rule", JsonValue::str("ring6-block-x"))];
        pairs.push((
            "image",
            image.map(JsonValue::str).unwrap_or(JsonValue::Null),
        ));
        if let Some(t) = ttl {
            pairs.push(("ttl_ms", JsonValue::int(t)));
            pairs.push(("expires_at_ms", JsonValue::int(seq_ts + t)));
        }
        l.append(Entry::new(
            Action::NetworkBlock,
            seq_ts,
            SHA,
            JsonValue::obj(pairs),
        ))
        .expect("入账");
    }

    fn unblock(l: &mut Ledger, seq_ts: i64, image: &str) {
        l.append(Entry::new(
            Action::NetworkUnblock,
            seq_ts,
            UNSHA,
            JsonValue::obj(vec![
                ("rule", JsonValue::str("ring6-block-x")),
                ("image", JsonValue::str(image)),
                ("via", JsonValue::str("manual")),
            ]),
        ))
        .expect("入账");
    }

    #[test]
    fn empty_ledger_has_nothing_active() {
        let s = scan(&Ledger::new(), 1_000);
        assert_eq!(s, Scan::default());
    }

    #[test]
    fn block_without_ttl_is_active_and_permanent_not_due() {
        let mut l = Ledger::new();
        block(&mut l, 100, None, Some(IMG));
        let s = scan(&l, 9_999_999);
        assert_eq!(s.active.len(), 1);
        assert!(
            s.active[0].permanent(),
            "缺 expires_at_ms 必须读作「无时限」"
        );
        assert!(s.due.is_empty(), "无时限的行永远不该变成「该解除」");
    }

    #[test]
    fn block_with_ttl_becomes_due_only_after_expiry() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG)); // 到期于 1500
        let early = scan(&l, 1_400);
        assert_eq!(early.active.len(), 1);
        assert!(early.due.is_empty(), "还没到期就解除是把临时遏制变成抖动");

        let late = scan(&l, 1_500);
        assert_eq!(late.due.len(), 1, "到期时刻本身算已到期（闭区间）");
        assert_eq!(
            late.active.len(),
            1,
            "到期≠已解除：它仍然压着，直到有人撤销并记账"
        );
    }

    #[test]
    fn unblock_supersedes_the_block_even_though_the_subjects_differ() {
        // 这条测试是这层的**全部风险**所在：两侧主键不同，按 subject 配对会得到"永远没解除过"。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        unblock(&mut l, 1_200, IMG);
        let s = scan(&l, 9_999);
        assert!(
            s.active.is_empty(),
            "已解除的不该再出现在「还压着」里：{:?}",
            s.active
        );
        assert_eq!(s.superseded, 1);
        assert!(s.due.is_empty());
    }

    #[test]
    fn unblock_matches_case_insensitively_on_the_image() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        unblock(&mut l, 1_200, &IMG.to_uppercase());
        assert!(scan(&l, 9_999).active.is_empty());
    }

    #[test]
    fn a_block_with_no_image_handle_is_counted_not_dropped() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), None);
        let s = scan(&l, 9_999);
        assert_eq!(
            s.unjoinable, 1,
            "缺抓手必须记账，不能被算成「没压着任何东西」"
        );
        assert!(s.active.is_empty());
        assert!(s.due.is_empty());
    }

    #[test]
    fn two_blocks_on_one_image_need_only_one_unblock_to_clear() {
        // 同一镜像被挡两次（两次遏制事件），解除是**按镜像**加规则名，一次就清掉两条。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        block(&mut l, 2_000, Some(500), Some(IMG));
        unblock(&mut l, 3_000, IMG);
        let s = scan(&l, 9_999);
        assert_eq!(s.superseded, 2);
        assert!(s.active.is_empty());
    }

    #[test]
    fn a_recorded_release_takes_the_row_out_of_due() {
        // 闭环检查：解除**入账**之后，下一轮扫描必须不再把它列为到期。
        // 这条不成立的话 `expire --apply` 会每轮重复解除同一镜像（幂等，但账上会堆一串假动作）。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        assert_eq!(scan(&l, 2_000).due.len(), 1, "到期了就该列出来");
        unblock(&mut l, 2_100, IMG);
        let after = scan(&l, 3_000);
        assert!(after.due.is_empty(), "已解除的还留在到期里 = 会重复动手");
        assert!(after.active.is_empty());
        assert_eq!(after.superseded, 1);
    }

    #[test]
    fn a_failed_release_leaves_the_row_due() {
        // 反方向：撤销没达成时产品路径写的是 `action-failed` 而**不是** network-unblock，
        // 所以这一行必须仍然算到期 —— 下一轮会重试。失败若被读成完成，隔离就悄悄失效了。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        l.append(Entry::new(
            Action::ActionFailed,
            2_100,
            SHA,
            JsonValue::obj(vec![
                ("attempted", JsonValue::str("unblock")),
                ("image", JsonValue::str(IMG)),
                ("why", JsonValue::str("需要管理员")),
            ]),
        ))
        .expect("入账");
        let s = scan(&l, 3_000);
        assert_eq!(s.due.len(), 1, "失败的撤销不构成 supersede");
        assert_eq!(s.superseded, 0);
    }

    #[test]
    fn a_release_does_not_retroactively_clear_a_later_block() {
        // 本轮实测撞到的：挡 → 解 → **又挡**。若"解"按镜像匹配而不看顺序，第二笔（还压在
        // 防火墙上的那条）会被读成已解除，于是时限腿报告"没事了"，而规则确实在。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        unblock(&mut l, 2_000, IMG);
        block(&mut l, 3_000, Some(500), Some(IMG));
        let s = scan(&l, 4_000);
        assert_eq!(s.active.len(), 1, "解除之后的新阻断必须重新算数");
        assert_eq!(s.superseded, 1, "只有解除**之前**那条算被覆盖");
        assert_eq!(s.due.len(), 1, "新那条也到期了，该被列出来解除");
    }

    #[test]
    fn active_line_distinguishes_permanent_remaining_and_overdue() {
        let a = Active {
            image: IMG.into(),
            seq: 7,
            at_ms: 0,
            expires_at_ms: None,
        };
        assert!(a.line(100).contains("无时限"));
        let b = Active {
            image: IMG.into(),
            seq: 8,
            at_ms: 0,
            expires_at_ms: Some(1_000),
        };
        assert!(b.line(900).contains("剩余 100ms"));
        assert!(b.line(1_000).contains("已到期"));
    }

    #[test]
    fn recorded_image_gives_back_the_ledgers_own_spelling() {
        // 这一条钉的是"假成功撤销"：规则名由镜像**字符串**哈希而来，
        // 所以动手前必须拿账上原样记的那个串，而不是人敲进来的那个。
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        let typed = IMG.to_uppercase();
        assert_ne!(typed, IMG, "夹具得真的是不同拼写，否则这条测试什么都没测");
        assert_eq!(recorded_image(&l, &typed).as_deref(), Some(IMG));
    }

    #[test]
    fn recorded_image_folds_separators_too() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        let slashed = IMG.replace('\\', "/");
        assert_eq!(recorded_image(&l, &slashed).as_deref(), Some(IMG));
    }

    #[test]
    fn recorded_image_picks_the_newest_block_row() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(r"C:\old\x.exe"));
        block(&mut l, 2_000, Some(500), Some(r"C:\OLD\x.exe"));
        assert_eq!(
            recorded_image(&l, r"c:\old\x.exe").as_deref(),
            Some(r"C:\OLD\x.exe"),
            "两条拼写折叠后一样，必须取最近那条 —— 规则名就是它推出来的"
        );
    }

    #[test]
    fn recorded_image_is_none_for_an_image_the_ledger_never_blocked() {
        let mut l = Ledger::new();
        block(&mut l, 1_000, Some(500), Some(IMG));
        assert_eq!(recorded_image(&l, r"D:\never\blocked.exe"), None);
    }
}
