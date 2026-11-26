//! 归因边（§8.4 **G12**）：一条判决行**源于哪条预警假设**。
//!
//! # 这条边原来缺在哪
//!
//! `r6-intel::observe` 的模块头早就写过它缺什么：隔离行的 `reason` 是**规则名**
//! （`Trojan:Win32/Ring6/…`），不是假设 id。规则名与假设之间没有任何数据上的联系 ——
//! 规则不带 ATT&CK 号（全仓库 `technique` 只出现在 `r6-intel` 的假设构造与 `warn` 子命令里），
//! 台账也不在判决路径上（`r6_intel` 只被 `cmd_warn` 引用）。所以"这次检出是因为那条预警"
//! 这句话**在账上无处可指**，而把规则名猜成假设 id 就是把一个编造的因果写进控制器。
//!
//! # 这里定的口径
//!
//! 不新造因果，只登记**已经能算出来的那个对应关系**：台账里每条开放假设都带着一个
//! `asset`（受影响的资产：路径、软件名+版本、角色）。一次判决的文件路径与某个 `asset`
//! 对得上（判据在 `r6_intel::observe::matches_asset`，与误报候选**共用同一份**），
//! 这条判决就**落在那条预警的射程里**。这句话是可以说出口的，因为它是按数据算出来的；
//! "这次检出是那条预警**引起的**"不能说出口，因为账上没有那个机制。
//!
//! # 四个状态，不许压成两个
//!
//! [`Hyp`] 能表达 `hit` / `none` / `unavailable` / **缺键**。把它们压掉任意一个都会读反：
//! - 压掉 `unavailable` ⇒ "台账打不开"长成"这次与预警无关"，而归因覆盖率会一路好看，
//!   直到有人拿这个数去关假设；
//! - 压掉缺键 ⇒ 加了这条边**之前**的历史行被算进分母，覆盖率凭空掉一截（那是记账口径
//!   变了，不是能力变了）；
//! - `n > 1` 不许消歧 ⇒ 多条都对得上时，写第一条当 handle、把条数留在 `hyp_n` 上。
//!   挑一条就是在编因果，而留一个数就只是承认这里还有人说得上话。
//!
//! # 为什么这个类型住在账本这一层
//!
//! 它是**一种新的账本足迹**，不是一个新 case：写侧有两个（`r6-cli` 的判决行、
//! `r6-response` 的隔离行），读侧有一个（`r6-evidence::metrics` 的覆盖率读数）。键名与键序
//! 定义在三个调用方都能取到的那一层，才不会各写一遍漂成三种写法。键序必须是代码写死的顺序
//! （账本正文进哈希，`detail` 的键序即规范化结果 —— 见 [`crate::Entry::body`]）。

use r6_types::json::JsonValue;

/// 台账在场、按资产对了一遍、没有任何开放假设对得上。这是真的"与预警无关"。
pub const NONE: &str = "none";
/// 台账读不出（文件坏了、解析失败）。**不是**"没有假设" —— 见模块头那条"不许压成两个"。
pub const UNAVAILABLE: &str = "unavailable";

/// 一条判决/隔离行所带的归因足迹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hyp {
    /// 命中的那条假设的 handle（`r6_intel::subject_of(id)`：对人写的假设 id 取 sha256，
    /// 与 `WarningDismiss` 行的主键同一把算法），或 [`NONE`] / [`UNAVAILABLE`]。
    pub handle: String,
    /// 人写的那条假设 id（只有命中时才有）。留着它是因为 handle 不可读，
    /// 而这一行将来要由人拿去对台账。
    pub id: Option<String>,
    /// 台账里对得上的开放假设**条数**。0 = none/unavailable；>1 = 歧义，没被消掉。
    pub n: usize,
}

impl Hyp {
    pub fn none() -> Self {
        Self {
            handle: NONE.to_string(),
            id: None,
            n: 0,
        }
    }

    pub fn unavailable() -> Self {
        Self {
            handle: UNAVAILABLE.to_string(),
            id: None,
            n: 0,
        }
    }

    /// 命中。`handle` 必须是 `r6_intel::subject_of(id)` 算出来的那个数，调用方负责；
    /// 这里不重算，因为账本这一层不该知道"handle 是怎么来的"（它由预警环定义）。
    pub fn hit(handle: impl Into<String>, id: impl Into<String>, n: usize) -> Self {
        Self {
            handle: handle.into(),
            id: Some(id.into()),
            n,
        }
    }

    pub fn is_hit(&self) -> bool {
        self.n > 0 && self.id.is_some()
    }

    /// 状态而不是字符串比较：读侧（`metrics` 的四态计数）与写侧（CLI）都从这里问，
    /// 免得两边各抄一遍 `"none"` 字面量 —— 抄错一处不会编译失败，只会让某一类行
    /// 安静地不进任何桶。
    pub fn is_none_state(&self) -> bool {
        self.handle == NONE
    }

    pub fn is_unavailable(&self) -> bool {
        self.handle == UNAVAILABLE
    }

    /// 写侧：进 `detail` 的键（键序固定，跟在调用方原有键之后）。
    ///
    /// 没命中时**不写** `hyp_id`/`hyp_n`：把 `hyp_n=0` 写进每一行不会多告诉我们什么，
    /// 而"这个键在场与否"本身就是状态的一部分（读侧靠它区分"没命中"与"这行来自旧版本"）。
    pub fn pairs(&self) -> Vec<(&'static str, JsonValue)> {
        let mut v = vec![("hyp", JsonValue::str(self.handle.clone()))];
        if let Some(id) = &self.id {
            v.push(("hyp_id", JsonValue::str(id.clone())));
            v.push(("hyp_n", JsonValue::int(self.n as i64)));
        }
        v
    }

    /// 读侧：从一行 `detail` 取出归因足迹。`None` = 这一行**没有**这条边（加这条边之前的
    /// 历史行，或不是判决/隔离那一类的行）。
    ///
    /// 键值不是 `none`/`unavailable`/一个 handle 三种合法形态之一时（空串就是这种），
    /// 读成 [`UNAVAILABLE`] 而不是 [`NONE`]：那是一行被改坏过的账，把它读成"查过、没对上"
    /// 就是让坏行去填充那个"与预警无关"的桶。
    pub fn of(detail: &JsonValue) -> Option<Self> {
        let h = detail.get("hyp").and_then(|j| j.as_str().ok())?;
        if h == NONE {
            return Some(Self::none());
        }
        if h == UNAVAILABLE || h.is_empty() {
            return Some(Self::unavailable());
        }
        // handle 必须是能进账本主键的那种形状：`subject_of(id)` 是 sha256 十六进制，
        // 台账行的主键就是它。一个不是 64 位十六进制的"handle"指不回任何台账行 ——
        // 那不是命中，那是这条边没连上（读成命中的话，覆盖率会在账本写坏时反而升高）。
        if !crate::is_hex64(h) {
            return Some(Self::unavailable());
        }
        let id = detail
            .get("hyp_id")
            .and_then(|j| j.as_str().ok())
            .map(|s| s.to_string());
        let n = detail
            .get("hyp_n")
            .and_then(|j| j.as_i64().ok())
            .map(|n| n.max(0) as usize)
            .unwrap_or(1);
        // handle 在场而 id/条数缺：那是手改过的行，或者写侧被人改坏了一半。
        // 宁可当成 unavailable（读数里出现它就该有人来查），不许默认成"命中一条但说不清哪条"。
        let Some(id) = id else {
            return Some(Self::unavailable());
        };
        Some(Self {
            handle: h.to_string(),
            id: Some(id),
            n: n.max(1),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(pairs: Vec<(&'static str, JsonValue)>) -> JsonValue {
        JsonValue::obj(pairs)
    }

    #[test]
    fn hit_writes_handle_id_and_count_in_that_order() {
        let h = Hyp::hit("a".repeat(64), "WH-001", 2);
        let p = h.pairs();
        assert_eq!(
            p.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            vec!["hyp", "hyp_id", "hyp_n"],
            "键序就是规范化结果，漂一次账本哈希就变"
        );
        let back = Hyp::of(&obj(p)).expect("刚写的键读得回来");
        assert_eq!(back, h, "写侧与读侧必须共用同一份口径");
    }

    #[test]
    fn none_and_unavailable_are_different_states_and_never_default_into_each_other() {
        for h in [Hyp::none(), Hyp::unavailable()] {
            assert!(!h.is_hit(), "{h:?} 不该被读成命中");
            let d = obj(h.pairs());
            assert_eq!(Hyp::of(&d).expect("两个状态都读得回来"), h);
        }
        // 关键的一条：unavailable 不等于 none。把"台账打不开"算进"与预警无关"，
        // 归因覆盖率就会在台账坏掉的时候反而变好。
        assert_ne!(
            Hyp::of(&obj(Hyp::unavailable().pairs())),
            Hyp::of(&obj(Hyp::none().pairs()))
        );
    }

    #[test]
    fn a_row_without_the_key_is_absent_not_unmatched() {
        // 加这条边之前的历史行：分母里必须能把它剔出去，否则覆盖率一掉，
        // 读的人以为检测能力变了，其实是记账口径变了。
        let old = obj(vec![("path", JsonValue::str("C:/x"))]);
        assert_eq!(
            Hyp::of(&old),
            None,
            "缺键要读成『这条边不存在』，不是『没对上』"
        );
        // 空串不是三个合法取值之一：那是一行坏账，落进 unavailable 而不是 none。
        let bad = obj(vec![("hyp", JsonValue::str(String::new()))]);
        assert_eq!(Hyp::of(&bad), Some(Hyp::unavailable()));
    }

    #[test]
    fn a_handle_without_an_id_is_not_a_hit() {
        // handle 写了、id 没写：那不是"命中一条说不清哪条"，那是一行被改坏过的账。
        let d = obj(vec![("hyp", JsonValue::str("f".repeat(64)))]);
        assert_eq!(Hyp::of(&d), Some(Hyp::unavailable()));
    }
}
