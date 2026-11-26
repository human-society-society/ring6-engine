//! 许可记忆的落盘形态（往返）。
//!
//! # 三条硬规矩（与 `r6-intel::persist` 同一来源的纪律）
//!
//! 1. **键序写死**。`to_text()` 必须逐字节可重放：不经过哈希表，也不给调用方留"顺手加个键"的空间。
//! 2. **版本不符就拒绝**，不按本版本硬解。`scope` 的含义变了而形状没变时，硬解会把
//!    `Exact` 读成 `Signer` —— 那是把"放过一个文件"变成"放过一家厂商"，比读不出来坏得多。
//! 3. **任何一处不合形状就整本拒绝**，不做"能读多少算多少"。半份许可记忆比没有更危险：
//!    它会让人以为某些放行是被审过的。
//!
//! # 为什么第一行必须是配置行
//!
//! I13 要求四类可学习量"可关"。关这件事必须活得过进程重启，所以它是一条**写进文件**的状态，
//! 而不是一个命令行开关。代价是格式多一行；换来的是"我明明关掉了，重启又生效"不可能发生。
//! 空文件是唯一例外（= 全新的、开启的、零条许可）。

use super::{AdaptError, Grant, GrantStatus, Memory, Scope, MAX_GRANTS};
use r6_types::json::{parse, JsonValue};
use r6_types::verdict::ActionTier;

pub const CONSENT_VERSION: &str = "r6consent/1";

pub(crate) struct Row<'a> {
    line: usize,
    v: &'a JsonValue,
}

impl<'a> Row<'a> {
    /// 给同 crate 的另一本账（[`super::prevalence`]）复用。**共用的是"坏一行拒整本、拒绝必须带
    /// 行号"这条纪律**，不是共用字段名：许可行与观测行各自决定自己缺哪个键算坏。
    pub(crate) fn new(line: usize, v: &'a JsonValue) -> Self {
        Self { line, v }
    }

    pub(crate) fn bad(&self, why: impl std::fmt::Display) -> AdaptError {
        AdaptError::Malformed {
            line: self.line,
            why: why.to_string(),
        }
    }

    pub(crate) fn need(&self, k: &'static str) -> Result<&'a JsonValue, AdaptError> {
        self.v
            .get(k)
            .ok_or_else(|| self.bad(format_args!("缺少键 {k}（本模块写的每一行都有它）")))
    }

    pub(crate) fn text(&self, k: &'static str) -> Result<String, AdaptError> {
        let j = self.need(k)?;
        let s = j.as_str().map_err(|e| self.bad(e))?;
        Ok(s.to_string())
    }

    /// 允许为 null / 缺失的文本列。与 `text` 分开：观测行里"没有签名主体"是合法状态，
    /// 而"缺少 `signer` 键"是坏文件 —— 让调用方选，就不许一个兜底把两件事糊在一起。
    pub(crate) fn opt_text(&self, k: &'static str) -> Result<Option<String>, AdaptError> {
        match self.v.get(k) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(j) => Ok(Some(j.as_str().map_err(|e| self.bad(e))?.to_string())),
        }
    }

    pub(crate) fn num(&self, k: &'static str) -> Result<i64, AdaptError> {
        let j = self.need(k)?;
        j.as_i64().map_err(|e| self.bad(e))
    }

    pub(crate) fn opt_num(&self, k: &'static str) -> Result<Option<i64>, AdaptError> {
        match self.v.get(k) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(j) => Ok(Some(j.as_i64().map_err(|e| self.bad(e))?)),
        }
    }

    /// 允许为 null 的数值列（`seq` / `rv_seq`：收据没落账时就是 null）。
    fn maybe_num(&self, k: &'static str) -> Result<Option<u64>, AdaptError> {
        Ok(self.opt_num(k)?.map(|x| x as u64))
    }

    pub(crate) fn boolean(&self, k: &'static str) -> Result<bool, AdaptError> {
        match self.v.get(k) {
            Some(JsonValue::Bool(b)) => Ok(*b),
            Some(_) => Err(self.bad(format_args!("键 {k} 不是布尔值"))),
            None => Err(self.bad(format_args!("缺少键 {k}"))),
        }
    }

    fn labels(&self, k: &'static str) -> Result<Vec<&'static str>, AdaptError> {
        let Some(j) = self.v.get(k) else {
            return Err(self.bad(format_args!("缺少键 {k}")));
        };
        match j {
            JsonValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    let s = it.as_str().map_err(|e| self.bad(e))?;
                    out.push(label_from_disk(s).map_err(|w| self.bad(w))?);
                }
                Ok(out)
            }
            _ => Err(self.bad(format_args!("键 {k} 不是数组"))),
        }
    }
}

/// 证据标签是**本模块自己写出去的字符串**，读回来时只认这张表 —— 不认表的外来词整本拒绝。
/// 为什么不给个"未知就当普通标签"的兜底：那条兜底会让一份被改过的许可文件读回来时仍然
/// 带着"当时看到了确证类依据"的假象，而那正是否决判据要看的东西。
fn label_from_disk(s: &str) -> Result<&'static str, String> {
    const ALL: [&str; 14] = [
        "hash-match",
        "cloud-entry",
        "behavior-trace",
        "emulated-anchor",
        "deception-hit",
        "literal",
        "struct-anchor",
        "feature-match",
        "container-member",
        "rule-hit",
        "genetic-match",
        "model-features",
        "anomaly",
        "user-consent",
    ];
    ALL.into_iter()
        .find(|x| *x == s)
        .ok_or_else(|| format!("未知证据标签 {s:?}"))
}

fn tier_from_tag(s: &str) -> Result<ActionTier, String> {
    ActionTier::from_tag(s).ok_or_else(|| format!("未知档位 {s:?}（只认本模块写出的 V0..V4）"))
}

impl Memory {
    /// 整本写成 JSONL：第一行配置行，之后每条许可一行（顺序 = 内存顺序 = 授予顺序）。
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(
            &JsonValue::obj(vec![
                ("v", JsonValue::str(CONSENT_VERSION)),
                ("k", JsonValue::str("c")),
                ("enabled", JsonValue::Bool(self.is_enabled())),
            ])
            .render(),
        );
        out.push('\n');
        for g in self.grants() {
            let mut pairs = vec![
                ("v", JsonValue::str(CONSENT_VERSION)),
                ("k", JsonValue::str("g")),
                ("id", JsonValue::str(g.id.clone())),
                ("scope", JsonValue::str(g.scope.tag())),
                ("key", JsonValue::str(g.key.clone())),
                ("granted_at_ms", JsonValue::int(g.granted_at_ms)),
                ("expires_at_ms", JsonValue::int(g.expires_at_ms)),
                ("tier", JsonValue::str(g.tier_at_grant.tag())),
                (
                    "kinds",
                    JsonValue::Array(
                        g.kinds_at_grant
                            .iter()
                            .map(|s| JsonValue::str(*s))
                            .collect::<Vec<_>>(),
                    ),
                ),
                ("by", JsonValue::str(g.by.clone())),
                (
                    "seq",
                    match g.ledger_seq {
                        Some(x) => JsonValue::int(x as i64),
                        None => JsonValue::Null,
                    },
                ),
            ];
            match &g.status {
                GrantStatus::Active => pairs.push(("st", JsonValue::str("active"))),
                GrantStatus::Revoked {
                    at_ms,
                    by,
                    ledger_seq,
                } => {
                    pairs.push(("st", JsonValue::str("revoked")));
                    pairs.push(("rv_at_ms", JsonValue::int(*at_ms)));
                    pairs.push(("rv_by", JsonValue::str(by.clone())));
                    pairs.push((
                        "rv_seq",
                        match ledger_seq {
                            Some(x) => JsonValue::int(*x as i64),
                            None => JsonValue::Null,
                        },
                    ));
                }
            }
            out.push_str(&JsonValue::obj(pairs).render());
            out.push('\n');
        }
        out
    }

    /// 读回。**坏一行拒整本**，且拒绝的理由必须带行号。
    pub fn from_text(text: &str) -> Result<Self, super::AdaptError> {
        let mut mem = Memory::new();
        let mut first = true;
        let mut count = 0usize;
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            if raw.trim().is_empty() {
                continue;
            }
            let v = parse(raw).map_err(|e| AdaptError::Malformed {
                line,
                why: format!("JSON 解析失败：{e}"),
            })?;
            let row = Row { line, v: &v };
            if row.text("v")? != CONSENT_VERSION {
                return Err(row.bad(format_args!(
                    "版本不是 {CONSENT_VERSION}：未知版本不得按本版本硬解"
                )));
            }
            let kind = row.text("k")?;
            match kind.as_str() {
                "c" => {
                    if !first {
                        return Err(row.bad("配置行只能在第一行"));
                    }
                    mem.set_enabled(row.boolean("enabled")?);
                }
                "g" => {
                    if first {
                        return Err(row.bad(
                            "第一行必须是配置行（缺了它，【关着】与【开着】在文件里分不开）",
                        ));
                    }
                    count += 1;
                    if count > MAX_GRANTS {
                        return Err(row.bad(format_args!("许可条目超过上限 {MAX_GRANTS}")));
                    }
                    let id = row.text("id")?;
                    if mem.get(&id).is_some() {
                        return Err(row.bad(format_args!("同 id 的许可出现了第二次：{id}")));
                    }
                    let scope =
                        Scope::parse(&row.text("scope")?).ok_or_else(|| row.bad("未知作用域"))?;
                    let key = row.text("key")?;
                    let granted_at_ms = row.num("granted_at_ms")?;
                    let expires_at_ms = row.num("expires_at_ms")?;
                    // 读回时重跑形状判据：文件可以被手改，而手改出来的"到期早于授予"
                    // 不应该被当成一条合法许可放进内存 —— 那等于一条永久有效的许可。
                    if expires_at_ms <= granted_at_ms {
                        return Err(row.bad(format_args!(
                            "expires_at_ms={expires_at_ms} 不晚于 granted_at_ms={granted_at_ms}"
                        )));
                    }
                    let tier = tier_from_tag(&row.text("tier")?).map_err(|w| row.bad(w))?;
                    let kinds = row.labels("kinds")?;
                    let by = row.text("by")?;
                    let seq = row.maybe_num("seq")?;
                    let status = match row.text("st")?.as_str() {
                        "active" => GrantStatus::Active,
                        "revoked" => GrantStatus::Revoked {
                            at_ms: row.num("rv_at_ms")?,
                            by: row.text("rv_by")?,
                            ledger_seq: row.maybe_num("rv_seq")?,
                        },
                        other => return Err(row.bad(format_args!("未知状态 {other:?}"))),
                    };
                    mem.grants.push(Grant {
                        id,
                        scope,
                        key,
                        granted_at_ms,
                        expires_at_ms,
                        tier_at_grant: tier,
                        kinds_at_grant: kinds,
                        by,
                        ledger_seq: seq,
                        status,
                    });
                }
                other => return Err(row.bad(format_args!("未知行种 {other:?}"))),
            }
            first = false;
        }
        Ok(mem)
    }
}
