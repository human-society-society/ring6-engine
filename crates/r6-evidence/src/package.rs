//! 取证包（§6.6 固证 / §19-Q9a 的"可以送到别处的那个东西"）。
//!
//! 存在的理由：账本能证明"中间没被改"，却**无法自证"这是全部"**（末行篡改与整本重做在链
//! 内部都不可见，已由 `tools/ledger_tamper_check.py` 与 `tests.rs` 显式跑出）。能被送到别处
//! 的数是 Merkle 根与整包 sha256 —— 但送出去的东西必须**独立可验**，否则收方只能相信我的实现，
//! 而"对方只能相信我"在取证与合规转介里等于没有证据。
//!
//! 四条设计决定，每条都对应一个具体的伪造方式：
//!
//! 1. **包含证明对全账根做，不对切片根重算**。导出一部分行时，每行仍带它在全账里的索引与
//!    证明。若为切片重算一个根，切片包就与任何外部锚定过的根失去可比性 —— 那正是伪造者
//!    想要的效果（"这本账和你上周存档的那本不是同一本"就变成了"这是另一本账"）。
//! 2. **包内不写正文，写字段**。验证方用与账本同一个规范化函数重建正文再算行哈希，
//!    所以"手改过某一行的某个字段"必然导致重建值 ≠ 记录值（与账本自身的失效方式一致）。
//! 3. **对象可选**。默认只带摘要与判决依据；带不带样本是部署决定（把恶意载荷寄出去本身
//!    是风险，也可能违反接收方的处置规定）。验证方按声明如实报告，**绝不把"没带"读成"不存在"**。
//! 4. **包自己说清楚它证明不到什么**。`Summary::not_proved()` 打印的是这套机制的边界，
//!    不是免责声明 —— 一份不知道自己边界的证据比没有证据更容易被过度采信。
//!
//! 线上格式（三段，长度由声明给出，不做二进制对齐）：
//!
//! ```text
//! R6FP1\n
//! <规范化 JSON 清单>\n
//! <按清单顺序拼接的对象字节，可为空>
//! ```

use r6_hash::sha256;
use r6_types::json::JsonValue;

use crate::{Action, Entry, Ledger, Proof};

pub const MAGIC: &str = "R6FP1";
pub const FORMAT: &str = "r6fp/1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// 魔数不对：这不是本模块写出的包
    BadMagic,
    /// 清单不是合法 JSON 或缺字段
    Malformed(String),
    /// 声明的格式版本不认识。未知版本**不得**当成本版本硬解 ——
    /// 那会把"字段含义变了"读成"值变了"，而后者看起来像篡改。
    UnknownFormat(String),
    /// 某一行重建后的行哈希与包内记录不符
    RowHash {
        seq: u64,
        expected: String,
        found: String,
    },
    /// 某行的包含证明对不上声明的根
    Proof { seq: u64 },
    /// 某个内嵌对象的实测哈希与声明不符
    ObjectDigest {
        name: String,
        expected: String,
        found: String,
    },
    /// 对象文件名与内容哈希不符（内容名即哈希是隔离区的命名纪律）
    ObjectName { declared: String, actual: String },
    /// 声明的字节数不够：包被截断
    Short { needed: usize, available: usize },
    /// 对象之后还剩字节：包被拼接过，或清单漏记了一段。
    /// 与 `Short` 分开是因为两句话不能互换 —— 把"剩下 19 字节"报成"包被截断"
    /// 会让人去找一个根本不存在的丢失段落。
    Trailing(usize),
    /// 主键不是 64 位十六进制
    BadSubject(String),
}

impl std::fmt::Display for PackageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackageError::BadMagic => write!(f, "魔数不是 {MAGIC}：这不是取证包"),
            PackageError::Malformed(w) => write!(f, "清单无法解析：{w}"),
            PackageError::UnknownFormat(v) => write!(f, "未知格式版本 {v:?}，拒绝按 {FORMAT} 硬解"),
            PackageError::RowHash { seq, expected, found } => write!(
                f,
                "第 {seq} 行行哈希不符：重建 {expected} 包内记录 {found} —— 字段被改过或不是本模块规范化的"
            ),
            PackageError::Proof { seq } => {
                write!(f, "第 {seq} 行的包含证明对不上声明的 Merkle 根")
            }
            PackageError::ObjectDigest { name, expected, found } => write!(
                f,
                "对象 {name} 内容不符：实测 {found} 声明 {expected}"
            ),
            PackageError::ObjectName { declared, actual } => write!(
                f,
                "对象名 {declared:?} 与其内容哈希 {actual:?} 不符（内容名必须等于内容）"
            ),
            PackageError::Short {
                needed,
                available,
            } => write!(
                f,
                "清单声明还需 {needed} 字节，包内只剩 {available} —— 包被截断"
            ),
            PackageError::Trailing(n) => write!(
                f,
                "对象之后还剩 {n} 字节未声明的内容 —— 包被拼接过，或清单漏记了一段"
            ),
            PackageError::BadSubject(s) => write!(f, "主键不是 64 位十六进制：{s:?}"),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<r6_types::json::JsonError> for PackageError {
    fn from(e: r6_types::json::JsonError) -> Self {
        // 清单里任何一处取字段失败都属于"包本身不可读"，不是"数据不符"——
        // 两者的处置不同：前者是格式/版本问题，后者才是篡改信号。
        PackageError::Malformed(e.to_string())
    }
}

/// 一个内嵌对象：名字（约定为 `<sha256>.bin`）、字节。
pub struct Object<'a> {
    pub name: String,
    pub bytes: &'a [u8],
}

/// 导出结果：字节 + 整包 sha256（这就是可以送到别处去锚定的那个数）。
#[derive(Debug, Clone)]
pub struct Package {
    pub bytes: Vec<u8>,
    pub digest: String,
    pub entries: usize,
    pub objects: usize,
    pub root: String,
}

/// 包清单里声明的一个对象（无论内嵌与否）。`name` 只是包自己写的名字：
/// 在盘核对**必须**按 `sha256` 拼路径，绝不能拿这个名字去拼 —— 包是外部来的。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredObject {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub included: bool,
}

/// 独立复核的结果。字段是"看到了什么"，不含任何推断。
#[derive(Debug, Clone)]
pub struct Summary {
    pub entries: usize,
    /// 导出的行号（seq）列表，用于判断是否连续
    pub seqs: Vec<u64>,
    pub ledger_len: usize,
    pub claimed_root: String,
    pub chain_head: String,
    pub objects_declared: usize,
    pub objects_checked: usize,
    /// 清单里的对象声明（在盘核对要按 `sha256` 去找盘上的那一份）
    pub objects: Vec<DeclaredObject>,
    pub package_digest: String,
}

impl Summary {
    /// 这套机制**没有**证明的东西。打印它不是谦虚，是防止下游过度采信。
    pub fn not_proved(&self) -> Vec<&'static str> {
        let mut v = vec![
            "没证明这包里的行是账本的全部 —— 只证明声明的这些行在全账根之下",
            "没证明末行没被改过再整本重做 —— 链内部对末行/整本重做不可见，需要外部锚点比对根。\
             那个锚点现在有命令了（`ring6cli anchor` 把根写成账本之外的一份承诺，`--verify` 复核），\
             但**这个包里没带它**：包只声明自己那一本账的根，锚没锚过、锚的副本在不在别处，\
             拿着这个包的人看不出来 —— 那一步仍然是包外的事，得回本机对或者由人把两份东西放在一起。",
            "没证明时间戳为真 —— ts_ms 由调用方注入，账本与包都不读时钟",
            "没证明对象与判决的因果关系 —— 包只保证内容哈希与记录一致",
        ];
        if self.objects_declared == 0 {
            v.push(
                "本包未内嵌任何对象：内容级复核没有发生过，包里的摘要只是\"当时算过这个数\"的声明",
            );
        } else if self.objects_declared != self.objects_checked {
            v.push("本包未内嵌全部声明的对象：内容级复核只对带出来的那部分成立");
        }
        let contiguous = self.seqs.is_empty()
            || (self.seqs.len() == (self.seqs[self.seqs.len() - 1] - self.seqs[0] + 1) as usize);
        if !contiguous {
            v.push("导出的行号不连续：中间缺的行没有在本包里，别把它当区间证据读");
        }
        v
    }
}

fn hex_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 从账本导出取证包。`indices` 是 0 基行号（调用方决定给谁看哪些行）。
///
/// 注意 `count` 取自导出时的**全账行数**：证明的语义是"在全账第 N 行"，
/// 切片不改变 N，也不改变根。
pub fn export(
    ledger: &Ledger,
    indices: &[usize],
    objects: &[Object<'_>],
    created_by: &str,
    ts_ms: i64,
) -> Result<Package, PackageError> {
    if ledger.is_empty() {
        return Err(PackageError::Malformed("空账本没有可固证的东西".into()));
    }
    let root = ledger.merkle_root();
    let head = ledger.head().to_string();

    let mut rows: Vec<JsonValue> = Vec::new();
    for &i in indices {
        let sealed = ledger
            .entries()
            .get(i)
            .ok_or_else(|| PackageError::Malformed(format!("行号 {i} 超出账本长度")))?;
        let proof: Proof = ledger
            .export_proof(i)
            .ok_or_else(|| PackageError::Malformed(format!("行号 {i} 取不到证明")))?;
        let e = &sealed.entry;
        if !hex_ok(&e.subject) {
            return Err(PackageError::BadSubject(e.subject.clone()));
        }
        let path: Vec<JsonValue> = proof
            .path
            .iter()
            .map(|(sib, left)| {
                JsonValue::Array(vec![JsonValue::str(sib.clone()), JsonValue::Bool(*left)])
            })
            .collect();
        rows.push(JsonValue::obj(vec![
            ("seq", JsonValue::int(sealed.seq as i64)),
            ("prev", JsonValue::str(sealed.prev.clone())),
            ("action", JsonValue::str(e.action.tag())),
            ("ts_ms", JsonValue::int(e.ts_ms)),
            ("subject", JsonValue::str(e.subject.clone())),
            ("actor", JsonValue::str(e.actor.clone())),
            ("detail", e.detail.clone()),
            ("row_hash", JsonValue::str(sealed.hash.clone())),
            (
                "proof",
                JsonValue::obj(vec![
                    ("index", JsonValue::int(proof.index as i64)),
                    ("count", JsonValue::int(proof.count as i64)),
                    ("path", JsonValue::Array(path)),
                ]),
            ),
        ]));
    }

    let objs: Vec<JsonValue> = objects
        .iter()
        .map(|o| {
            let d = sha256(o.bytes).hex();
            JsonValue::obj(vec![
                ("name", JsonValue::str(o.name.clone())),
                ("sha256", JsonValue::str(d)),
                ("size", JsonValue::int(o.bytes.len() as i64)),
                ("included", JsonValue::Bool(true)),
            ])
        })
        .collect();

    let manifest = JsonValue::obj(vec![
        ("format", JsonValue::str(FORMAT.to_string())),
        ("created_by", JsonValue::str(created_by.to_string())),
        ("ts_ms", JsonValue::int(ts_ms)),
        ("ledger_len", JsonValue::int(ledger.len() as i64)),
        ("chain_head", JsonValue::str(head)),
        ("root", JsonValue::str(root.clone())),
        ("entries", JsonValue::Array(rows)),
        ("objects", JsonValue::Array(objs)),
    ])
    .render();

    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(manifest.as_bytes());
    bytes.push(b'\n');
    for o in objects {
        bytes.extend_from_slice(o.bytes);
    }
    let digest = sha256(&bytes).hex();
    Ok(Package {
        digest,
        entries: indices.len(),
        objects: objects.len(),
        root,
        bytes,
    })
}

/// 独立复核：**只需要这个包的字节**，不需要账本、不需要访问隔离区。
pub fn verify(bytes: &[u8]) -> Result<Summary, PackageError> {
    let nl1 = find_nl(bytes, 0).ok_or(PackageError::BadMagic)?;
    if &bytes[0..nl1] != MAGIC.as_bytes() {
        return Err(PackageError::BadMagic);
    }
    let rest = &bytes[nl1 + 1..];
    let nl2 = find_nl(rest, 0).ok_or_else(|| PackageError::Malformed("清单行缺少换行".into()))?;
    let manifest = std::str::from_utf8(&rest[..nl2])
        .map_err(|e| PackageError::Malformed(format!("清单不是 UTF-8：{e}")))?;
    let body_after = &rest[nl2 + 1..];

    let root_json =
        r6_types::json::parse(manifest).map_err(|e| PackageError::Malformed(e.to_string()))?;
    if root_json.require("format")?.as_str()? != FORMAT {
        return Err(PackageError::UnknownFormat(
            root_json.require("format")?.as_str()?.to_string(),
        ));
    }
    let claimed_root = root_json.require("root")?.as_str()?.to_string();
    let chain_head = root_json.require("chain_head")?.as_str()?.to_string();
    let ledger_len = root_json.require("ledger_len")?.as_i64()? as usize;
    let entries = root_json.require("entries")?.as_arr()?.to_vec();

    // 1) 逐行重建正文并核对行哈希，再核对包含证明
    let mut seqs: Vec<u64> = Vec::new();
    for row in &entries {
        let seq = row.require("seq")?.as_i64()? as u64;
        let prev = row.require("prev")?.as_str()?.to_string();
        let found_hash = row.require("row_hash")?.as_str()?.to_string();
        let action = Action::parse(row.require("action")?.as_str()?)
            .ok_or_else(|| PackageError::Malformed(format!("第 {seq} 行动作类别未知")))?;
        let entry = Entry {
            action,
            ts_ms: row.require("ts_ms")?.as_i64()?,
            subject: row.require("subject")?.as_str()?.to_string(),
            actor: row.require("actor")?.as_str()?.to_string(),
            detail: row.require("detail")?.clone(),
        };
        if !hex_ok(&entry.subject) {
            return Err(PackageError::BadSubject(entry.subject.clone()));
        }
        let rebuilt = entry.body(seq, &prev);
        let mut buf = Vec::with_capacity(prev.len() + rebuilt.len());
        buf.extend_from_slice(prev.as_bytes());
        buf.extend_from_slice(rebuilt.as_bytes());
        let mine = sha256(&buf).hex();
        if mine != found_hash {
            return Err(PackageError::RowHash {
                seq,
                expected: mine,
                found: found_hash,
            });
        }
        let p = row.require("proof")?;
        let proof = Proof {
            leaf: found_hash,
            count: p.require("count")?.as_i64()? as usize,
            index: p.require("index")?.as_i64()? as u64,
            path: p
                .require("path")?
                .as_arr()?
                .iter()
                .map(
                    |pair| -> Result<(String, bool), r6_types::json::JsonError> {
                        let arr = pair.as_arr()?;
                        Ok((
                            arr[0].as_str()?.to_string(),
                            matches!(arr[1], JsonValue::Bool(true)),
                        ))
                    },
                )
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| PackageError::Malformed(e.to_string()))?,
        };
        if proof.count != ledger_len {
            return Err(PackageError::Malformed(format!(
                "第 {seq} 行声明树内 {proof_count} 叶，账本长度却是 {ledger_len}",
                proof_count = proof.count
            )));
        }
        if !proof.verify(&claimed_root) {
            return Err(PackageError::Proof { seq });
        }
        seqs.push(seq);
    }

    // 2) 内嵌对象：内容名即哈希，且字节实测必须等于声明
    let declared = root_json.require("objects")?.as_arr()?.to_vec();
    let mut objects: Vec<DeclaredObject> = Vec::new();
    let mut cursor = 0usize;
    let mut checked = 0usize;
    for o in &declared {
        let name = o.require("name")?.as_str()?.to_string();
        let want = o.require("sha256")?.as_str()?.to_string();
        let size = o.require("size")?.as_i64()? as usize;
        let included = matches!(o.get("included"), Some(JsonValue::Bool(true)));
        // 两条校验对**所有**声明生效（含未内嵌的）：名字必须是 `<sha256>.bin`。
        // 在盘核对会用 `sha256` 拼路径，所以这两条不是装饰 —— 它们让"包里的名字"
        // 永远不可能是一个指向别处的路径。
        if !hex_ok(&want) {
            return Err(PackageError::Malformed(format!(
                "对象 {name:?} 的 sha256 不是 64 位十六进制"
            )));
        }
        if name != format!("{want}.bin") {
            return Err(PackageError::ObjectName {
                declared: name.clone(),
                actual: format!("{want}.bin"),
            });
        }
        objects.push(DeclaredObject {
            name: name.clone(),
            sha256: want.clone(),
            size: size as u64,
            included,
        });
        if !included {
            continue;
        }
        if cursor + size > body_after.len() {
            return Err(PackageError::Short {
                needed: cursor + size - body_after.len(),
                available: body_after.len().saturating_sub(cursor),
            });
        }
        let slice = &body_after[cursor..cursor + size];
        cursor += size;
        let got = sha256(slice).hex();
        if got != want {
            return Err(PackageError::ObjectDigest {
                name,
                expected: want,
                found: got,
            });
        }
        checked += 1;
    }
    if cursor != body_after.len() {
        // 尾部多出未声明的字节：包可能被拼接过。宁可失败也不要"看起来能验"。
        return Err(PackageError::Trailing(body_after.len() - cursor));
    }

    Ok(Summary {
        entries: entries.len(),
        seqs,
        ledger_len,
        claimed_root,
        chain_head,
        objects_declared: declared
            .iter()
            .filter(|o| matches!(o.get("included"), Some(JsonValue::Bool(true))))
            .count(),
        objects_checked: checked,
        objects,
        package_digest: sha256(bytes).hex(),
    })
}

fn find_nl(b: &[u8], from: usize) -> Option<usize> {
    (from..b.len()).find(|&i| b[i] == b'\n')
}
