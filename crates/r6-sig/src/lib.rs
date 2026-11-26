//! Ring6 特征码底座（报告 §7.6 的 S1/S2/S4/S7）。
//!
//! 四件事：
//! - **S1 精确哈希库**：已知恶意/已知良性的 O(1) 判定；
//! - **S2 字面串库**：Aho-Corasick 单趟多模匹配，是把"上万条规则"压到亚毫秒的唯一现实路径；
//! - **S4 结构化锚点**：键由引擎算（导入哈希…），本层只做 O(1) 查表，规则从内容通道下发；
//! - **S7 白名单**：优先级高于检测特征，但**命中白名单不等于静默**（§8.1 要求与云冲突时进复核队列）。
//!
//! 匹配一律不解释语义、不分配随输入大小增长的缓冲；命中结果直接产出 `r6-types` 的证据。

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use r6_hash::{Md5, Sha256};
use r6_types::verdict::Score;
use r6_types::{Evidence, EvidenceKind, ThreatName};

pub mod rulev2;

pub const MAX_PATTERNS: usize = 65_536;
pub const MAX_PATTERN_LEN: usize = 1024;
pub const MAX_HITS: usize = 4096;
pub const MAX_SCORE: u16 = 1000;
/// S4 锚点库上限：泛化特征一条能顶一片样本，量级天然比 S2 小两个数量级。
pub const MAX_ANCHORS: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Literal {
    pub id: u32,
    pub pattern: Vec<u8>,
    pub nocase: bool,
    /// 命中后给出的威胁名（CARO 结构），必须是可解析的合法名。
    pub name: String,
    /// 千分制权重，进 §7.10 的融合。
    pub weight: u16,
    /// 家族/规则版本号，用于单条 kill switch（§7.2、§11）。
    pub rule_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub id: u32,
    pub offset: usize,
    pub len: usize,
    pub name: String,
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    TooManyPatterns {
        max: usize,
    },
    PatternTooLong {
        len: usize,
        max: usize,
    },
    PatternEmpty,
    BadWeight {
        weight: u16,
    },
    BadThreatName {
        name: String,
        reason: String,
    },
    DuplicateId {
        id: u32,
    },
    BadHashHex {
        value: String,
    },
    UnknownFeature {
        tag: String,
    },
    TooManyAnchors {
        max: usize,
    },
    BadLine {
        line: usize,
        why: String,
    },
    /// 条件规则编译失败。**必须带上规则名**：一个"少了一条规则的规则库"照常工作，
    /// 而"哪条没在"没有任何迹象 —— 名字是唯一能让人去查的东西。
    RuleCompile {
        rule: String,
        why: String,
    },
}

impl std::fmt::Display for SigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use SigError::*;
        match self {
            TooManyPatterns { max } => write!(f, "特征数超过上限 {max}"),
            PatternTooLong { len, max } => write!(f, "特征长度 {len} 超过上限 {max}"),
            PatternEmpty => f.write_str("空特征"),
            BadWeight { weight } => write!(f, "权重 {weight} 不在 0..=1000"),
            BadThreatName { name, reason } => write!(f, "威胁名 {name:?} 非法：{reason}"),
            DuplicateId { id } => write!(f, "重复 id {id}"),
            BadHashHex { value } => write!(f, "哈希十六进制串非法：{value:?}"),
            UnknownFeature { tag } => write!(f, "S4 算子不认识：{tag:?}"),
            TooManyAnchors { max } => write!(f, "锚点条数超过上限 {max}"),
            BadLine { line, why } => write!(f, "第 {line} 行无法解析：{why}"),
            RuleCompile { rule, why } => write!(f, "规则 {rule:?} 编译失败：{why}"),
        }
    }
}

impl std::error::Error for SigError {}

// ————————————————————————————— S1 精确哈希 —————————————————————————————

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVerdict {
    Malicious,
    Benign,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashEntry {
    pub sha256: Sha256,
    pub verdict: HashVerdict,
    pub name: String,
    pub weight: u16,
}

/// S1：已知恶意与已知良性的哈希表（良性优先，见 `SigSet::scan`）。
#[derive(Debug, Default, Clone)]
pub struct HashDb {
    malicious: BTreeMap<Sha256, HashEntry>,
    benign: BTreeMap<Sha256, HashEntry>,
}

impl HashDb {
    pub fn len(&self) -> usize {
        self.malicious.len() + self.benign.len()
    }

    pub fn is_empty(&self) -> bool {
        self.malicious.is_empty() && self.benign.is_empty()
    }

    pub fn insert(&mut self, e: HashEntry) -> bool {
        match e.verdict {
            HashVerdict::Malicious => self.malicious.insert(e.sha256, e).is_none(),
            HashVerdict::Benign => self.benign.insert(e.sha256, e).is_none(),
        }
    }

    pub fn lookup(&self, h: &Sha256) -> Option<&HashEntry> {
        self.malicious.get(h).or_else(|| self.benign.get(h))
    }

    /// 文本格式（每行）：`sha256 <TAB> malicious|benign <TAB> 威胁名 <TAB> 权重`
    pub fn parse_compact(text: &str) -> Result<Self, SigError> {
        let mut db = Self::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split('\t');
            let (Some(hex), Some(verdict), Some(name), Some(weight)) =
                (it.next(), it.next(), it.next(), it.next())
            else {
                return Err(SigError::BadLine {
                    line: n + 1,
                    why: "需要 4 个 TAB 分隔字段".into(),
                });
            };
            let sha256 = Sha256::from_hex(hex.trim()).ok_or_else(|| SigError::BadHashHex {
                value: hex.trim().to_string(),
            })?;
            let w: u16 = weight
                .trim()
                .parse()
                .map_err(|_| SigError::BadWeight { weight: u16::MAX })?;
            if w > MAX_SCORE {
                return Err(SigError::BadWeight { weight: w });
            }
            let v = match verdict.trim() {
                "malicious" => HashVerdict::Malicious,
                "benign" => HashVerdict::Benign,
                other => {
                    return Err(SigError::BadLine {
                        line: n + 1,
                        why: format!("verdict 只能是 malicious|benign，收到 {other:?}"),
                    });
                }
            };
            check_name(name.trim()).map_err(|reason| SigError::BadThreatName {
                name: name.trim().into(),
                reason,
            })?;
            db.insert(HashEntry {
                sha256,
                verdict: v,
                name: name.trim().into(),
                weight: w,
            });
        }
        Ok(db)
    }
}

fn check_name(name: &str) -> Result<(), String> {
    name.parse::<ThreatName>()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ————————————————————————————— S4 结构化锚点 —————————————————————————————

/// S4 的算子名。**规则只写算子，键由引擎算**：加一个算子不用改规则格式，
/// 也不用把"怎么算这个键"下发进内容通道（口径在 r6-pe，由 Python oracle 钉住，
/// 两边独立实现对同一批真实二进制给出同一个键）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Feature {
    /// 导入 DLL 名集合（impash 的 dll-only 级）
    ImpDlls,
    /// 导入 DLL+函数全集（impash 的 `dll\func` 级）
    ImpFuncs,
}

impl Feature {
    pub fn tag(self) -> &'static str {
        match self {
            Feature::ImpDlls => "impash.dll",
            Feature::ImpFuncs => "impash.func",
        }
    }

    fn from_tag(s: &str) -> Option<Self> {
        match s {
            "impash.dll" => Some(Feature::ImpDlls),
            "impash.func" => Some(Feature::ImpFuncs),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorEntry {
    pub feature: Feature,
    pub digest: Md5,
    pub name: String,
    pub weight: u16,
    /// 单条 kill switch 用（§7.2、§11）。
    pub rule_version: u32,
}

/// S4：结构特征 → 结论。命中即精确级（`Definitive`），因为键是从**行为面**（导入了哪些
/// API）算出来的泛化特征：改名、改时间戳、重排节表都动不了它，换 API 组合必然动它。
#[derive(Debug, Default, Clone)]
pub struct AnchorDb {
    entries: BTreeMap<(Feature, Md5), AnchorEntry>,
}

impl AnchorDb {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(&mut self, e: AnchorEntry) -> bool {
        self.entries.insert((e.feature, e.digest), e).is_none()
    }

    pub fn lookup(&self, feature: Feature, digest: &Md5) -> Option<&AnchorEntry> {
        self.entries.get(&(feature, *digest))
    }

    /// 文本格式（每行）：
    /// `anchor <TAB> 算子 <TAB> 十六进制键 <TAB> 威胁名 <TAB> 权重 [<TAB> 规则版本]`
    ///
    /// 首列是判别字面量 `anchor`：内容通道一份文件里可以混放多种规则类型，
    /// 解析器按首列分派，不认识的首列一律报错而不是跳过 —— 静默跳过等于规则被悄悄丢掉。
    pub fn parse_compact(text: &str) -> Result<Self, SigError> {
        let mut db = Self::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split('\t');
            let (Some(kind), Some(tag), Some(hex), Some(name), Some(weight)) =
                (it.next(), it.next(), it.next(), it.next(), it.next())
            else {
                return Err(SigError::BadLine {
                    line: n + 1,
                    why: "需要 5 个 TAB 分隔字段".into(),
                });
            };
            if kind.trim() != "anchor" {
                return Err(SigError::BadLine {
                    line: n + 1,
                    why: format!("首列必须是 anchor，收到 {:?}", kind.trim()),
                });
            }
            let Some(feature) = Feature::from_tag(tag.trim()) else {
                return Err(SigError::UnknownFeature {
                    tag: tag.trim().into(),
                });
            };
            let Some(digest) = Md5::from_hex(hex.trim()) else {
                return Err(SigError::BadHashHex {
                    value: hex.trim().to_string(),
                });
            };
            let w: u16 = weight
                .trim()
                .parse()
                .map_err(|_| SigError::BadWeight { weight: u16::MAX })?;
            if w > MAX_SCORE {
                return Err(SigError::BadWeight { weight: w });
            }
            check_name(name.trim()).map_err(|reason| SigError::BadThreatName {
                name: name.trim().into(),
                reason,
            })?;
            let rule_version = match it.next() {
                Some(v) => v.trim().parse::<u32>().map_err(|_| SigError::BadLine {
                    line: n + 1,
                    why: format!("规则版本不是非负整数：{:?}", v.trim()),
                })?,
                None => 1,
            };
            if db.len() >= MAX_ANCHORS {
                return Err(SigError::TooManyAnchors { max: MAX_ANCHORS });
            }
            db.insert(AnchorEntry {
                feature,
                digest,
                name: name.trim().into(),
                weight: w,
                rule_version,
            });
        }
        Ok(db)
    }
}

/// 引擎算好的结构特征。**缺项一律 `None`，不用零值填充**：没有导入的 PE 若落到
/// `md5("")` 上，一条打空键的规则就能命中所有无导入镜像 —— 那是会误伤一片的规则。
#[derive(Debug, Default, Clone)]
pub struct Features {
    pub imp_dlls: Option<Md5>,
    pub imp_funcs: Option<Md5>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorHit {
    pub feature: Feature,
    /// 十六进制键，进证据给人看（不是文件内容，符合 I1）。
    pub digest: String,
    pub name: String,
    pub weight: u16,
    pub rule_version: u32,
}

// ————————————————————————————— S2 字面串（Aho-Corasick）—————————————————————————————

#[derive(Default, Clone, Debug)]
struct Node {
    next: BTreeMap<u8, usize>,
    fail: usize,
    /// 在该节点结束的 pattern id 列表（含沿 fail 链合并的后缀命中）
    out: Vec<u32>,
}

/// 一棵只处理一种大小写语义的自动机。分成两棵是刻意的：
/// 若在全局折叠输入，大小写**敏感**的特征会被无关的大小写变体命中（假阳性），
/// 实测在随机字节流上就发生过 `c` 被 `C` 触发的情况。
#[derive(Default, Clone, Debug)]
struct Trie {
    nodes: Vec<Node>,
    built: bool,
}

impl Trie {
    fn new() -> Self {
        Self {
            nodes: vec![Node::default()],
            built: false,
        }
    }

    fn insert(&mut self, id: u32, pattern: &[u8]) {
        let mut cur = 0usize;
        for (i, &key) in pattern.iter().enumerate() {
            match self.nodes[cur].next.get(&key).copied() {
                Some(n) => cur = n,
                None => {
                    self.nodes.push(Node::default());
                    let idx = self.nodes.len() - 1;
                    self.nodes[cur].next.insert(key, idx);
                    cur = idx;
                }
            }
            let _ = i;
        }
        self.nodes[cur].out.push(id);
        self.built = false;
    }

    fn build(&mut self) {
        if self.built {
            return;
        }
        let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
        let roots: Vec<usize> = self.nodes[0].next.values().copied().collect();
        for child in roots {
            self.nodes[child].fail = 0;
            queue.push_back(child);
        }
        while let Some(u) = queue.pop_front() {
            let edges: Vec<(u8, usize)> =
                self.nodes[u].next.iter().map(|(k, v)| (*k, *v)).collect();
            for (b, v) in edges {
                let mut f = self.nodes[u].fail;
                while f != 0 && !self.nodes[f].next.contains_key(&b) {
                    f = self.nodes[f].fail;
                }
                let cand = self.nodes[f].next.get(&b).copied().unwrap_or(0);
                let target = if cand == v { 0 } else { cand };
                let extra = self.nodes[target].out.clone();
                self.nodes[v].fail = target;
                self.nodes[v].out.extend(extra);
                queue.push_back(v);
            }
        }
        self.built = true;
    }

    /// 单趟推进，命中追加到 `hits`（不含 pattern 元数据，由调用方补）。
    fn scan_into(&self, byte_of: impl Fn(u8) -> u8, data: &[u8], hits: &mut Vec<(u32, usize)>) {
        let mut state = 0usize;
        for (pos, raw) in data.iter().enumerate() {
            let b = byte_of(*raw);
            loop {
                if let Some(n) = self.nodes[state].next.get(&b) {
                    state = *n;
                    break;
                }
                if state == 0 {
                    break;
                }
                state = self.nodes[state].fail;
            }
            for id in self.nodes[state].out.iter() {
                hits.push((*id, pos));
            }
        }
    }
}

/// 多模式字面串自动机。大小写不敏感的特征进独立分支，扫描时两路并行推进。
#[derive(Clone, Default, Debug)]
pub struct LiteralSet {
    cs: Trie,
    ci: Trie,
    patterns: BTreeMap<u32, Literal>,
    ids: BTreeSet<u32>,
}

impl LiteralSet {
    pub fn new() -> Self {
        Self {
            cs: Trie::new(),
            ci: Trie::new(),
            ..Default::default()
        }
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn insert(&mut self, mut lit: Literal) -> Result<(), SigError> {
        if self.patterns.len() >= MAX_PATTERNS {
            return Err(SigError::TooManyPatterns { max: MAX_PATTERNS });
        }
        if lit.pattern.is_empty() {
            return Err(SigError::PatternEmpty);
        }
        if lit.pattern.len() > MAX_PATTERN_LEN {
            return Err(SigError::PatternTooLong {
                len: lit.pattern.len(),
                max: MAX_PATTERN_LEN,
            });
        }
        if lit.weight > MAX_SCORE {
            return Err(SigError::BadWeight { weight: lit.weight });
        }
        check_name(&lit.name).map_err(|reason| SigError::BadThreatName {
            name: lit.name.clone(),
            reason,
        })?;
        if !self.ids.insert(lit.id) {
            return Err(SigError::DuplicateId { id: lit.id });
        }
        if lit.nocase {
            lit.pattern.make_ascii_lowercase();
            self.ci.insert(lit.id, &lit.pattern);
        } else {
            self.cs.insert(lit.id, &lit.pattern);
        }
        self.patterns.insert(lit.id, lit);
        Ok(())
    }

    pub fn build(&mut self) {
        self.cs.build();
        self.ci.build();
    }

    /// 单趟扫描。`limit` 限制命中数，防止敌意输入造成命中爆炸。
    pub fn scan(&self, data: &[u8], limit: usize) -> Vec<Hit> {
        let mut raw: Vec<(u32, usize)> = Vec::new();
        self.cs.scan_into(|b| b, data, &mut raw);
        self.ci
            .scan_into(|b| b.to_ascii_lowercase(), data, &mut raw);
        let cap = limit.min(MAX_HITS);
        let mut hits = Vec::with_capacity(raw.len().min(cap));
        for (id, end) in raw {
            if hits.len() >= cap {
                break;
            }
            let Some(p) = self.patterns.get(&id) else {
                continue;
            };
            hits.push(Hit {
                id,
                offset: end + 1 - p.pattern.len(),
                len: p.pattern.len(),
                name: p.name.clone(),
                weight: p.weight,
            });
        }
        hits.sort_by_key(|h| (h.offset, h.id));
        hits
    }

    pub fn pattern(&self, id: u32) -> Option<&Literal> {
        self.patterns.get(&id)
    }

    /// 建完再用：忘记 `build()` 的自动机会静默漏命中，比报错更糟。
    pub fn finish(mut self) -> Self {
        self.build();
        self
    }
}

// ————————————————————————————— S7 白名单 —————————————————————————————

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AllowRule {
    pub sha256: Option<Sha256>,
    /// Authenticode 签名主体前缀（大小写不敏感），例如 `CN=Microsoft Corporation`
    pub signer_prefix: Option<String>,
    /// 路径类别标签（由上层给出，如 `program-files`）
    pub path_class: Option<String>,
    pub reason: String,
    /// 到期时间（Unix 秒）。0 表示永不过期 —— 但策略上应尽量设 TTL。
    pub not_after: i64,
}

#[derive(Debug, Default, Clone)]
pub struct AllowList {
    rules: Vec<AllowRule>,
    hashes: BTreeSet<Sha256>,
}

impl AllowList {
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn add(&mut self, r: AllowRule) {
        if let Some(h) = r.sha256 {
            self.hashes.insert(h);
        }
        self.rules.push(r);
    }

    /// 返回命中的规则理由。`now` 用于 TTL 判定（不读时钟，保证可复现）。
    ///
    /// `signers` 是**这个文件的全部可识别签名身份**（外层签名者 + 交叉证书嵌套层），
    /// 任一身份命中前缀即算满足该条件。只给一个名字是不够的：WHQL 交叉签名驱动上，
    /// 运维从 Windows 详情里抄到的名字在嵌套层，文件外层写的是 OEM ——
    /// 只比外层的话，这类规则对绝大多数系统组件永远不生效。
    pub fn allows(
        &self,
        sha256: &Sha256,
        signers: &[&str],
        path_class: Option<&str>,
        now: i64,
    ) -> Option<&str> {
        self.rules.iter().find_map(|r| {
            let fresh = r.not_after == 0 || now <= r.not_after;
            if !fresh {
                return None;
            }
            let hash_ok = r.sha256.as_ref().is_some_and(|h| h == sha256);
            let signer_ok = r.signer_prefix.as_ref().is_some_and(|p| {
                signers
                    .iter()
                    .any(|s| s.len() >= p.len() && s[..p.len()].eq_ignore_ascii_case(p))
            });
            let path_ok = r
                .path_class
                .as_ref()
                .is_some_and(|pc| path_class == Some(pc.as_str()));
            // 规则里给了几个条件就要求几个条件同时成立，避免"只有 path_class 的规则"放行一切
            let expected = usize::from(r.sha256.is_some())
                + usize::from(r.signer_prefix.is_some())
                + usize::from(r.path_class.is_some());
            let matched = usize::from(hash_ok) + usize::from(signer_ok) + usize::from(path_ok);
            (expected > 0 && expected == matched).then_some(r.reason.as_str())
        })
    }

    pub fn allows_hash(&self, sha256: &Sha256) -> bool {
        self.hashes.contains(sha256)
    }
}

// ————————————————————————————— 组合扫描 —————————————————————————————

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub score: Score,
    pub hits: Vec<Hit>,
    pub evidence: Vec<Evidence>,
    /// S1/S7 的结论，用于 §8.1 的冲突判定
    pub allow_listed: Option<String>,
    pub known_benign: bool,
    pub known_malicious: Option<String>,
}

#[derive(Default, Clone)]
pub struct SigSet {
    pub hashes: HashDb,
    pub literals: LiteralSet,
    pub anchors: AnchorDb,
    pub allow: AllowList,
    /// 条件规则（v2，M5-1）：字符串 + 表达式。与字面串通道分开存 ——
    /// "字节对上了"与"条件成立"是两种结论，证据与权重语义都不同。
    pub rules: rulev2::RuleSet,
    /// `rules` 的扫描形态（字符串进 trie、条件留待求值）。`finish()` 时编译。
    pub rules_matcher: Option<RuleMatcher>,
}

/// 条件规则的扫描形态：所有规则字符串进同一棵 trie，一趟扫完，再按规则分组求值。
///
/// 为什么不是"每条规则各自扫一遍"：社区规则集（signature-base 等）转录后上千条、
/// 每条几个字符串，逐条扫等于把文件看上千遍。trie 一趟扫是既有字面串通道同款的机器。
#[derive(Debug, Clone, Default)]
pub struct RuleMatcher {
    trie: LiteralSet,
    /// id → (规则下标, 变量名)。id 逐个分配；一条字符串的 ascii/wide 两种形态
    /// 各自占一个 id、指向**同一个槽**（计数合并，条件按"任一形态命中"算）。
    slot: std::collections::BTreeMap<u32, (usize, String)>,
    rules: rulev2::RuleSet,
}

/// 一次条件规则扫描的命中：规则本体 + 过线的变量计数（给证据用）。
#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule_idx: usize,
    pub name: String,
    pub weight: u16,
    pub author: String,
    pub witness: Vec<(String, usize)>,
}

impl RuleMatcher {
    /// 编译。**任何一条规则编译不了就整体报错**（与解析期同一纪律）：少一条规则的
    /// 规则库照常工作，而"哪条没在"没人看得出来。
    pub fn compile(rules: &rulev2::RuleSet) -> Result<Self, SigError> {
        let mut trie = LiteralSet::new();
        let mut slot: std::collections::BTreeMap<u32, (usize, String)> =
            std::collections::BTreeMap::new();
        let mut next_id: u32 = 0;
        for (ri, r) in rules.rules.iter().enumerate() {
            for s in r.strings.iter() {
                for form in rulev2::pattern_forms(s) {
                    // 名字用中性兜底名：这里的 name 只服务于 trie 的内部校验/调试，
                    // 真正进证据的名字在 `rules[rule_idx].name`（含家族与作者署名）。
                    trie.insert(Literal {
                        id: next_id,
                        pattern: form,
                        nocase: s.nocase,
                        name: "Heuristic:Win32/Generic".into(),
                        weight: r.weight,
                        rule_version: 1,
                    })
                    .map_err(|e| SigError::RuleCompile {
                        rule: r.name.clone(),
                        why: e.to_string(),
                    })?;
                    slot.insert(next_id, (ri, s.var.clone()));
                    next_id = next_id.saturating_add(1);
                }
            }
        }
        Ok(Self {
            trie: trie.finish(),
            slot,
            rules: rules.clone(),
        })
    }

    pub fn rules(&self) -> &rulev2::RuleSet {
        &self.rules
    }

    /// 扫一遍：命中的规则 + 各自的变量计数。
    ///
    /// 计数在 `MAX_HITS`（4096）处饱和：阈值都是"≥1/≥2"量级，饱和不影响这些判定；
    /// 但它是**按扫描顺序**截断的，所以一个"到处都命中"的字符串可能吃掉预算 ——
    /// 这种规则本来就该在良性语料上被滤掉（见 `tools/port_yara.py` 的良性过滤）。
    pub fn eval(&self, data: &[u8]) -> Vec<RuleMatch> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let hits = self.trie.scan(data, MAX_HITS);
        let mut per_rule: std::collections::BTreeMap<
            usize,
            std::collections::BTreeMap<String, usize>,
        > = std::collections::BTreeMap::new();
        for h in &hits {
            let Some((ri, var)) = self.slot.get(&h.id) else {
                continue;
            };
            *per_rule
                .entry(*ri)
                .or_default()
                .entry(var.clone())
                .or_insert(0) += 1;
        }
        let mut out = Vec::new();
        for (ri, counts) in per_rule {
            let Some(rule) = self.rules.rules.get(ri) else {
                continue;
            };
            let facts = rulev2::Facts {
                counts,
                filesize: data.len() as u64,
                // 格式闸的唯一数据源：原始字节的 magic。容器成员/解码视图会把各自
                // 的 `data` 传进来，所以闸判的是**当前这份视图**是什么，而不是外层文件。
                fmt: rulev2::magic_format_of(data).to_string(),
                // 类型闸的唯一数据源：同一份视图的头部。fat/大小端都在函数里处理，
                // 求值器这层不做任何字节序判断（否则就是第二份解析真相）。
                macho_ft: rulev2::macho_filetype_of(data),
            };
            if rule.eval(&facts) {
                out.push(RuleMatch {
                    rule_idx: ri,
                    name: rule.name.clone(),
                    weight: rule.weight,
                    author: rule.author.clone(),
                    witness: rule.witness(&facts),
                });
            }
        }
        out
    }
}

impl SigSet {
    pub fn new() -> Self {
        Self {
            hashes: HashDb::default(),
            literals: LiteralSet::new(),
            anchors: AnchorDb::default(),
            allow: AllowList::default(),
            rules: rulev2::RuleSet::default(),
            rules_matcher: None,
        }
    }

    /// S4 查表：引擎把算好的键交进来，这里只回答"这条键有没有结论"。
    ///
    /// 与 S2 的分工要清楚：S2 命中是"字节对上了"，S4 命中是"行为面结构对上了"。
    /// 后者不受改名影响，所以裁决等级更高（引擎侧按 `Definitive` 记账）。
    pub fn match_anchors(&self, f: &Features) -> Vec<AnchorHit> {
        let mut out = Vec::new();
        for (feature, key) in [
            (Feature::ImpDlls, f.imp_dlls.as_ref()),
            (Feature::ImpFuncs, f.imp_funcs.as_ref()),
        ] {
            // `None` 就是"这个算子没算出来"，绝不拿零值键去查 —— 见 [`Features`] 的说明。
            let Some(digest) = key else { continue };
            let Some(e) = self.anchors.lookup(feature, digest) else {
                continue;
            };
            out.push(AnchorHit {
                feature,
                digest: digest.hex(),
                name: e.name.clone(),
                weight: e.weight,
                rule_version: e.rule_version,
            });
        }
        out
    }

    pub fn finish(mut self) -> Self {
        self.literals = std::mem::take(&mut self.literals).finish();
        self
    }

    /// 装载条件规则（v2 文本）：解析 + 编译一条龙，任何一步失败都整体拒绝。
    /// 返回条数供调用方记账（"载了多少条"必须印出来：0 条与 100 条的行为差别，
    /// 在扫描输出上长得一模一样）。
    pub fn load_rules_v2(&mut self, text: &str) -> Result<usize, SigError> {
        let rs = rulev2::RuleSet::parse(text).map_err(|e| SigError::BadLine {
            line: e.line,
            why: e.what,
        })?;
        let matcher = RuleMatcher::compile(&rs)?;
        let n = rs.len();
        self.rules = rs;
        self.rules_matcher = Some(matcher);
        Ok(n)
    }

    /// 顺序即语义：白名单与良性哈希先判（省算力），但**良性命中不屏蔽字面串命中**，
    /// 因为两者同时成立正是"合法签名被微调"的形态（§13 的 TrueSight 实证）。
    pub fn scan(
        &self,
        sha256: &Sha256,
        data: &[u8],
        signers: &[&str],
        path_class: Option<&str>,
        now: i64,
    ) -> Verdict {
        let allow_listed = self
            .allow
            .allows(sha256, signers, path_class, now)
            .map(str::to_string);
        let hash_hit = self.hashes.lookup(sha256);
        let known_benign = matches!(hash_hit.map(|h| h.verdict), Some(HashVerdict::Benign));
        let known_malicious = match hash_hit {
            Some(h) if h.verdict == HashVerdict::Malicious => Some(h.name.clone()),
            _ => None,
        };
        let hits = self.literals.scan(data, MAX_HITS);

        let mut evidence = Vec::new();
        let mut score = Score::zero();
        if let Some(name) = &known_malicious {
            score = score.max(Score::from_permille(1000));
            evidence.push(
                Evidence::new(EvidenceKind::HashMatch {
                    source: "S1".into(),
                })
                .with_note(name.clone()),
            );
        }
        if known_benign {
            evidence.push(Evidence::new(EvidenceKind::HashMatch {
                source: "S1-benign".into(),
            }));
        }
        if let Some(reason) = &allow_listed {
            evidence.push(
                Evidence::new(EvidenceKind::Literal { offset: 0, len: 0 })
                    .with_note(format!("S7 allow: {reason}")),
            );
        }
        for h in hits.iter().take(64) {
            score = score.saturating_add(Score::from_permille(h.weight));
            evidence.push(
                Evidence::new(EvidenceKind::Literal {
                    offset: h.offset as u64,
                    len: h.len as u32,
                })
                .with_note(h.name.clone()),
            );
        }
        // 白名单命中时把分数压回提示档以下，但保留证据（fail-closed 的例外只给"良性 + 无恶意哈希命中"）
        if allow_listed.is_some()
            && known_malicious.is_none()
            && hits.iter().all(|h| h.weight < 500)
        {
            score = score.min(Score::from_permille(100));
        }
        Verdict {
            score,
            hits,
            evidence,
            allow_listed,
            known_benign,
            known_malicious,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r6_hash::{md5, sha256};

    fn lit(id: u32, pat: &[u8], name: &str, weight: u16, nocase: bool) -> Literal {
        Literal {
            id,
            pattern: pat.to_vec(),
            nocase,
            name: name.into(),
            weight,
            rule_version: 1,
        }
    }

    const TROJAN: &str = "Trojan:Win32/Test.A";

    /// 朴素参考实现：逐特征 windows() 暴力匹配。与 AC 自动机对账 —— 不让我验我自己。
    fn naive(set: &LiteralSet, data: &[u8]) -> Vec<(u32, usize)> {
        let mut out = Vec::new();
        for p in set.patterns.values() {
            let hay = if p.nocase {
                data.iter()
                    .map(|b| b.to_ascii_lowercase())
                    .collect::<Vec<u8>>()
            } else {
                data.to_vec()
            };
            if hay.len() < p.pattern.len() {
                continue;
            }
            for w in hay.windows(p.pattern.len()) {
                if w == p.pattern.as_slice() {
                    let off = w.as_ptr() as usize - hay.as_ptr() as usize;
                    out.push((p.id, off));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn set_of(pats: Vec<Literal>) -> LiteralSet {
        let mut s = LiteralSet::new();
        for p in pats {
            s.insert(p).unwrap();
        }
        s.finish()
    }

    #[test]
    fn ac_finds_all_patterns_and_keeps_case_semantics() {
        let s = set_of(vec![
            lit(1, b"cmd.exe", TROJAN, 400, false),
            lit(2, b"/c ", TROJAN, 200, false),
            lit(3, b"download", TROJAN, 500, true),
        ]);
        let data = b"cmd.exe /c poWERShell DownloadFile http://x";
        let hits = s.scan(data, 128);
        assert!(hits.iter().any(|h| h.id == 1), "cmd.exe 应命中：{hits:?}");
        assert!(hits.iter().any(|h| h.id == 2), "/c 应命中：{hits:?}");
        assert!(
            hits.iter().any(|h| h.id == 3),
            "nocase 应命中 poWERShell 的 DownloadFile：{hits:?}"
        );
        // 同一条特征只应命中一次
        assert_eq!(hits.iter().filter(|h| h.id == 1).count(), 1);
        assert_eq!(
            hits.iter().filter(|h| h.id == 3).count(),
            1,
            "nocase 特征不得按大小写变体重复产出"
        );

        // 关键回归：敏感特征不能被无关的大小写变体命中（曾经的假阳性缺陷）
        let s2 = set_of(vec![lit(7, b"c", TROJAN, 300, false)]);
        assert!(s2.scan(b"ABCD", 16).is_empty(), "敏感特征 c 不该命中 C");
        assert_eq!(s2.scan(b"aAc", 16).len(), 1);
        let s3 = set_of(vec![lit(8, b"c", TROJAN, 300, true)]);
        assert_eq!(s3.scan(b"ABC", 16).len(), 1, "不敏感特征应命中 C");
    }

    /// 与朴素实现逐字节对账：这是抓到"全局大小写折叠导致假命中"缺陷的那条测试，不得删。
    #[test]
    fn ac_matches_naive_reference_on_random_data() {
        let s = set_of(vec![
            lit(10, b"ab", TROJAN, 100, false),
            lit(11, b"abc", TROJAN, 100, false),
            lit(12, b"bc", TROJAN, 100, false),
            lit(13, b"c", TROJAN, 100, false),
            lit(14, b"zZ", TROJAN, 100, true),
            lit(15, &[0x00u8, 0xFF, 0x01][..], TROJAN, 100, false),
            lit(16, b"aab", TROJAN, 100, false),
        ]);
        let mut state = 0x2545_F491u64;
        for round in 0..400 {
            let mut data = Vec::with_capacity(512);
            for _ in 0..(1 + round % 500) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let alphabet: [u8; 6] = [b'a', b'b', b'c', b'Z', b'z', 0xff];
                let mut byte = alphabet[(state >> 33) as usize % alphabet.len()];
                if round % 7 == 0 {
                    byte = (state >> 17) as u8;
                }
                data.push(byte);
            }
            let mut ac: Vec<(u32, usize)> = s
                .scan(&data, 4096)
                .into_iter()
                .map(|h| (h.id, h.offset))
                .collect();
            ac.sort();
            ac.dedup();
            let mut ref_v = naive(&s, &data);
            ref_v.sort();
            ref_v.dedup();
            assert_eq!(ac, ref_v, "第 {round} 轮不一致，len={}", data.len());
        }
    }

    #[test]
    fn overlapping_and_nested_patterns_are_reported_at_right_offsets() {
        let s = set_of(vec![
            lit(1, b"he", TROJAN, 100, false),
            lit(2, b"she", TROJAN, 100, false),
            lit(3, b"hers", TROJAN, 100, false),
        ]);
        let hits = s.scan(b"ushers", 64);
        let mut got: Vec<(u32, usize)> = hits.iter().map(|h| (h.id, h.offset)).collect();
        got.sort();
        assert_eq!(
            got,
            vec![(1, 2), (2, 1), (3, 2)],
            "经典 AC 测试串错位：{hits:?}"
        );
    }

    #[test]
    fn hit_limit_bounds_work_on_blowup_input() {
        let s = set_of(vec![lit(1, b"aa", TROJAN, 100, false)]);
        let data = vec![b'a'; 5000];
        assert_eq!(s.scan(&data, 10).len(), 10);
        assert_eq!(s.scan(&data, 100_000).len(), MAX_HITS);
    }

    #[test]
    fn rejects_bad_rules() {
        let mut s = LiteralSet::new();
        assert!(s.insert(lit(1, b"", TROJAN, 100, false)).is_err());
        assert!(s.insert(lit(2, b"x", TROJAN, 1001, false)).is_err());
        assert!(s.insert(lit(3, b"x", "NotAName", 100, false)).is_err());
        assert!(s.insert(lit(4, b"x", TROJAN, 100, false)).is_ok());
        assert!(
            s.insert(lit(4, b"y", TROJAN, 100, false)).is_err(),
            "重复 id 必须拒绝"
        );
        let long = vec![b'q'; MAX_PATTERN_LEN + 1];
        assert!(s.insert(lit(9, &long, TROJAN, 100, false)).is_err());
    }

    #[test]
    fn hash_db_round_trip_and_lookup_priority() {
        let h_bad = sha256(b"malware");
        let h_ok = sha256(b"clean");
        let text = format!(
            "# 注释\n{}\tbenign\t{}\t0\n{}\tmalicious\t{}\t1000\n",
            h_ok, "PUA:Win32/CleanMarker", h_bad, TROJAN
        );
        let db = HashDb::parse_compact(&text).unwrap();
        assert_eq!(db.len(), 2);
        assert_eq!(db.lookup(&h_bad).unwrap().verdict, HashVerdict::Malicious);
        assert!(db.lookup(&h_ok).unwrap().name.starts_with("PUA"));
        assert!(HashDb::parse_compact("zz\tmalicious\tX\t1").is_err());
        assert!(HashDb::parse_compact(&format!("{}\twat\tX\t1", h_bad)).is_err());
    }

    #[test]
    fn allow_list_requires_all_declared_conditions() {
        let h = sha256(b"x");
        let mut al = AllowList::default();
        al.add(AllowRule {
            sha256: Some(h),
            signer_prefix: Some("CN=Example".into()),
            path_class: None,
            reason: "vendor pair".into(),
            not_after: 0,
        });
        assert_eq!(
            al.allows(&h, &["CN=Example Ltd"], None, 100),
            Some("vendor pair")
        );
        // 只满足一半不放行
        assert_eq!(al.allows(&h, &["CN=Other"], None, 100), None);
        assert_eq!(al.allows(&sha256(b"y"), &["CN=Example"], None, 100), None);
        // TTL 到期即失效（用外部传入的 now，不读时钟，保证可复现）
        assert_eq!(
            al.allows(&h, &["CN=Example"], None, 100),
            Some("vendor pair")
        );
        let mut expiring = al.clone();
        expiring.rules[0].not_after = 50;
        assert_eq!(expiring.allows(&h, &["CN=Example"], None, 100), None);
    }

    /// 交叉签名场景：运维抄到的是嵌套层那个名字，文件外层写的是 OEM。
    /// 只比"第一个身份"的规则会静默失效 —— 这条测试钉住"任一身份命中即成立"。
    #[test]
    fn signer_rule_matches_any_identity_in_the_set() {
        let h = sha256(b"cross-signed-driver");
        let mut al = AllowList::default();
        al.add(AllowRule {
            sha256: Some(h),
            signer_prefix: Some("CN=Microsoft Windows Hardware Compatibility Publisher".into()),
            path_class: None,
            reason: "whql cross-signed".into(),
            not_after: 0,
        });
        let nested =
            "CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation";
        let outer = "CN=Lenovo, O=Lenovo";
        assert_eq!(
            al.allows(&h, &[outer, nested], None, 10),
            Some("whql cross-signed"),
            "嵌套层身份必须能被匹配上"
        );
        assert_eq!(
            al.allows(&h, &[outer], None, 10),
            None,
            "只有外层时不该命中"
        );
        assert_eq!(al.allows(&h, &[], None, 10), None, "无签名信息时不该命中");
    }

    #[test]
    fn empty_allow_rule_never_matches_everything() {
        let mut al = AllowList::default();
        al.add(AllowRule::default());
        assert_eq!(
            al.allows(&sha256(b"anything"), &[], None, 1),
            None,
            "空规则不得放行一切"
        );
    }

    #[test]
    fn scan_combines_layers_and_damps_allow_listed_scores() {
        let bad = sha256(b"bad-file");
        let clean = sha256(b"clean-file");
        let mut set = SigSet::new();
        set.hashes.insert(HashEntry {
            sha256: bad,
            verdict: HashVerdict::Malicious,
            name: TROJAN.into(),
            weight: 1000,
        });
        set.hashes.insert(HashEntry {
            sha256: clean,
            verdict: HashVerdict::Benign,
            name: "PUA:Win32/Ok".into(),
            weight: 0,
        });
        set.literals
            .insert(lit(1, b"evil-beacon", TROJAN, 600, true))
            .unwrap();
        set.allow.add(AllowRule {
            sha256: Some(clean),
            signer_prefix: None,
            path_class: None,
            reason: "self test".into(),
            not_after: 0,
        });
        let set = set.finish();

        let v = set.scan(&bad, b"x evil-beacon y", &[], None, 0);
        assert_eq!(v.known_malicious.as_deref(), Some(TROJAN));
        assert_eq!(v.score.value(), 1000);
        assert!(!v.evidence.is_empty());

        // 白名单 + 无恶意命中 + 弱字面串 → 分数压到提示档以下但证据保留
        let v2 = set.scan(&clean, b"nothing to see", &[], None, 0);
        assert!(v2.known_benign && v2.allow_listed.is_some());
        assert!(v2.score.value() <= 100);

        // 白名单不得掩盖强特征（"签名有效但被改"的形态）
        let v3 = set.scan(&clean, b"has EVIL-BEACON inside", &[], None, 0);
        assert!(v3.hits.iter().any(|h| h.id == 1));
        assert!(
            v3.score.value() >= 500,
            "强特征被白名单压没了：{}",
            v3.score.value()
        );
    }

    #[test]
    fn threat_names_validate_to_caro_shape() {
        let mut s = LiteralSet::new();
        // Heuristic 兜底名必须可解析
        assert!(s
            .insert(lit(1, b"x", "Heuristic:Win32/Generic", 100, false))
            .is_ok());
        assert!(s
            .insert(lit(2, b"y", "Ransom:Win64/Wanna.A1", 100, false))
            .is_ok());
        assert!(s
            .insert(lit(3, b"z", "ransom:win64/wanna.a1", 100, false))
            .is_ok());
    }

    // ————————————————— S4 结构化锚点 —————————————————

    fn key(seed: u8) -> Md5 {
        md5(&[seed])
    }

    fn anchor_line(feature: &str, digest: &Md5, weight: u16) -> String {
        format!("anchor\t{feature}\t{}\t{TROJAN}\t{weight}", digest.hex())
    }

    #[test]
    fn anchor_rules_parse_lookup_and_carry_rule_version() {
        let (dlls, funcs) = (key(1), key(2));
        let text = format!(
            "# 注释行与空行不算规则\n\n{}\n{}\t7",
            anchor_line("impash.dll", &dlls, 900),
            anchor_line("impash.func", &funcs, 600)
        );
        let db = AnchorDb::parse_compact(&text).expect("合法规则必须解析成功");
        assert_eq!(db.len(), 2);
        let e = db.lookup(Feature::ImpDlls, &dlls).expect("dll 级应命中");
        assert_eq!((e.weight, e.rule_version), (900, 1));
        let e = db.lookup(Feature::ImpFuncs, &funcs).unwrap();
        assert_eq!((e.weight, e.rule_version), (600, 7));
        // 两个算子是两条独立的键：同一个键换个算子不该命中。
        assert!(db.lookup(Feature::ImpFuncs, &dlls).is_none());

        let mut set = SigSet::new();
        set.anchors = db;
        let hits = set.match_anchors(&Features {
            imp_dlls: Some(dlls),
            imp_funcs: Some(funcs),
        });
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].feature, Feature::ImpDlls);
        assert_eq!(hits[0].digest, dlls.hex());
        assert_eq!(hits[1].name, TROJAN);
    }

    /// 静默失败是规则库最坏的失败方式：一条被"接受但读错"的规则永远不会命中，
    /// 看起来就像"这个家族我们没见过"。所以每个字段都要能把错误顶出来。
    #[test]
    fn anchor_parser_rejects_every_malformed_line() {
        let good = anchor_line("impash.dll", &key(1), 900);
        let bad: Vec<(String, &str)> = vec![
            (
                "bogus\timpash.dll\t00000000000000000000000000000000\tX\t1".into(),
                "首列不是 anchor",
            ),
            (anchor_line("imphash", &key(1), 900), "算子不认识"),
            (
                ("anchor\timpash.dll\tzzzz\t".to_string() + TROJAN + "\t900"),
                "十六进制非法",
            ),
            (
                ("anchor\timpash.dll\tdeadbeef\t".to_string() + TROJAN + "\t900"),
                "键长度不对",
            ),
            (
                format!(
                    "anchor\timpash.dll\t{}\tnot.a.valid.name\t900",
                    key(1).hex()
                ),
                "威胁名非法",
            ),
            (anchor_line("impash.dll", &key(1), 1001), "权重越界"),
            (
                "anchor\timpash.dll\t00000000000000000000000000000000".to_string(),
                "字段数不足",
            ),
            (format!("{}\tnot-a-number", good), "规则版本非法"),
        ];
        for (line, why) in bad {
            assert!(
                AnchorDb::parse_compact(&line).is_err(),
                "{why} 该报错却被接受：{line:?}"
            );
        }
        // 对照组：同一行的合法版本必须过，否则上面的断言只是"全都失败"而已。
        assert!(AnchorDb::parse_compact(&good).is_ok());
    }

    /// 无导入的 PE 不能落到"空键"上。把 `md5(空)` 当缺省值填进去，等于写一条命中
    /// 所有无导入镜像的规则 —— 那是会误伤一片的。
    #[test]
    fn absent_features_never_match_even_the_empty_digest() {
        let empty = md5(b"");
        let mut db = AnchorDb::default();
        db.insert(AnchorEntry {
            feature: Feature::ImpDlls,
            digest: empty,
            name: TROJAN.into(),
            weight: 900,
            rule_version: 1,
        });
        let mut set = SigSet::new();
        set.anchors = db;
        assert!(set.match_anchors(&Features::default()).is_empty());
        // 只有真的算出这个键才命中（键本身合法，缺项才不查）。
        assert_eq!(
            set.match_anchors(&Features {
                imp_dlls: Some(empty),
                imp_funcs: None,
            })
            .len(),
            1
        );
    }

    /// v2 条件规则：字符串计数 + 条件求值 + 作者署名进命中（DRL 的署名义务靠它落实）。
    #[test]
    fn conditional_rules_evaluate_strings_and_carry_the_author() {
        let text = r#"
rule generic_two_markers {
    meta:
        weight = 500
        author = "Neo23x0/signature-base (DRL 1.1)"
    strings:
        $a = "Mozilla/4.0 (compatible"
        $b = "connectback"
    condition:
        all of them
}
rule generic_counted {
    meta: weight = 400
    strings: $a = "psexec"
    condition: #a >= 2
}
"#;
        let mut set = SigSet::new();
        let n = set.load_rules_v2(text).expect("规则必须能装载");
        assert_eq!(n, 2);
        let m = set.rules_matcher.as_ref().expect("装载即编译");

        // 两条都成立：all-of 与计数
        let body = b"..Mozilla/4.0 (compatible; MSIE..connectback..psexec..psexec..";
        let hits = m.eval(body);
        assert_eq!(hits.len(), 2, "{hits:?}");
        let h = hits
            .iter()
            .find(|h| h.name == "generic_two_markers")
            .unwrap();
        assert_eq!(h.author, "Neo23x0/signature-base (DRL 1.1)");
        assert_eq!(h.witness.len(), 2);
        let h = hits.iter().find(|h| h.name == "generic_counted").unwrap();
        assert_eq!(h.witness, vec![("$a".to_string(), 2)]);

        // 只出现一次 ⇒ `#a >= 2` 不成立；只有 $a 没有 $b ⇒ all-of 不成立
        let hits = m.eval(b"..connectback..psexec..");
        assert!(hits.is_empty(), "{hits:?}");

        // 大小写不敏感按**每条字符串自己的修饰符**：这里没写 nocase，小写形态不该命中
        // （社区规则里 nocase 是显式声明的，引擎不许替它默认打开）
        let hits = m.eval(b"..mozilla/4.0 (compatible..CONNECTBACK..");
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn rule_compile_rejects_what_it_cannot_scan() {
        // 模式超过 trie 的长度上限（1024）⇒ 拒绝，且错误里带规则名
        let long = "A".repeat(1100);
        let text = format!(
            "rule way_too_long {{\n meta: weight = 400\n strings:\n $a = \"{long}\"\n condition: $a\n}}"
        );
        let mut set = SigSet::new();
        let e = set.load_rules_v2(&text).unwrap_err();
        assert!(format!("{e}").contains("way_too_long"), "{e}");

        // 解析错误也要带出来（不吞）
        let mut set = SigSet::new();
        assert!(set
            .load_rules_v2("rule x { meta: weight = 1\n strings: $a = \"x\"\n condition: $b\n}")
            .is_err());
    }
}
