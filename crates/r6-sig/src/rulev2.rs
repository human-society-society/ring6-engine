//! 规则格式 v2（YARA-lite）：**条件表达式**（v1.0 报告 §4.1、M5-1）。
//!
//! v1 的 S2 只会"一条字面量命中就算命中"。这一层补的是**条件**：同一个规则里可以有多条
//! 字符串，命中要不要成立由表达式决定（计数、文件大小、与/或/非）。少了它，写不出
//! "两个特征同时出现才报"这种规则，只能把阈值全推给权重 —— 而权重是分数轴的事，
//! 不是"这条形态存在不存在"的事。
//!
//! 语法（**故意小**：只做字面量 + 计数 + 大小 + 布尔，不做正则、不做模块、不做外部引用）：
//!
//! ```text
//! rule generic_loader_marker {
//!     meta:
//!         weight = 400
//!     strings:
//!         $a = "VirtualAlloc" nocase
//!         $b = "LoadLibraryA" wide
//!     condition:
//!         #a >= 1 and #b >= 2 and filesize < 10485760
//! }
//! ```
//!
//! （`meta:` / `strings:` / `condition:` **都要带冒号**；冒号后也可以直接跟内容，
//! 如 `meta: weight = 400`。段名不带冒号会被当成段内的行，报的错会指向那一行而不是这个约定。）
//!
//! 条件表达式支持：`$a`（出现过）、`#a >= N`（出现 N 次以上，`>`/`>=`/`<=`/`<`/`==`/`!=` 同）、
//! `any of them`、`all of them`、`filesize <op> <n>`、`and` / `or` / `not`、括号。
//! 优先级：`not` > `and` > `or`（与 YARA 同序）。
//!
//! **纪律**：规则名与变量名都限定为 `[A-Za-z0-9_]`，且变量必须在使用前定义 —— 解析期就把
//! 拼错的变量名拒掉。这条不是洁癖：条件里写错变量名而静默求值为假，会让规则**悄悄不生效**，
//! 而"规则不生效"在一线看起来跟"样本干净"一模一样。

use std::borrow::Cow;
use std::collections::BTreeMap;

/// 计数上限：敌意输入可以把命中数推到很大，而条件里只可能是"大于某个小常数"。
/// 超过这个数一律饱和 —— 这样计数既不会溢出，也不给"用命中数当放大器"留口子。
pub const COUNT_SATURATION: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub line: usize,
    pub what: String,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "第 {} 行：{}", self.line, self.what)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl Cmp {
    fn apply(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Cmp::Lt => lhs < rhs,
            Cmp::Le => lhs <= rhs,
            Cmp::Gt => lhs > rhs,
            Cmp::Ge => lhs >= rhs,
            Cmp::Eq => lhs == rhs,
            Cmp::Ne => lhs != rhs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    /// `$a`
    Present(String),
    /// `#a <cmp> n`
    Count(String, Cmp, u64),
    /// `any of them`
    AnyOf,
    /// `all of them`
    AllOf,
    /// `filesize <cmp> n`
    FileSize(Cmp, u64),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleString {
    pub var: String,
    pub pattern: Vec<u8>,
    pub nocase: bool,
    /// `wide` = 每个字节后面补一个 0（UTF-16LE 形态），与 YARA 同义。
    pub wide: bool,
    /// `ascii` = 原文形态。YARA 默认 true，**只有同时写 `ascii wide` 时才是两种形态都要**；
    /// 两个都为假是解析期错误（一条什么都不匹配的字符串）。这条区分不能省：
    /// 社区规则里 `ascii wide` 很常见，把它当成"只匹配 wide"会静默收窄规则，
    /// 当成"只匹配 ascii"则漏报 wide 形态 —— 两种都是没人会发现的失效。
    pub ascii: bool,
}

/// 展开成实际要匹配的字节形态（可能两种：ascii 与 wide）。
pub fn pattern_forms(s: &RuleString) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if s.ascii {
        out.push(s.pattern.clone());
    }
    if s.wide {
        let mut w = Vec::with_capacity(s.pattern.len() * 2);
        for b in &s.pattern {
            w.push(*b);
            w.push(0);
        }
        if !s.ascii {
            return vec![w];
        }
        out.push(w);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub weight: u16,
    /// 规则作者/来源署名。**不是装饰**：转接社区规则（如 signature-base，DRL 1.1）时，
    /// 许可证要求"命中消息保留作者识别"—— 证据里必须能带出这一列，否则接进来的规则
    /// 就是违约使用。也用于"这条命中该找谁复核"。
    pub author: String,
    /// **格式闸**（2026-11-21）。`format = "elf"` 的规则只在 magic 判定为 ELF 的对象上求值。
    /// 存在理由：`$elf = "\x7fELF"` 只是**字面串**——Mach-O/压缩包里只要出现这四个字节就命中，
    /// 与"这是不是 ELF"无关；`docs/规则v10b-良性命中剔除-2026-11-21.md` 里
    /// `r6_elf_beacon_http` 因在 Mach-O 良性文件 `gh` 上误命中而整条退出，就是这么来的。
    /// 闸把 L9 已有的**可观测性**变成判定前提：观测不到格式（fmt 为空）⇒ 不给判决，
    /// 与"ρ=0 必须 abstain"同一条纪律。无闸的 2 万余条既有规则行为逐字不变。
    pub format_gate: Option<String>,
    /// **Mach-O 文件类型闸**（2026-11-22）。`macho_filetype = "execute"` 的规则只在
    /// 对象是 `MH_EXECUTE` 时求值。
    ///
    /// 存在理由（实测，不是推测）：4 条 `r6_macho_v2_*` 观察规则在 672 件 macOS wheel
    /// 良性二进制上命中 **34 件**，逐件核 filetype **全部是 DYLIB/BUNDLE**（libcrypto、
    /// libcurl、libpq、libxcb、libzmq、libavformat —— 它们本来就要导出 socket/connect/
    /// chmod）；同一批规则在 67 件恶意上命中 41 件，逐件核 **全部是 EXECUTE**。
    /// 也就是说这些串本身分不开良恶，**对象类型能分开**：投递器是可执行文件，
    /// 库不是。规则语言没有头字段谓词（`uint32(12)==2` 求值器不支持），
    /// 所以把"类型"做成闸，而不是继续加字符串条件。
    pub macho_filetype: Option<u32>,
    pub strings: Vec<RuleString>,
    pub cond: Cond,
}

/// 一次求值用的观测：每条字符串的命中次数 + 文件大小 + 对象的 magic 格式。
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub counts: BTreeMap<String, usize>,
    pub filesize: u64,
    /// 只由 `magic_format_of` 产生；空串表示"观测不到/没传"，带闸规则对此一律不命中。
    pub fmt: String,
    /// 只由 [`macho_filetype_of`] 产生；`None` 表示"不是 Mach-O / 观测不到"。
    /// 带 `macho_filetype` 闸的规则对 `None` 一律不命中（与格式闸同一条 fail-closed 纪律）。
    pub macho_ft: Option<u32>,
}

/// `macho_filetype` 允许的取值。**只收名字，不收裸数字**：规则包里出现 `2` 这种
/// 数字没人看得懂，而写错名字必须在解析期硬失败（静默失效的规则看起来像"零误报"）。
pub const MACHO_FILETYPE_GATES: &[(&str, u32)] = &[("execute", 2), ("dylib", 6), ("bundle", 8)];

/// 读 Mach-O 的 `filetype`（`mach_header.filetype`，偏移 12）。
///
/// 支持 thin（大小端、32/64 位）与 fat（大小端、含 arm64e 的 0xcafebabf）。
/// **fat 的内层架构头按它自己的 magic 字节序读** —— 这里踩过一次：一律按大端读，
/// `cafebabe` 里装的 x86_64 小端头会被读成 `0x02000000`，看着像未知类型。
/// Java class 也是 `cafebabe`：常数池计数落在 nfat_arch 位置上，若它恰好是 1..=20
/// 且偏移处不是 Mach-O magic，则返回 `None`（宁可观测不到，也不要读出一个假类型）。
pub fn macho_filetype_of(b: &[u8]) -> Option<u32> {
    fn thin(b: &[u8], off: usize) -> Option<u32> {
        let h = b.get(off..off + 16)?;
        match &h[0..4] {
            b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe" => {
                Some(u32::from_le_bytes([h[12], h[13], h[14], h[15]]))
            }
            b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" => {
                Some(u32::from_be_bytes([h[12], h[13], h[14], h[15]]))
            }
            _ => None,
        }
    }
    match b.get(0..4)? {
        b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf" => {
            let n = u32::from_be_bytes(b.get(4..8)?.try_into().ok()?);
            if !(1..=20).contains(&n) {
                return None;
            }
            let off = u32::from_be_bytes(b.get(16..20)?.try_into().ok()?) as usize;
            thin(b, off)
        }
        b"\xbe\xba\xfe\xca" | b"\xbf\xba\xfe\xca" => {
            let n = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?);
            if !(1..=20).contains(&n) {
                return None;
            }
            let off = u32::from_le_bytes(b.get(16..20)?.try_into().ok()?) as usize;
            thin(b, off)
        }
        _ => thin(b, 0),
    }
}

/// 格式闸允许的取值。**只收 magic 可判的三种**，其余一律拒绝：
/// container/text/blob 需要 L9 的完整分类器，在 r6-sig 这层复制一份就是"两个格式真相"。
pub const FORMAT_GATES: &[&str] = &["elf", "macho", "pe"];

/// 只认文件头 magic 的**闸判定器**，不是 L9 的格式分类器，也不替代 `nonpe::format_of`。
/// 与 `nonpe::format_of` 的前三个分支逐字同源；这里刻意不支持 container/text/blob，
/// 因为规则闸只需要"确定不是别的格式"，不需要"完整归类"。
pub fn magic_format_of(b: &[u8]) -> &'static str {
    if b.starts_with(b"\x7fELF") {
        return "elf";
    }
    const MACHO: &[&[u8]] = &[
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    ];
    if MACHO.iter().any(|m| b.starts_with(m)) {
        return "macho";
    }
    if b.starts_with(b"MZ") {
        return "pe";
    }
    ""
}

impl Rule {
    pub fn eval(&self, f: &Facts) -> bool {
        // 闸在最前面：不过闸连条件都不求值，既省一次 trie 结果的组合，也保证
        // "观测不到格式"不会因为某条字面量恰好出现而意外出判决。
        if let Some(g) = &self.format_gate {
            if f.fmt != *g {
                return false;
            }
        }
        if let Some(want) = self.macho_filetype {
            if f.macho_ft != Some(want) {
                return false;
            }
        }
        eval_cond(&self.cond, &self.strings, f)
    }

    /// 命中时为真的变量计数（给证据用：说清是"哪几条字符串、各几次"过线的）。
    pub fn witness(&self, f: &Facts) -> Vec<(String, usize)> {
        self.strings
            .iter()
            .map(|s| {
                let n = f.counts.get(&s.var).copied().unwrap_or(0);
                (s.var.clone(), n)
            })
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// 这条规则成立时**最少**需要几条**不同的**字符串同时出现（"证据宽度"）。
    ///
    /// 为什么要有这个量：包里 20,080 条规则有 18,265 条是**单串**规则（条件就是 `$s1`），
    /// 而它们的字面量大量是 12–24 字节的通用串（编译器串、API 名、运行时提示串）。
    /// 单串规则单独就够阻断档（weight=600 ≥ block_min=500）⇒ 活系统上 4 个合法的
    /// 微软 DLL 被判 V3 并阻断（实测 2026-11-04）。
    /// 而反过来，合取规则（`$s1 and $s2`）要求**两段互不相干的字面量同时成立**，
    /// 这在活系统的通用串上基本不会发生 —— 实测同一批活系统文件里，
    /// 合取规则命中 0 件。
    ///
    /// 语义与本文件的求值器同源（`not` &gt; `and` &gt; `or`，括号同 YARA）：
    /// * `$a` / `#a >= N`（N ≥ 1）/ `any of them` → 1 条
    /// * `all of them` → 本规则定义的字符串条数
    /// * `filesize <op> N` → 0 条（大小不是内容证据）
    /// * `not X` → 0 条（否定式命中不构成"恶意证据"）
    /// * `and` → 各分支之和（变量互不相交时精确）
    /// * `or` → 各分支之最小
    pub fn evidence_breadth(&self) -> usize {
        breadth_of(&self.cond, self.strings.len())
    }

    /// 这条规则是不是**单串**形状（宽度 1）—— 即"一段字面量自己就成立"。
    pub fn is_solo(&self) -> bool {
        self.evidence_breadth() <= 1
    }
}

/// 条件表达式的"最少需要几条不同字符串"（见 [`Rule::evidence_breadth`]）。
fn breadth_of(c: &Cond, n_strings: usize) -> usize {
    match c {
        Cond::Present(_) => 1,
        Cond::Count(_, op, n) => {
            // 问的是"条件成立时这条串**必须在场**吗"：把 count=0 代进去，
            // 条件还成立 ⇒ 不需要这条串（宽度 0）；条件不成立 ⇒ 需要（宽度 1）。
            match op {
                Cmp::Gt => usize::from(*n != u64::MAX),
                Cmp::Ge | Cmp::Eq => usize::from(*n >= 1),
                Cmp::Ne => usize::from(*n == 0),
                Cmp::Lt | Cmp::Le => 0,
            }
        }
        Cond::AnyOf => 1,
        Cond::AllOf => n_strings,
        Cond::FileSize(_, _) => 0,
        Cond::Not(_) => 0,
        Cond::And(v) => v.iter().map(|x| breadth_of(x, n_strings)).sum(),
        Cond::Or(v) => v
            .iter()
            .map(|x| breadth_of(x, n_strings))
            .min()
            .unwrap_or(0),
    }
}

fn eval_cond(c: &Cond, strings: &[RuleString], f: &Facts) -> bool {
    match c {
        Cond::Present(v) => f.counts.get(v).copied().unwrap_or(0) > 0,
        Cond::Count(v, op, n) => {
            let got = f.counts.get(v).copied().unwrap_or(0).min(COUNT_SATURATION) as u64;
            op.apply(got, *n)
        }
        Cond::AnyOf => strings
            .iter()
            .any(|s| f.counts.get(&s.var).copied().unwrap_or(0) > 0),
        Cond::AllOf => strings
            .iter()
            .all(|s| f.counts.get(&s.var).copied().unwrap_or(0) > 0),
        Cond::FileSize(op, n) => op.apply(f.filesize, *n),
        Cond::Not(x) => !eval_cond(x, strings, f),
        Cond::And(v) => v.iter().all(|x| eval_cond(x, strings, f)),
        Cond::Or(v) => v.iter().any(|x| eval_cond(x, strings, f)),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 求值全部规则，返回命中的（保持定义顺序 —— 证据的可读性靠顺序稳定）。
    pub fn eval_all(&self, f: &Facts) -> Vec<(&Rule, Vec<(String, usize)>)> {
        self.rules
            .iter()
            .filter(|r| r.eval(f))
            .map(|r| (r, r.witness(f)))
            .collect()
    }

    pub fn parse(text: &str) -> Result<RuleSet, RuleError> {
        // 2026-11-18 响应优化：绝大多数行无需展开，用 Cow 借用原文本，
        // 避免为 18 万行每行都做一次 String 分配（实测 parse 从 1.29s 降到见 bench_rules）。
        // 先做一遍"行展开"：`meta:` / `strings:` / `condition:` 后面可以直接跟内容
        // （`meta: weight = 1`、`strings: $a = "x"  $b = "y"`），展开成一行一条，
        // 免得状态机里到处判断"这一行既开段又带内容"。
        let mut lines: Vec<(usize, Cow<'_, str>)> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let l = strip_comment(raw).trim();
            if l.is_empty() {
                continue;
            }
            let mut expanded_any = false;
            for kw in ["meta:", "strings:", "condition:"] {
                let Some(rest) = l.strip_prefix(kw) else {
                    continue;
                };
                let rest = rest.trim();
                if rest.is_empty() {
                    lines.push((i + 1, Cow::Borrowed(kw)));
                } else if kw == "strings:" {
                    lines.push((i + 1, Cow::Borrowed(kw)));
                    for part in rest.split('$').skip(1) {
                        lines.push((i + 1, Cow::Owned(format!("${}", part.trim()))));
                    }
                } else {
                    lines.push((i + 1, Cow::Borrowed(kw)));
                    lines.push((i + 1, Cow::Borrowed(rest)));
                }
                expanded_any = true;
                break;
            }
            if !expanded_any {
                lines.push((i + 1, Cow::Borrowed(l)));
            }
        }

        let mut rules = Vec::new();
        let mut cur: Option<Rule> = None;
        let mut section = Section::Head;
        let mut cond_src = String::new();
        let mut cond_line = 0usize;

        for (line_no, line) in lines {
            let line: &str = &line;
            if let Some(rest) = line.strip_prefix("rule ") {
                if cur.is_some() {
                    return Err(err(line_no, "上一条规则没有以 `}` 结束"));
                }
                let name = rest.trim_end_matches('{').trim().to_string();
                ident(&name, line_no)?;
                cur = Some(Rule {
                    name,
                    weight: 0,
                    author: String::new(),
                    format_gate: None,
                    macho_filetype: None,
                    strings: Vec::new(),
                    cond: Cond::AnyOf, // 占位；解析到 condition 时替换
                });
                section = Section::Meta;
                continue;
            }
            if line == "}" {
                let Some(mut r) = cur.take() else {
                    return Err(err(line_no, "`}` 没有对应的 rule"));
                };
                if cond_src.trim().is_empty() {
                    return Err(err(cond_line.max(line_no), "规则没有 condition"));
                }
                let toks = tokenize(&cond_src, cond_line)?;
                let mut p = Parser {
                    toks: &toks,
                    pos: 0,
                    strings: &r.strings,
                };
                // 条件解析器只认记号，不认行号；它报 0 行的一律换成 condition 的起始行 ——
                // 报"第 0 行"等于没报，而规则写错却不知道哪一行是最常见的用法错误。
                let at_cond = |e: RuleError| {
                    if e.line == 0 {
                        err(cond_line, &e.what)
                    } else {
                        e
                    }
                };
                let cond = p.expr().map_err(at_cond)?;
                if p.pos != toks.len() {
                    return Err(err(cond_line, "condition 里有多余的记号"));
                }
                if r.strings.is_empty() {
                    return Err(err(
                        line_no,
                        "规则没有 strings（v2 不接受纯 filesize 规则）",
                    ));
                }
                if r.weight == 0 || r.weight > crate::MAX_SCORE {
                    return Err(err(
                        line_no,
                        &format!("weight 必须在 1..={}（千分制）", crate::MAX_SCORE),
                    ));
                }
                r.cond = cond;
                if rules.iter().any(|x: &Rule| x.name == r.name) {
                    return Err(err(line_no, &format!("规则名重复：{}", r.name)));
                }
                rules.push(r);
                section = Section::Head;
                cond_src.clear();
                continue;
            }
            match line {
                "meta:" => {
                    section = Section::Meta;
                    continue;
                }
                "strings:" => {
                    section = Section::Strings;
                    continue;
                }
                "condition:" => {
                    section = Section::Condition;
                    cond_line = line_no;
                    continue;
                }
                _ => {}
            }
            match section {
                Section::Meta => {
                    let cur = cur
                        .as_mut()
                        .ok_or_else(|| err(line_no, "meta 不在 rule 内"))?;
                    if let Some(v) = line.strip_prefix("weight") {
                        let v = v.trim_start().strip_prefix('=').unwrap_or("").trim();
                        let w: u16 = v.parse().map_err(|_| err(line_no, "weight 不是数字"))?;
                        cur.weight = w;
                    } else if let Some(v) = line.strip_prefix("author") {
                        // 签名的形状与 weight 一致：`author = "..."` 或 `author = 文本`
                        let v = v.trim_start().strip_prefix('=').unwrap_or("").trim();
                        cur.author = v.trim_matches('"').to_string();
                    } else if let Some(v) = line.strip_prefix("macho_filetype") {
                        // Mach-O 类型闸。与 format 闸一样：写错必须解析期硬失败。
                        let v = v.trim_start().strip_prefix('=').unwrap_or("").trim();
                        let g = v.trim_matches('"');
                        let ft = MACHO_FILETYPE_GATES
                            .iter()
                            .find(|(n, _)| *n == g)
                            .map(|(_, w)| *w)
                            .ok_or_else(|| {
                                err(
                                    line_no,
                                    &format!(
                                        "macho_filetype 只能是 {:?}，收到 {g:?}",
                                        MACHO_FILETYPE_GATES.iter().map(|(n, _)| *n).collect::<Vec<_>>()
                                    ),
                                )
                            })?;
                        cur.macho_filetype = Some(ft);
                    } else if let Some(v) = line.strip_prefix("format") {
                        // 格式闸。写错格式名必须**解析期硬失败**：静默失效的规则
                        // 看起来像"零误报"，实际是"从不求值"，比误报更难发现。
                        let v = v.trim_start().strip_prefix('=').unwrap_or("").trim();
                        let g = v.trim_matches('"').to_string();
                        if !FORMAT_GATES.contains(&g.as_str()) {
                            return Err(err(
                                line_no,
                                &format!("format 只能是 {:?}，收到 {g:?}", FORMAT_GATES),
                            ));
                        }
                        cur.format_gate = Some(g);
                    } else {
                        return Err(err(
                            line_no,
                            "meta 段只认 `weight = N` / `author = \"...\"` / `format = \"...\"` / `macho_filetype = \"execute\"`",
                        ));
                    }
                }
                Section::Strings => {
                    let r = cur
                        .as_mut()
                        .ok_or_else(|| err(line_no, "strings 不在 rule 内"))?;
                    r.strings.push(parse_string_line(line, line_no)?);
                }
                Section::Condition => {
                    if !cond_src.is_empty() {
                        cond_src.push(' ');
                    }
                    cond_src.push_str(line);
                }
                Section::Head => {
                    return Err(err(
                        line_no,
                        "这一行不在 rule 内（也不在 meta/strings/condition 段）",
                    ));
                }
            }
        }
        if cur.is_some() {
            return Err(err(text.lines().count(), "文件结束时还有没闭合的 rule"));
        }
        if rules.is_empty() {
            return Err(err(1, "一个规则都没有（空文件不是合法的规则库）"));
        }
        Ok(RuleSet { rules })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Head,
    Meta,
    Strings,
    Condition,
}

fn strip_comment(line: &str) -> &str {
    // `#` 在 condition 里是计数记号（`#a`），所以注释只认 `//`；行首 `#` 由调用方处理。
    //
    // **引号感知**：规则字符串里带 `//` 太常见了（`"http://…"` 是最典型的 IOC 形态），
    // 不看引号地切 `//` 会把字符串拦腰截断，报"没有闭合的双引号" —— 实测就是被
    // signature-base 转接过来的 1818 条规则抓到的（第 948 行，一条 URL 字符串）。
    let b = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        if in_str {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn err(line: usize, what: &str) -> RuleError {
    RuleError {
        line,
        what: what.to_string(),
    }
}

fn ident(name: &str, line: usize) -> Result<(), RuleError> {
    if name.is_empty() {
        return Err(err(line, "规则名不能为空"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(err(line, "规则名只允许 [A-Za-z0-9_]"));
    }
    if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return Err(err(line, "规则名不能以数字开头"));
    }
    Ok(())
}

/// 变量名（`$` 后面的部分）的字符集。**与规则名不同：允许数字开头** ——
/// YARA 自己允许（signature-base 里就有 `$3RAT`），社区规则转接时会原样带过来；
/// 卡数字开头只会把一条能用的规则拒在门外，而拒的理由是我们的解析器比 YARA 更严。
fn var_ident(name: &str, line: usize) -> Result<(), RuleError> {
    if name.is_empty() {
        return Err(err(line, "变量名不能为空"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(err(line, "变量名只允许 [A-Za-z0-9_]"));
    }
    Ok(())
}

fn parse_string_line(line: &str, line_no: usize) -> Result<RuleString, RuleError> {
    let Some(rest) = line.strip_prefix('$') else {
        return Err(err(line_no, "strings 段每行都要以 `$name = \"...\"` 开头"));
    };
    let Some((name, tail)) = rest.split_once('=') else {
        return Err(err(line_no, "缺 `=`"));
    };
    let var = format!("${}", name.trim());
    var_ident(var.trim_start_matches('$'), line_no)?;
    let tail = tail.trim();
    let Some(q_end) = closing_quote(tail) else {
        return Err(err(line_no, "字符串没有闭合的双引号"));
    };
    let literal = &tail[1..q_end];
    let mut s = RuleString {
        var,
        pattern: unescape(literal, line_no)?,
        nocase: false,
        wide: false,
        ascii: true,
    };
    for flag in tail[q_end + 1..].split_whitespace() {
        match flag {
            "nocase" => s.nocase = true,
            "wide" => s.wide = true,
            "ascii" => s.ascii = true,
            other => return Err(err(line_no, &format!("不认识的修饰符 {other:?}"))),
        }
    }
    // YARA 语义的显式下界：`wide` 一旦出现，`ascii` 就不再是隐式默认，除非明写。
    if s.wide && !tail[q_end + 1..].split_whitespace().any(|f| f == "ascii") {
        s.ascii = false;
    }
    if s.pattern.is_empty() {
        return Err(err(line_no, "空字符串模式没有意义"));
    }
    Ok(s)
}

fn closing_quote(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn unescape(s: &str, line_no: usize) -> Result<Vec<u8>, RuleError> {
    let mut out = Vec::with_capacity(s.len());
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match it.next() {
            Some(b'n') => out.push(b'\n'),
            Some(b'r') => out.push(b'\r'),
            Some(b't') => out.push(b'\t'),
            Some(b'0') => out.push(0),
            Some(b'\\') => out.push(b'\\'),
            Some(b'"') => out.push(b'"'),
            Some(b'x') => {
                let h = [it.next(), it.next()];
                let hex: String = h
                    .iter()
                    .map(|c| c.map(|x| x as char).unwrap_or(' '))
                    .collect();
                let v = u8::from_str_radix(hex.trim(), 16)
                    .map_err(|_| err(line_no, "\\x 后面要跟两位十六进制"))?;
                out.push(v);
            }
            _ => {
                return Err(err(
                    line_no,
                    "不认识的转义；只认 \\n \\r \\t \\0 \\\\ \\\" \\xNN",
                ))
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Var(String),
    Count(String),
    AnyOf,
    AllOf,
    FileSize,
    And,
    Or,
    Not,
    LParen,
    RParen,
    Cmp(Cmp),
    Num(u64),
}

fn tokenize(src: &str, line_no: usize) -> Result<Vec<Tok>, RuleError> {
    let mut out = Vec::new();
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match c {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'$' | b'#' => {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j == start {
                    return Err(err(line_no, "`$`/`#` 后面要跟变量名"));
                }
                let name = format!("${}", &src[start..j]);
                out.push(if c == b'$' {
                    Tok::Var(name)
                } else {
                    Tok::Count(name)
                });
                i = j;
            }
            b'<' | b'>' | b'=' | b'!' => {
                let two = if i + 1 < b.len() {
                    Some(b[i + 1])
                } else {
                    None
                };
                let (cmp, len) = match (c, two) {
                    (b'<', Some(b'=')) => (Cmp::Le, 2),
                    (b'>', Some(b'=')) => (Cmp::Ge, 2),
                    (b'=', Some(b'=')) => (Cmp::Eq, 2),
                    (b'!', Some(b'=')) => (Cmp::Ne, 2),
                    (b'<', _) => (Cmp::Lt, 1),
                    (b'>', _) => (Cmp::Gt, 1),
                    _ => return Err(err(line_no, "孤立的 `=`/`!`（相等要写 `==`）")),
                };
                out.push(Tok::Cmp(cmp));
                i += len;
            }
            _ if c.is_ascii_digit() => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                    i += 1;
                }
                let digits = src[start..i].replace('_', "");
                let n: u64 = digits
                    .parse()
                    .map_err(|_| err(line_no, &format!("数字太大：{digits}")))?;
                out.push(Tok::Num(n));
            }
            _ if c.is_ascii_alphanumeric() => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                match &src[start..i] {
                    "any" => {
                        // `any of them`
                        skip_ws(b, &mut i);
                        let k = take_word(b, &mut i);
                        if k != "of" {
                            return Err(err(line_no, "`any` 只用在 `any of them` 里"));
                        }
                        skip_ws(b, &mut i);
                        if take_word(b, &mut i) != "them" {
                            return Err(err(
                                line_no,
                                "只支持 `any of them`（不支持 `any of ($a*)`）",
                            ));
                        }
                        out.push(Tok::AnyOf);
                    }
                    "all" => {
                        skip_ws(b, &mut i);
                        if take_word(b, &mut i) != "of" {
                            return Err(err(line_no, "`all` 只用在 `all of them` 里"));
                        }
                        skip_ws(b, &mut i);
                        if take_word(b, &mut i) != "them" {
                            return Err(err(line_no, "只支持 `all of them`"));
                        }
                        out.push(Tok::AllOf);
                    }
                    "filesize" => out.push(Tok::FileSize),
                    "and" => out.push(Tok::And),
                    "or" => out.push(Tok::Or),
                    "not" => out.push(Tok::Not),
                    other => {
                        return Err(err(
                            line_no,
                            &format!("不认识的记号 {other:?}（变量要写 `$`/`#`）"),
                        ))
                    }
                }
            }
            _ => return Err(err(line_no, &format!("不认识的字符 {:?}", c as char))),
        }
    }
    Ok(out)
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn take_word(b: &[u8], i: &mut usize) -> String {
    let start = *i;
    while *i < b.len() && (b[*i].is_ascii_alphanumeric() || b[*i] == b'_') {
        *i += 1;
    }
    String::from_utf8_lossy(&b[start..*i]).into_owned()
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    strings: &'a [RuleString],
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    /// `or` 优先级最低
    fn expr(&mut self) -> Result<Cond, RuleError> {
        let mut parts = vec![self.and_expr()?];
        while matches!(self.peek(), Some(Tok::Or)) {
            self.pos += 1;
            parts.push(self.and_expr()?);
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            Cond::Or(parts)
        })
    }

    fn and_expr(&mut self) -> Result<Cond, RuleError> {
        let mut parts = vec![self.unary()?];
        while matches!(self.peek(), Some(Tok::And)) {
            self.pos += 1;
            parts.push(self.unary()?);
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            Cond::And(parts)
        })
    }

    fn unary(&mut self) -> Result<Cond, RuleError> {
        if matches!(self.peek(), Some(Tok::Not)) {
            self.pos += 1;
            return Ok(Cond::Not(Box::new(self.unary()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Cond, RuleError> {
        let Some(t) = self.peek().cloned() else {
            return Err(err(0, "condition 在这里就结束了"));
        };
        match t {
            Tok::LParen => {
                self.pos += 1;
                let e = self.expr()?;
                if !matches!(self.peek(), Some(Tok::RParen)) {
                    return Err(err(0, "括号没有闭合"));
                }
                self.pos += 1;
                Ok(e)
            }
            Tok::Var(v) => {
                self.pos += 1;
                self.defined(&v)?;
                Ok(Cond::Present(v))
            }
            Tok::Count(v) => {
                self.pos += 1;
                self.defined(&v)?;
                let Some(Tok::Cmp(op)) = self.peek().cloned() else {
                    return Err(err(0, "`#var` 后面必须跟比较（如 `#a >= 1`）"));
                };
                self.pos += 1;
                let Some(Tok::Num(n)) = self.peek().cloned() else {
                    return Err(err(0, "比较后面必须跟数字"));
                };
                self.pos += 1;
                Ok(Cond::Count(v, op, n))
            }
            Tok::AnyOf => {
                self.pos += 1;
                Ok(Cond::AnyOf)
            }
            Tok::AllOf => {
                self.pos += 1;
                Ok(Cond::AllOf)
            }
            Tok::FileSize => {
                self.pos += 1;
                let Some(Tok::Cmp(op)) = self.peek().cloned() else {
                    return Err(err(0, "`filesize` 后面必须跟比较"));
                };
                self.pos += 1;
                let Some(Tok::Num(n)) = self.peek().cloned() else {
                    return Err(err(0, "比较后面必须跟数字"));
                };
                self.pos += 1;
                Ok(Cond::FileSize(op, n))
            }
            other => Err(err(0, &format!("condition 里不该出现 {other:?}"))),
        }
    }

    fn defined(&self, var: &str) -> Result<(), RuleError> {
        if self.strings.iter().any(|s| s.var == var) {
            Ok(())
        } else {
            Err(err(
                0,
                &format!("变量 {var} 没有在 strings 段定义（这条规则不允许静默不生效）"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(pairs: &[(&str, usize)], size: u64) -> Facts {
        Facts {
            counts: pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect(),
            filesize: size,
            ..Default::default()
        }
    }

    const SRC: &str = r#"
// 装载器形态：两个 API 名不同层次地同时出现
rule generic_loader_marker {
    meta:
        weight = 400
    strings:
        $a = "VirtualAlloc" nocase
        $b = "LoadLibraryA" wide
        $c = "\x4d\x5a\x90\x00"   // MZ 头 + 对齐
    condition:
        (#a >= 1 and #b >= 2) and filesize < 10485760 and $c
}
"#;

    #[test]
    fn parses_the_documented_shape() {
        let rs = RuleSet::parse(SRC).unwrap();
        assert_eq!(rs.len(), 1);
        let r = &rs.rules[0];
        assert_eq!(r.name, "generic_loader_marker");
        assert_eq!(r.weight, 400);
        assert_eq!(r.strings.len(), 3);
        assert!(r.strings[0].nocase);
        assert!(r.strings[1].wide);
        assert_eq!(r.strings[2].pattern, vec![0x4d, 0x5a, 0x90, 0x00]);
        // `wide` 单独出现 ⇒ 只匹配 UTF-16LE 形态（ascii 不再隐式生效，YARA 同义）
        let forms = pattern_forms(&r.strings[1]);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].len(), "LoadLibraryA".len() * 2);
        // 无修饰符 ⇒ 只匹配 ascii 形态
        let forms = pattern_forms(&r.strings[2]);
        assert_eq!(forms, vec![vec![0x4d, 0x5a, 0x90, 0x00]]);
    }

    #[test]
    fn ascii_and_wide_together_mean_both_forms() {
        let src =
            "rule t {\n meta: weight = 1\n strings: $a = \"evil\" ascii wide\n condition: $a\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        let forms = pattern_forms(&r.strings[0]);
        assert_eq!(forms.len(), 2, "两种形态都要");
        assert_eq!(forms[0], b"evil".to_vec());
        assert_eq!(forms[1], b"e\x00v\x00i\x00l\x00".to_vec());
    }

    #[test]
    fn strings_may_contain_comment_markers_and_urls() {
        // 真实数据抓到的：`//` 不看引号地切会把 URL 字符串拦腰截断
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"http://evil.example/x\"\n condition: $a\n}";
        let rs = RuleSet::parse(src).expect("URL 字符串必须能解析");
        assert_eq!(
            rs.rules[0].strings[0].pattern,
            b"http://evil.example/x".to_vec()
        );
        // 行尾注释仍然要能被剥掉
        let src2 = "rule t {\n meta: weight = 1 // 注释\n strings: $a = \"abc\"\n condition: $a\n}";
        let rs2 = RuleSet::parse(src2).unwrap();
        assert_eq!(rs2.rules[0].weight, 1);
    }

    #[test]
    fn variable_names_may_start_with_a_digit_like_yara() {
        let src = "rule t {\n meta: weight = 1\n strings: $3RAT = \"D:\\\\rang\\\\TOOL\\\\3RAT\"\n condition: $3RAT\n}";
        let rs = RuleSet::parse(src).expect("YARA 允许数字开头的变量名（signature-base 里就有）");
        let r = &rs.rules[0];
        let f = Facts {
            counts: [("$3RAT".to_string(), 1)].into_iter().collect(),
            filesize: 100,
            ..Default::default()
        };
        assert!(r.eval(&f));
        // 规则名仍然不许数字开头（YARA 同规矩）
        let bad = "rule 9lives {\n meta: weight = 1\n strings: $a = \"x\"\n condition: $a\n}";
        assert!(RuleSet::parse(bad).is_err());
    }

    #[test]
    fn and_binds_tighter_than_or() {
        let src = r#"
rule t {
    meta: weight = 100
    strings: $a = "a"  $b = "b"  $c = "c"
    condition: $a or $b and $c
}
"#;
        let rs = RuleSet::parse(src).unwrap();
        let r = &rs.rules[0];
        // 解析成 `$a or ($b and $c)`：只有 $b 或只有 $c 时都必须**不**成立
        assert!(
            !r.eval(&facts(&[("$b", 1)], 10)),
            "只有 $b：and 那一支缺 $c"
        );
        assert!(!r.eval(&facts(&[("$c", 1)], 10)));
        assert!(!r.eval(&facts(&[], 10)));
        assert!(r.eval(&facts(&[("$a", 1)], 10)));
        assert!(r.eval(&facts(&[("$b", 1), ("$c", 1)], 10)));
    }

    #[test]
    fn not_binds_tighter_than_and() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n $b = \"b\"\n condition: not $a and $b\n}";
        let rs = RuleSet::parse(src).unwrap();
        let r = &rs.rules[0];
        assert!(r.eval(&facts(&[("$b", 1)], 1)));
        assert!(!r.eval(&facts(&[("$a", 1), ("$b", 1)], 1)));
    }

    #[test]
    fn counts_compare_against_the_observed_number() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: #a >= 2\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        assert!(!r.eval(&facts(&[("$a", 1)], 1)));
        assert!(r.eval(&facts(&[("$a", 2)], 1)));
        assert!(r.eval(&facts(&[("$a", 99)], 1)));
    }

    #[test]
    fn count_saturates_instead_of_overflowing() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: #a > 999999\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        // 观测值被饱和到 1_000_000 ⇒ `> 999999` 成立，且不受 usize 上界影响
        assert!(r.eval(&facts(&[("$a", usize::MAX)], 1)));
    }

    #[test]
    fn any_and_all_of_them_look_at_the_whole_string_set() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n $b = \"b\"\n condition: all of them\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        assert!(!r.eval(&facts(&[("$a", 1)], 1)));
        assert!(r.eval(&facts(&[("$a", 1), ("$b", 1)], 1)));
        let src2 = src.replace("all of them", "any of them");
        let r2 = RuleSet::parse(&src2).unwrap().rules.remove(0);
        assert!(r2.eval(&facts(&[("$b", 1)], 1)));
        assert!(!r2.eval(&facts(&[], 1)));
    }

    #[test]
    fn filesize_uses_the_whole_file_not_the_scan_window() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: $a and filesize <= 1024\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        assert!(r.eval(&facts(&[("$a", 1)], 1024)));
        assert!(!r.eval(&facts(&[("$a", 1)], 1025)));
    }

    #[test]
    fn a_missing_observation_is_zero_not_an_error() {
        // 计数表里没有这个变量（引擎没喂）时按 0 处理：`!= 0` 为假、`== 0` 为真
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\" $b = \"b\"\n condition: $a and #b == 0\n}";
        let r = RuleSet::parse(src).unwrap().rules.remove(0);
        assert!(r.eval(&facts(&[("$a", 1)], 1)));
    }

    #[test]
    fn undefined_variables_are_rejected_at_parse_time() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: $typo\n}";
        let e = RuleSet::parse(src).unwrap_err();
        assert!(e.what.contains("$typo"), "{e}");
    }

    #[test]
    fn syntax_errors_carry_a_line_number() {
        let src = "rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: #a >= \n}";
        let e = RuleSet::parse(src).unwrap_err();
        assert_eq!(e.line, 4, "{e}");
    }

    #[test]
    fn structural_errors_are_errors_not_silence() {
        for (src, want) in [
            ("", "一个规则都没有"),
            ("rule t {\n meta: weight = 1\n strings: $a = \"a\"\n}", "没有 condition"),
            ("rule t {\n meta: weight = 1\n strings:\n condition: filesize < 10\n}", "没有 strings"),
            ("rule t {\n meta: weight = 0\n strings: $a = \"a\"\n condition: $a\n}", "weight"),
            ("rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: $a\n\n", "没闭合"),
            ("rule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: $a\n}\nrule t {\n meta: weight = 1\n strings: $a = \"a\"\n condition: $a\n}", "重复"),
        ] {
            let e = RuleSet::parse(src).unwrap_err();
            assert!(e.what.contains(want), "期望错误含 {want:?}，实得 {e:?}");
        }
    }

    #[test]
    fn unknown_modifiers_and_bad_escapes_are_rejected() {
        let e = RuleSet::parse(
            "rule t {\n meta: weight = 1\n strings: $a = \"a\" fullword\n condition: $a\n}",
        )
        .unwrap_err();
        assert!(e.what.contains("fullword"), "{e}");
        let e = RuleSet::parse(
            "rule t {\n meta: weight = 1\n strings: $a = \"a\\q\"\n condition: $a\n}",
        )
        .unwrap_err();
        assert!(e.what.contains("转义"), "{e}");
    }

    #[test]
    fn witness_reports_only_the_variables_that_fired() {
        let rs = RuleSet::parse(SRC).unwrap();
        let r = &rs.rules[0];
        let w = r.witness(&facts(&[("$a", 3), ("$b", 0), ("$c", 1)], 100));
        assert_eq!(w, vec![("$a".to_string(), 3), ("$c".to_string(), 1)]);
    }

    #[test]
    fn eval_all_keeps_definition_order() {
        let src = r#"
rule z_first {
    meta: weight = 1
    strings: $a = "a"
    condition: $a
}
rule a_second {
    meta: weight = 2
    strings: $b = "b"
    condition: $b
}
"#;
        let rs = RuleSet::parse(src).unwrap();
        let hits = rs.eval_all(&facts(&[("$a", 1), ("$b", 1)], 1));
        let names: Vec<&str> = hits.iter().map(|(r, _)| r.name.as_str()).collect();
        assert_eq!(names, vec!["z_first", "a_second"]);
    }

    // ── 格式闸（2026-11-21）─────────────────────────────────────────────
    // 回归目标：`r6_elf_beacon_http` 曾在 Mach-O 良性文件 `gh` 上误命中并被迫退出整条规则，
    // 因为 `$elf = "\x7fELF"` 只是字面串。闸把"是不是这个格式"从字符串匹配升级成硬前提。
    const GATED: &str = r#"
rule elf_only {
    meta:
        weight = 480
        format = "elf"
    strings:
        $elf = "\x7fELF"
        $a = "HTTP/1.1"
    condition:
        $elf and $a
}
"#;

    #[test]
    fn format_gate_rejects_macho_carrying_elf_bytes() {
        let rs = RuleSet::parse(GATED).unwrap();
        assert_eq!(rs.rules[0].format_gate.as_deref(), Some("elf"));
        // Mach-O 头 + 内嵌 "\x7fELF" + "HTTP/1.1"：字面串条件全真，但格式闸必须否掉。
        let mut macho = b"\xcf\xfa\xed\xfe".to_vec();
        macho.extend_from_slice(b"junk\x7fELF junk HTTP/1.1");
        assert_eq!(magic_format_of(&macho), "macho");
        let f = Facts {
            counts: [("$elf".to_string(), 1), ("$a".to_string(), 1)]
                .into_iter()
                .collect(),
            filesize: macho.len() as u64,
            fmt: magic_format_of(&macho).to_string(),
            macho_ft: macho_filetype_of(&macho),
        };
        assert!(!rs.rules[0].eval(&f), "Mach-O 不得命中 ELF 闸规则");
    }

    #[test]
    fn format_gate_fails_closed_when_format_unobserved() {
        let rs = RuleSet::parse(GATED).unwrap();
        // 观测不到格式（空串）⇒ abstain，即使字面量全中也不出判决。
        let f = Facts {
            counts: [("$elf".to_string(), 1), ("$a".to_string(), 1)]
                .into_iter()
                .collect(),
            filesize: 100,
            ..Default::default()
        };
        assert!(!rs.rules[0].eval(&f), "ρ=0 必须 abstain");
        // 真 ELF 上正常放行。
        let mut f2 = f.clone();
        f2.fmt = "elf".to_string();
        assert!(rs.rules[0].eval(&f2));
    }

    #[test]
    fn format_gate_rejects_unknown_value_at_parse_time() {
        let bad = GATED.replace("format = \"elf\"", "format = \"ELF \"");
        assert!(RuleSet::parse(&bad).is_err(), "写错的闸必须解析期硬失败");
        let good_legacy = GATED.replace("        format = \"elf\"\n", "");
        let rs = RuleSet::parse(&good_legacy).unwrap();
        assert_eq!(rs.rules[0].format_gate, None, "无闸规则行为不变");
    }

    #[test]
    fn magic_format_matches_l9_for_three_gates() {
        assert_eq!(magic_format_of(b"\x7fELF\x02\x01\x01"), "elf");
        assert_eq!(magic_format_of(b"\xfe\xed\xfa\xcf"), "macho");
        assert_eq!(magic_format_of(b"MZ\x90\x00"), "pe");
        // container/text/blob 不属于闸白名单：这层只回答"确定是哪种"，不假装能完整归类。
        assert_eq!(magic_format_of(b"PK\x03\x04"), "");
        assert_eq!(magic_format_of(b"#!/bin/sh\n"), "");
    }

    // ---- Mach-O 文件类型闸（2026-11-22）----

    const MACHO_GATED: &str = r#"
rule m_dropper {
    meta:
        weight = 400
        format = "macho"
        macho_filetype = "execute"
        author = "test"
    strings:
        $a = "_socket"
        $b = "_connect"
    condition:
        $a and $b
}
"#;

    /// thin 头：magic + 8 字节 + filetype。`le=true` 时用小端（x86_64/arm64）。
    fn thin(magic: [u8; 4], ft: u32, le: bool) -> Vec<u8> {
        let mut v = magic.to_vec();
        v.extend_from_slice(&[0u8; 8]);
        let b = if le { ft.to_le_bytes() } else { ft.to_be_bytes() };
        v.extend_from_slice(&b);
        v
    }

    #[test]
    fn macho_filetype_gate_parses_and_rejects_unknown_names() {
        let rs = RuleSet::parse(MACHO_GATED).unwrap();
        assert_eq!(rs.rules[0].macho_filetype, Some(2));
        let bad = MACHO_GATED.replace("macho_filetype = \"execute\"", "macho_filetype = \"2\"");
        assert!(RuleSet::parse(&bad).is_err(), "裸数字/写错名字必须解析期硬失败");
    }

    #[test]
    fn macho_filetype_gate_only_matches_execute_and_fails_closed() {
        let rs = RuleSet::parse(MACHO_GATED).unwrap();
        let base = Facts {
            counts: [("$a".to_string(), 1), ("$b".to_string(), 1)]
                .into_iter()
                .collect(),
            filesize: 4096,
            fmt: "macho".to_string(),
            ..Default::default()
        };
        // 观测不到类型（None）⇒ 不命中。
        assert!(!rs.rules[0].eval(&base), "ρ(type)=0 必须 abstain");
        let mut exe = base.clone();
        exe.macho_ft = Some(2);
        assert!(rs.rules[0].eval(&exe), "MH_EXECUTE 应命中");
        // dylib/bundle 上不命中 —— 这就是 34 件良性 libcrypto/libcurl 误报的闸。
        for ft in [6u32, 8, 1] {
            let mut f = base.clone();
            f.macho_ft = Some(ft);
            assert!(!rs.rules[0].eval(&f), "filetype={ft} 不得命中 execute 闸");
        }
    }

    #[test]
    fn macho_filetype_of_reads_thin_fat_and_swapped_headers() {
        // thin：小端 64 位（x86_64/arm64 的真实形态）
        assert_eq!(macho_filetype_of(&thin([0xcf, 0xfa, 0xed, 0xfe], 2, true)), Some(2));
        // thin：大端 32 位（PPC）
        assert_eq!(macho_filetype_of(&thin([0xfe, 0xed, 0xfa, 0xce], 2, false)), Some(2));
        // fat：cafebabe + 1 个架构，arch 头在 32 字节处，内层是小端 64 位
        let inner = thin([0xcf, 0xfa, 0xed, 0xfe], 2, true);
        let mut fat = Vec::new();
        fat.extend_from_slice(b"\xca\xfe\xba\xbe");
        fat.extend_from_slice(&1u32.to_be_bytes());          // nfat_arch
        fat.extend_from_slice(&0x0100_0007i32.to_be_bytes()); // cputype x86_64
        fat.extend_from_slice(&3u32.to_be_bytes());           // cpusubtype
        fat.extend_from_slice(&32u32.to_be_bytes());          // offset
        fat.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());           // align
        fat.resize(32, 0);
        fat.extend_from_slice(&inner);
        assert_eq!(macho_filetype_of(&fat), Some(2), "fat 内层必须按自己的字节序读");
        // Java class 也是 cafebabe：常数池计数落在 nfat_arch 位置，不能读出假类型
        let mut java = b"\xca\xfe\xba\xbe".to_vec();
        java.extend_from_slice(&0x0000_0034u32.to_be_bytes()); // major version 52
        java.extend_from_slice(&[0u8; 32]);
        assert_eq!(macho_filetype_of(&java), None);
        // 非 Mach-O
        assert_eq!(macho_filetype_of(b"MZ\x90\x00"), None);
    }
}
