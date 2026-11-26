#![forbid(unsafe_code)]
//! L5：托管代码静态摘要。
//!
//! # 为什么要有这一层
//!
//! L4 的契约是"把真正会执行的字节取回来"。托管程序集的入口是 `mscoree!_CorExeMain`
//! 的 native stub，一跳就出镜像；IL 是 `.text` 里的数据，不是 x86 指令。把 IL 当 x86 解码，
//! 得到的内存真机上取不到 —— 那不是"仿真没跑完"，是我们自己造证据。
//! 所以 `r6-emu` 在 CLR 头上主动停机（`Stop::NotEmulable`），把这一层留给 L5。
//!
//! # 这一层做什么、不做什么
//!
//! 做：解析 CLI 元数据 → 走方法体 → 建调用图 → 把调用落点归成 sink（进程/注册表/文件/网络/反射…）。
//! 不做：**不执行 IL**（没有栈机、没有 BCL 实现）、**不打分**、**不写判决**。
//! 它产出的是"可解释的证据"：`ProcessStart×1、RegistryWrite×0、AssemblyLoad×0`。
//!
//! # 为什么先静态、不上解释器
//!
//! 绝大多数 .NET 样本的意图在调用图里就能读出来（本仓 2026-11-25 的样本：
//! 22,291 行 IL、2,688 个调用点，人工复核与静态摘要逐条一致）。解释器（v2）只在
//! 需要"运行时拼出来的 URL/路径"时才值得做；先上解释器等于把成本押在少数样本上。
//!
//! # 失败面
//!
//! 元数据损坏、表越界、非法 opcode、方法体截断 —— 一律返回 [`Error`] 并带原因，
//! **不返回"空摘要"**。空摘要会被上游读成"这个样本没有 sink"，而混淆器最擅长伪造的
//! 就是"干净"。同理，覆盖不足时 [`ManagedSummary::coverage_ok`] 为假，调用方不得
//! 据此输出"没有 X"的结论。

pub mod exec;
pub mod il;
pub mod meta;
pub mod sinks;
mod tables;

pub use exec::CallEvidence;
pub use sinks::SinkKind;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

/// 一条方法最多走多少条指令。超了按解析失败记，不截断后继续。
const MAX_INSTRUCTIONS: u32 = 200_000;
/// 摘要里最多带多少条字符串字面量。
const MAX_STRINGS: usize = 200;
/// 摘要里最多带多少条 sink 记录。
const MAX_SINKS: usize = 64;
/// 方法数预算。超过就拒绝：`Vec::with_capacity(n)` 先于任何解析发生，
/// 一个把 MethodDef 行数写成 4G 的头就能把进程 OOM 掉 —— 那是拒绝服务，不是分析。
const MAX_METHODS: u32 = 200_000;
/// 覆盖率门槛：方法体与调用令牌都要过这条线，才允许下游引用 sink 结论。
pub const MIN_COVERAGE: f32 = 0.80;

/// 解析失败。`Display` 直接进 note，所以消息要能让人看懂"停在哪一步"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Error {}

/// 一条 sink 记录：谁调了谁、调了几次。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkHit {
    pub kind: SinkKind,
    pub target: String,
    pub caller: String,
    pub count: u32,
}

/// 一个托管程序集的行为摘要。
#[derive(Debug, Clone)]
pub struct ManagedSummary {
    pub runtime: String,
    pub assembly: Option<String>,
    /// MethodDef 行数。
    pub methods_total: u32,
    /// 有方法体（RVA≠0）的方法数。
    pub methods_with_body: u32,
    /// 方法体成功走完的方法数。
    pub methods_parsed: u32,
    /// 方法体存在但解析失败的方法数（截断/非法 opcode/非 IL）。
    pub methods_failed: u32,
    /// 解析到的方法体里的调用族指令总数。
    pub call_sites: u32,
    /// 其中令牌成功解析到名字的数量。
    pub call_tokens_resolved: u32,
    /// 入口方法全名；`None` = 没有托管入口（DLL 或 native entry）。
    pub entry: Option<String>,
    /// 是否真的从入口出发。`false` 时 reachable 等于"全部方法"，结论要弱读。
    pub rooted: bool,
    /// 可达方法数。
    pub reachable: u32,
    /// 可达集相对已解析方法过小（<20%）：虚调用/反射/资源加载可能断链。
    /// 为真时 [`Self::coverage_ok`] 必须为假 —— 否则会在一个 RAT 上输出"未见注册表"。
    pub reachability_weak: bool,
    pub sinks: Vec<SinkHit>,
    /// v2：带参数的调用证据（注册表键、URL、命令、落盘路径）。按出现顺序，已去重。
    pub calls: Vec<CallEvidence>,
    /// v3：解释器**算出来**的字符串（Base64/编码/异或循环的产物）。
    /// 与 `strings`（字面量）分开：这一栏是推演结果，不是文件里的字节。
    pub recovered: Vec<String>,
    pub strings: Vec<String>,
    /// 摘要被上限截断（sink 或字符串）。
    pub truncated: bool,
}

/// 证据等级。三个词对应三种**可以说的话**：
///
/// - [`Evidence::Full`]：可以出肯定（"调了 Registry.Write"）与否定（"未见 Registry"）。
/// - [`Evidence::Partial`]：可达集有断链，只能出**肯定**（已见 sink），不许说"未见"。
/// - [`Evidence::Refused`]：字节都没读全，什么都不许说。
///
/// 把"不许说未见"从一条注释变成类型，是因为 2026-11-25 那轮真的出现过
/// 在可达 7/499 的样本上输出"未见注册表"的假干净。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Full,
    Partial,
    Refused,
}

impl ManagedSummary {
    /// 方法体覆盖率。分母只算"本来就有方法体"的方法 —— 抽象方法与 P/Invoke 没有 IL，
    /// 把它们算进分母会让覆盖率凭空变低。
    pub fn coverage(&self) -> f32 {
        if self.methods_with_body == 0 {
            1.0
        } else {
            self.methods_parsed as f32 / self.methods_with_body as f32
        }
    }

    /// 调用令牌解析率。
    pub fn token_coverage(&self) -> f32 {
        if self.call_sites == 0 {
            1.0
        } else {
            self.call_tokens_resolved as f32 / self.call_sites as f32
        }
    }

    /// 原始覆盖率（方法体 + 调用令牌）是否达标。达标**不等于**可以下结论 ——
    /// 还要看 [`Self::evidence`]。
    pub fn coverage_ok(&self) -> bool {
        self.coverage() >= MIN_COVERAGE && self.token_coverage() >= MIN_COVERAGE
    }

    /// 这一份摘要能支撑到哪一级结论。
    ///
    /// 分界线是"读没读到"而不是"读全没读全"：
    /// - 方法体都读不出来（覆盖率低）⇒ 连"看到了什么"都不能说 → [`Evidence::Refused`]。
    /// - 方法体读到了，但调用令牌有未解析的、或可达集断链 ⇒ 只能报**肯定**
    ///   （已见的 sink 是真的），不能报否定 → [`Evidence::Partial`]。
    ///
    /// 2026-11-26 前把"令牌解析率 77%"也归到 Refused，等于因为 22% 的调用认不出名字，
    /// 把另外 78% 看到的行为一起丢掉 —— 那是把"不完整"当成"没有"。
    pub fn evidence(&self) -> Evidence {
        if self.coverage() < MIN_COVERAGE {
            Evidence::Refused
        } else if self.token_coverage() < MIN_COVERAGE || self.reachability_weak {
            Evidence::Partial
        } else {
            Evidence::Full
        }
    }

    /// 一行摘要，直接进 note。覆盖不足时只说覆盖，不出结论。
    pub fn summary_line(&self) -> String {
        if self.evidence() == Evidence::Refused {
            return format!(
                "L5 托管摘要：覆盖不足（方法 {}/{}、令牌 {}/{}），不出 sink 结论",
                self.methods_parsed,
                self.methods_with_body,
                self.call_tokens_resolved,
                self.call_sites
            );
        }
        let entry = match self.entry.as_deref() {
            Some(e) => e.to_string(),
            None => "（库模式·全方法）".to_string(),
        };
        if self.evidence() == Evidence::Partial {
            // 只报已见，不作未见。否定结论在断链/漏令牌时是不诚实的。
            let why = if self.reachability_weak {
                format!(
                    "可达 {}/{}（虚调用/反射/资源加载断链）",
                    self.reachable, self.methods_parsed
                )
            } else {
                format!(
                    "调用令牌 {}/{}（部分调用认不出名字）",
                    self.call_tokens_resolved, self.call_sites
                )
            };
            let seen = if self.sinks.is_empty() {
                "已见部分未命中 sink".to_string()
            } else {
                self.top_sinks(6)
            };
            return format!(
                "L5 托管摘要（部分）：入口 {entry}；{why}；只报已见：{seen}；不作否定结论"
            );
        }
        let absent = self.zero_host_effects();
        let absent = if absent.is_empty() {
            String::new()
        } else {
            format!("；未见 {}", absent.join("/"))
        };
        format!(
            "L5 托管摘要：入口 {}；方法 {}/{}，调用令牌 {}/{}，可达 {}/{}；{}{}",
            entry,
            self.methods_parsed,
            self.methods_with_body,
            self.call_tokens_resolved,
            self.call_sites,
            self.reachable,
            self.methods_parsed,
            self.top_sinks(6),
            absent
        )
    }

    /// 覆盖达标但一次都没出现的"高危落点"。这句话就是 L5 存在的意义：
    /// `未见 RegistryWrite/AssemblyLoad/PInvoke` 与"我们没看"是两件事，
    /// 所以它只在 [`Self::coverage_ok`] 为真时由 [`Self::summary_line`] 输出。
    pub fn zero_host_effects(&self) -> Vec<&'static str> {
        let counts = self.sink_counts();
        [
            SinkKind::RegistryWrite,
            SinkKind::ServiceCreate,
            SinkKind::ScheduledTask,
            SinkKind::AssemblyLoad,
            SinkKind::PInvoke,
        ]
        .into_iter()
        .filter(|k| counts.get(k).copied().unwrap_or(0) == 0)
        .map(SinkKind::label)
        .collect()
    }

    /// v2 的参数证据，按"信息量"排序后再截断：写注册表/建服务/起进程 > 网络 > 其它。
    ///
    /// 排序是给 note 用的：note 只有几行，谁先出现决定读者先看到什么。
    pub fn call_lines(&self, max: usize) -> Vec<String> {
        let rank = |k: SinkKind| match k {
            SinkKind::RegistryWrite => 0,
            SinkKind::ServiceCreate => 1,
            SinkKind::ScheduledTask => 2,
            SinkKind::ProcessStart => 3,
            SinkKind::NetClient => 4,
            SinkKind::FileWrite => 5,
            SinkKind::RegistryRead => 6,
            SinkKind::AssemblyLoad => 7,
            SinkKind::ReflectionInvoke => 8,
            _ => 9,
        };
        // Base64/Crypto 是"输入"不是"动作"：`FromBase64String("<700 字节>")`
        // 对读者没有信息量，真正的产出在 `recovered` 那一栏。
        let mut v: Vec<&CallEvidence> = self
            .calls
            .iter()
            .filter(|c| !matches!(c.kind, SinkKind::Base64 | SinkKind::Crypto))
            .collect();
        v.sort_by_key(|c| rank(c.kind));
        v.into_iter().take(max).map(CallEvidence::render).collect()
    }

    /// 还原出来的字符串，按"信息量"粗排：带 `://`/`\\`/`Software` 的排前面。
    /// 只用于 note 展示，不做判决依据。
    pub fn recovered_lines(&self, max: usize) -> Vec<String> {
        let score = |s: &str| -> u8 {
            let mut v = 0;
            if s.contains("://") {
                v += 4;
            }
            if s.contains("Software\\") || s.contains("CurrentVersion") {
                v += 4;
            }
            if s.contains('\\') {
                v += 1;
            }
            if s.contains(".exe") || s.contains(".dll") {
                v += 1;
            }
            v
        };
        let mut v: Vec<&String> = self.recovered.iter().collect();
        v.sort_by_key(|s| std::cmp::Reverse(score(s)));
        v.into_iter().take(max).cloned().collect()
    }

    /// 按次数排序的 sink 概览。没有命中时返回"未观察到主机侧 sink"——
    /// 这句话只在 `coverage_ok()` 为真时才有意义，调用方负责先判。
    pub fn top_sinks(&self, max: usize) -> String {
        if self.sinks.is_empty() {
            return "未观察到主机侧 sink".to_string();
        }
        let mut by_kind: BTreeMap<SinkKind, u32> = BTreeMap::new();
        for s in &self.sinks {
            *by_kind.entry(s.kind).or_insert(0) += s.count;
        }
        let mut v: Vec<(SinkKind, u32)> = by_kind.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.into_iter()
            .take(max)
            .map(|(k, n)| format!("{k}×{n}"))
            .collect::<Vec<_>>()
            .join("、")
    }

    /// 每种 sink 的次数，给需要结构化数字的调用方。
    pub fn sink_counts(&self) -> BTreeMap<SinkKind, u32> {
        let mut by_kind: BTreeMap<SinkKind, u32> = BTreeMap::new();
        for s in &self.sinks {
            *by_kind.entry(s.kind).or_insert(0) += s.count;
        }
        by_kind
    }

    /// 按"种类"汇总的明细行：`NetClient×14（HttpClient::SendAsync）`。
    /// 按记录排会先把 `FileDelete×5` 顶上来，读起来像在指控删除 —— 但那个 5 是 `.part` 收尾。
    /// 种类汇总 + 代表性落点，才是一句能进报告的话。
    pub fn top_sink_details(&self, max: usize) -> Vec<String> {
        let mut agg: BTreeMap<SinkKind, (u32, &SinkHit)> = BTreeMap::new();
        for hit in &self.sinks {
            let e = agg.entry(hit.kind).or_insert((0, hit));
            e.0 += hit.count;
            if hit.count > e.1.count {
                e.1 = hit;
            }
        }
        let mut v: Vec<(SinkKind, u32, &SinkHit)> =
            agg.into_iter().map(|(k, (n, h))| (k, n, h)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.into_iter()
            .take(max)
            .map(|(k, n, h)| format!("{}×{}（{}）", k, n, h.target))
            .collect()
    }
}

struct MethodRec {
    row: u32,
    name: String,
    full: String,
    pinvoke: bool,
    flags: u32,
    calls: Vec<(String, Option<u32>)>,
    strings: Vec<String>,
    parsed: bool,
}

/// 取 CLR 数据目录。正常路径走 `PeView::dir`；若 `NumberOfRvaAndSizes` 被写小
/// （实测有恶意样本写 10），`dir()` 会返回空，但目录本身仍在可选头里 —— 此时按
/// ECMA-335 的固定偏移直接读。这是"读加载器真正会读的字节"，不是猜。
fn clr_dir(pe: &r6_pe::PeView<'_>, data: &[u8]) -> Option<(u32, u32)> {
    let d = pe.dir(r6_pe::dir::CLR);
    if d.rva != 0 {
        return Some((d.rva, d.size));
    }
    let dir_off = pe.nt_off + 24 + if pe.info.pe32plus { 112 } else { 96 } + r6_pe::dir::CLR * 8;
    let rva = u32::from_le_bytes(data.get(dir_off..dir_off + 4)?.try_into().ok()?);
    let size = u32::from_le_bytes(data.get(dir_off + 4..dir_off + 8)?.try_into().ok()?);
    (rva != 0).then_some((rva, size))
}

/// 对一个托管 PE 做静态摘要。非托管返回 [`Error("不是托管程序集")`]。
pub fn summarize(pe: &r6_pe::PeView<'_>, data: &[u8]) -> Result<ManagedSummary, Error> {
    summarize_traced(pe, data, None)
}

/// 诊断用：额外回传每个方法是否可达。`#[doc(hidden)]`，不属于稳定 API。
#[doc(hidden)]
pub fn summarize_traced(
    pe: &r6_pe::PeView<'_>,
    data: &[u8],
    mut trace: Option<&mut Vec<(String, bool)>>,
) -> Result<ManagedSummary, Error> {
    let (clr_rva, clr_size) = clr_dir(pe, data).ok_or(Error("不是托管程序集"))?;
    if clr_size < 0x48 {
        return Err(Error("CLI 头长度不足"));
    }
    let clr_off = pe
        .rva_to_offset(clr_rva)
        .ok_or(Error("CLI 头 RVA 无法映射"))?;
    let u32_at = |off: usize| -> Option<u32> {
        data.get(off..off + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    };
    let meta_rva = u32_at(clr_off + 8).ok_or(Error("CLI 头截断"))?;
    let meta_size = u32_at(clr_off + 12).ok_or(Error("CLI 头截断"))? as usize;
    let entry_token = u32_at(clr_off + 20).ok_or(Error("CLI 头截断"))?;
    let meta_off = pe
        .rva_to_offset(meta_rva)
        .ok_or(Error("元数据 RVA 无法映射"))?;
    let meta_bytes = data
        .get(
            meta_off
                ..meta_off
                    .checked_add(meta_size)
                    .ok_or(Error("元数据长度溢出"))?,
        )
        .ok_or(Error("元数据范围越界"))?;
    let md = meta::Metadata::parse(meta_bytes)?;
    let n = md.tables.rows(tables::METHOD_DEF);
    if n == 0 {
        // 资源程序集（`*.resources`）和部分加壳 stub 只有 TypeDef、没有 MethodDef。
        // 这不是"干净"，是"没有托管代码可看" —— 必须让上游看见区别。
        return if md
            .assembly_name()
            .is_some_and(|a| a.ends_with(".resources"))
        {
            Err(Error("资源程序集（无托管方法）"))
        } else {
            Err(Error("元数据里没有方法（加壳 stub）"))
        };
    }
    if n > MAX_METHODS {
        return Err(Error("方法数超预算（>200k）"));
    }

    // 1) 方法名与所属类型
    let owner = type_owners(&md, n);
    let name_of = |row: u32| -> String {
        let name = md.method_def_name(row).unwrap_or("?");
        match owner[row as usize] {
            Some(t) => format!(
                "{}::{name}",
                md.type_def_name(t).unwrap_or_else(|| "?".into())
            ),
            None => format!("<Module>::{name}"),
        }
    };

    // 2) 逐方法走 IL（所有方法都走：覆盖率要真实，不能只走入口）
    let mut methods: Vec<MethodRec> = Vec::with_capacity(n as usize);
    let mut methods_with_body = 0u32;
    let mut methods_parsed = 0u32;
    let mut methods_failed = 0u32;
    let mut call_sites = 0u32;
    let mut resolved = 0u32;
    for row in 1..=n {
        let rva = md.tables.field(tables::METHOD_DEF, row, 0).unwrap_or(0);
        let flags = md.tables.field(tables::METHOD_DEF, row, 2).unwrap_or(0);
        let full = name_of(row);
        let name = md.method_def_name(row).unwrap_or("?").to_string();
        let pinvoke = flags & 0x2000 != 0;
        let mut rec = MethodRec {
            row,
            name,
            full,
            pinvoke,
            flags,
            calls: Vec::new(),
            strings: Vec::new(),
            parsed: false,
        };
        if rva != 0 {
            methods_with_body += 1;
            match il::body(data, pe, rva).and_then(|b| {
                il::walk(b, MAX_INSTRUCTIONS).ok_or(Error("IL 字节流不合法（非法 opcode 或截断）"))
            }) {
                Ok(w) => {
                    rec.parsed = true;
                    methods_parsed += 1;
                    call_sites += w.calls.len() as u32;
                    for tok in w.calls {
                        match resolve(tok, &md, &owner) {
                            Some((target, internal)) => {
                                resolved += 1;
                                rec.calls.push((target, internal));
                            }
                            None => rec.calls.push((String::new(), None)),
                        }
                    }
                    for tok in w.strings {
                        if let Some(s) = md.user_string(tok & 0x00FF_FFFF) {
                            if !s.is_empty() {
                                rec.strings.push(s);
                            }
                        }
                    }
                }
                Err(_) => methods_failed += 1,
            }
        }
        methods.push(rec);
    }

    // 3) 入口与可达集
    let (entry_row, rooted) = pick_entry(entry_token, &methods);
    let entry = entry_row.map(|r| name_of(r));
    let mut adj: Vec<Vec<u32>> = vec![Vec::new(); n as usize + 1];
    for m in &methods {
        for (_, internal) in &m.calls {
            if let Some(t) = internal {
                adj[m.row as usize].push(*t);
            }
        }
    }
    add_state_machine_edges(&mut adj, &methods, &md, &owner);
    add_entry_type_edges(&mut adj, &methods, &owner);
    add_generic_instantiation_edges(&mut adj, &methods, &md, &owner);
    add_override_edges(&mut adj, &methods, &owner);
    let reachable_set = reachable(entry_row, &adj, &methods, n);
    let reachable_count = reachable_set.iter().filter(|b| **b).count() as u32;
    let reachability_weak = methods_parsed >= 20 && reachable_count * 5 < methods_parsed;
    if let Some(t) = trace.as_deref_mut() {
        for m in &methods {
            if m.row != 0 {
                t.push((m.full.clone(), reachable_set[m.row as usize]));
            }
        }
    }

    // 4) 聚合 sink（只统计可达方法）
    let mut agg: BTreeMap<(SinkKind, String, String), u32> = BTreeMap::new();
    let mut strings: Vec<String> = Vec::new();
    let mut seen_str: HashSet<&str> = HashSet::new();
    for m in &methods {
        if !reachable_set[m.row as usize] {
            continue;
        }
        if m.pinvoke {
            *agg.entry((SinkKind::PInvoke, m.full.clone(), m.full.clone()))
                .or_insert(0) += 1;
        }
        for (target, _) in &m.calls {
            if let Some(kind) = sinks::classify(target) {
                *agg.entry((kind, target.clone(), m.full.clone()))
                    .or_insert(0) += 1;
            }
        }
        for s in &m.strings {
            if seen_str.insert(s.as_str()) {
                strings.push(s.clone());
            }
        }
    }
    let mut sinks: Vec<SinkHit> = agg
        .into_iter()
        .map(|((kind, target, caller), count)| SinkHit {
            kind,
            target,
            caller,
            count,
        })
        .collect();
    sinks.sort_by(|a, b| b.count.cmp(&a.count).then(a.kind.cmp(&b.kind)));
    let mut truncated = false;
    if sinks.len() > MAX_SINKS {
        sinks.truncate(MAX_SINKS);
        truncated = true;
    }
    if strings.len() > MAX_STRINGS {
        strings.truncate(MAX_STRINGS);
        truncated = true;
    }

    // 5) v2：解释器只跑"含 sink 调用"的方法，拿参数证据。
    //    预算在 exec 内部（总步数 + 单方法步数），到点停；这里不做超时猜测。
    let interp = exec::Interp::new(data, pe, &md, &methods, &owner);
    let (calls, recovered) = interp.run();

    Ok(ManagedSummary {
        runtime: md.runtime.clone(),
        assembly: md.assembly_name(),
        methods_total: n,
        methods_with_body,
        methods_parsed,
        methods_failed,
        call_sites,
        call_tokens_resolved: resolved,
        entry,
        rooted,
        reachable: reachable_count,
        reachability_weak,
        sinks,
        calls,
        recovered,
        strings,
        truncated,
    })
}

/// TypeDef.MethodList 是"起始行号"，区间到下一个 TypeDef 的起始行号为止。
fn type_owners(md: &meta::Metadata<'_>, method_rows: u32) -> Vec<Option<u32>> {
    let mut owner = vec![None; method_rows as usize + 1];
    let types = md.tables.rows(tables::TYPE_DEF);
    let mut starts: Vec<(u32, u32)> = Vec::new();
    for t in 1..=types {
        let s = md.tables.field(tables::TYPE_DEF, t, 5).unwrap_or(0);
        if (1..=method_rows).contains(&s) {
            starts.push((s, t));
        }
    }
    starts.sort_by_key(|(s, _)| *s);
    for (i, (start, t)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(method_rows + 1, |(s, _)| *s);
        for m in *start..end.min(method_rows + 1) {
            owner[m as usize] = Some(*t);
        }
    }
    owner
}

/// 入口：CLI 头里的 EntryPointToken（必须是 MethodDef）。DLL 没有托管入口，
/// 退化成"所有名为 Main 的方法"；再没有就返回 None，由 `reachable` 全选。
fn pick_entry(entry_token: u32, methods: &[MethodRec]) -> (Option<u32>, bool) {
    if entry_token >> 24 == tables::METHOD_DEF as u32 {
        let row = entry_token & 0x00FF_FFFF;
        if row != 0 && (row as usize) <= methods.len() {
            return (Some(row), true);
        }
    }
    let mains: Vec<u32> = methods
        .iter()
        .filter(|m| m.name == "Main")
        .map(|m| m.row)
        .collect();
    match mains.len() {
        0 => (None, false),
        _ => (Some(mains[0]), true),
    }
}

/// 编译器生成的异步/迭代器状态机：`async` 方法的真实代码在 `<Method>d__N::MoveNext` 里，
/// 而 `Start` 只是把它交给 `AsyncTaskMethodBuilder::Start<T>` —— 这一步是**泛型外部调用**，
/// 调用图上看不到 `MoveNext`。
///
/// v1 用命名约定补这条边：类型简名以 `<方法名>` 开头、方法名叫 `MoveNext` ⇒ 视为该方法的
/// 状态机。这是**近似**（同名重载会多连），所以只用来扩大可达集，不产生 sink 之外的结论；
/// v2 上 IL 解释器后应该改成解析 `MethodSpec` 的泛型实参。
fn add_state_machine_edges(
    adj: &mut [Vec<u32>],
    methods: &[MethodRec],
    md: &meta::Metadata<'_>,
    owner: &[Option<u32>],
) {
    let mut machines: Vec<(String, u32)> = Vec::new();
    for m in methods {
        if m.name != "MoveNext" {
            continue;
        }
        let Some(t) = owner.get(m.row as usize).and_then(|o| *o) else {
            continue;
        };
        let Some(name_idx) = md.tables.field(tables::TYPE_DEF, t, 1) else {
            continue;
        };
        if let Some(simple) = md.string(name_idx) {
            if simple.starts_with('<') {
                machines.push((simple.to_string(), m.row));
            }
        }
    }
    if machines.is_empty() {
        return;
    }
    for m in methods {
        if !m.parsed {
            continue;
        }
        let prefix = format!("<{}>", m.name);
        for (simple, row) in &machines {
            if simple.starts_with(&prefix) {
                adj[m.row as usize].push(*row);
            }
        }
    }
}

/// 虚调用/override：`new T()` 之后，基类会回调 T 的 override（`OnLoad`/`OnPaint`/`WndProc`）。
/// 静态调用图上这条边不存在，但它是 WinForms 程序真实入口的一部分。
///
/// 近似规则：只要可达代码构造了 T，T 的 override（`virtual` 且非 `newslot`）即可达。
/// 这会把"构造了但没调用"的 override 也算进来 —— 对证据层是可接受的放宽，
/// 因为它只会**增加** sink，不会把恶意说成干净；漏掉 override 才会。
fn add_override_edges(adj: &mut [Vec<u32>], methods: &[MethodRec], owner: &[Option<u32>]) {
    let mut overrides: HashMap<u32, Vec<u32>> = HashMap::new();
    for m in methods {
        // MethodAttributes: Virtual = 0x0040, NewSlot = 0x0100
        if m.flags & 0x0040 != 0 && m.flags & 0x0100 == 0 {
            if let Some(t) = owner.get(m.row as usize).and_then(|o| *o) {
                overrides.entry(t).or_default().push(m.row);
            }
        }
    }
    if overrides.is_empty() {
        return;
    }
    // 扫**邻接表**而不是 `m.calls`：这样泛型实例化、入口类型等合成边
    // 指向的 `.ctor` 也能带出 override（2026-11-26）。
    let mut extra: Vec<(usize, Vec<u32>)> = Vec::new();
    for (src, next) in adj.iter().enumerate() {
        for dst in next {
            if *dst == 0 || *dst as usize > methods.len() {
                continue;
            }
            if methods[*dst as usize - 1].name != ".ctor" {
                continue;
            }
            if let Some(ty) = owner.get(*dst as usize).and_then(|o| *o) {
                if let Some(v) = overrides.get(&ty) {
                    extra.push((src, v.clone()));
                }
            }
        }
    }
    for (src, v) in extra {
        if let Some(slot) = adj.get_mut(src) {
            slot.extend(v);
        }
    }
}

/// 泛型实例化边：`Create__Instance__<Form21>(...)` 在元数据里是 `MethodSpec`，
/// 方法体里只有 `Activator.CreateInstance<T>()` —— 静态调用图上**看不到 Form21**。
/// VB.NET 的 `My.Forms` 全部走这条路（`get_Form1` 只调 `Create__Instance__<Form1>`），
/// 于是整个窗体（含所有事件处理器）在图上不可达，L5 只能拒绝出结论。
///
/// 规则：内部泛型方法 M 若体内调用了 `CreateInstance`（`new T()` / `Activator`），
/// 则对每个 `M<T>` 的实例化，加 M → T.`ctor` 一条边。之后 override 边与
/// `ldftn` 边会把 T 的初始化链与事件处理器接上。
/// 只对**内部**泛型方法生效（`List<T>` 这类框架泛型不产生边），因此不会漫天扩散。
fn add_generic_instantiation_edges(
    adj: &mut [Vec<u32>],
    methods: &[MethodRec],
    md: &meta::Metadata<'_>,
    owner: &[Option<u32>],
) {
    let specs = md.tables.rows(tables::METHOD_SPEC);
    if specs == 0 {
        return;
    }
    let mut ctors: HashMap<u32, u32> = HashMap::new();
    for m in methods {
        if m.name != ".ctor" {
            continue;
        }
        if let Some(t) = owner.get(m.row as usize).and_then(|o| *o) {
            ctors.entry(t).or_insert(m.row);
        }
    }
    if ctors.is_empty() {
        return;
    }
    let creators: HashSet<u32> = methods
        .iter()
        .filter(|m| m.calls.iter().any(|(n, _)| n.contains("CreateInstance")))
        .map(|m| m.row)
        .collect();
    if creators.is_empty() {
        return;
    }
    for r in 1..=specs {
        let Some(method) = md.tables.field(tables::METHOD_SPEC, r, 0) else {
            continue;
        };
        let Some((t, def_row)) = tables::decode_coded(tables::Coded::MethodDefOrRef, method) else {
            continue;
        };
        if t != tables::METHOD_DEF || !creators.contains(&def_row) {
            continue;
        }
        let Some(blob_idx) = md.tables.field(tables::METHOD_SPEC, r, 1) else {
            continue;
        };
        let Some(blob) = md.blob(blob_idx) else {
            continue;
        };
        if blob.first() != Some(&0x0A) {
            continue;
        }
        let mut p = 1usize;
        let Some(count) = meta::compressed(blob, &mut p) else {
            continue;
        };
        let mut refs = Vec::new();
        let mut ok = true;
        for _ in 0..count.min(32) {
            if type_refs(blob, &mut p, 0, &mut refs).is_none() {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        for (rt, rr) in refs {
            if rt != tables::TYPE_DEF {
                continue;
            }
            if let Some(ctor) = ctors.get(&rr) {
                if let Some(slot) = adj.get_mut(def_row as usize) {
                    slot.push(*ctor);
                }
            }
        }
    }
}

/// 走一个签名里的类型，收集其中的 TypeDefOrRef 令牌。只做长度与令牌，不解语义。
/// 遇到 `FNPTR`（嵌套函数指针签名）直接放弃 —— 宁可少一条边，也不要读错字节。
fn type_refs(blob: &[u8], p: &mut usize, depth: u8, out: &mut Vec<(usize, u32)>) -> Option<()> {
    if depth > 8 {
        return None;
    }
    let et = *blob.get(*p)?;
    *p += 1;
    match et {
        0x01..=0x0E | 0x18 | 0x19 | 0x1C | 0x16 => Some(()),
        0x0F | 0x10 | 0x1D | 0x41 => type_refs(blob, p, depth + 1, out),
        0x11 | 0x12 => {
            let v = meta::compressed(blob, p)?;
            let tag = (v & 3) as usize;
            let row = v >> 2;
            let table = [tables::TYPE_DEF, tables::TYPE_REF, tables::TYPE_SPEC][tag];
            out.push((table, row));
            Some(())
        }
        0x13 | 0x1E => {
            meta::compressed(blob, p)?;
            Some(())
        }
        0x14 => {
            type_refs(blob, p, depth + 1, out)?;
            meta::compressed(blob, p)?; // rank
            let sizes = meta::compressed(blob, p)?;
            for _ in 0..sizes.min(64) {
                meta::compressed(blob, p)?;
            }
            let lo = meta::compressed(blob, p)?;
            for _ in 0..lo.min(64) {
                meta::compressed(blob, p)?;
            }
            Some(())
        }
        0x15 => {
            let kind = *blob.get(*p)?;
            *p += 1;
            if kind != 0x11 && kind != 0x12 {
                return None;
            }
            let v = meta::compressed(blob, p)?;
            let tag = (v & 3) as usize;
            out.push((
                [tables::TYPE_DEF, tables::TYPE_REF, tables::TYPE_SPEC][tag],
                v >> 2,
            ));
            let n = meta::compressed(blob, p)?;
            for _ in 0..n.min(64) {
                type_refs(blob, p, depth + 1, out)?;
            }
            Some(())
        }
        0x1F | 0x20 => {
            meta::compressed(blob, p)?;
            type_refs(blob, p, depth + 1, out)
        }
        _ => None,
    }
}

/// 入口类型的其它方法：VB.NET 的 `My.MyApplication::Main` 只是把控制权交给
/// `WindowsFormsApplicationBase.Run`，真正的启动逻辑在**同一个类型**的
/// `OnStartup`/`OnCreateMainForm` 里；C# 生成的启动类也常把初始化拆在同类型的方法里。
/// 静态图上这条边不存在（基类回调），但它不是"未知代码"，是入口初始化的一部分。
fn add_entry_type_edges(adj: &mut [Vec<u32>], methods: &[MethodRec], owner: &[Option<u32>]) {
    let mut by_type: HashMap<u32, Vec<u32>> = HashMap::new();
    for m in methods {
        if let Some(t) = owner.get(m.row as usize).and_then(|o| *o) {
            by_type.entry(t).or_default().push(m.row);
        }
    }
    for m in methods {
        if m.name != "Main" {
            continue;
        }
        if let Some(t) = owner.get(m.row as usize).and_then(|o| *o) {
            if let Some(v) = by_type.get(&t) {
                if let Some(slot) = adj.get_mut(m.row as usize) {
                    slot.extend(v.iter().copied());
                }
            }
        }
    }
}

fn reachable(entry: Option<u32>, adj: &[Vec<u32>], methods: &[MethodRec], n: u32) -> Vec<bool> {
    let mut seen = vec![false; n as usize + 1];
    match entry {
        None => {
            // 没有入口（DLL）：整个程序集都可能被宿主调用，全部方法视为可达。
            // **必须包含 RVA=0 的 P/Invoke 声明** —— 它们没有方法体，但正是"能不能调
            // 原生 API"的证据面；漏掉它们会让所有库的 PInvoke 恒为 0（2026-11-25 实测：
            // System.Private.CoreLib 550 个 P/Invoke 全被吞掉）。
            for m in methods {
                seen[m.row as usize] = true;
            }
        }
        Some(e) => {
            let mut q = VecDeque::new();
            q.push_back(e);
            seen[e as usize] = true;
            while let Some(cur) = q.pop_front() {
                if let Some(next) = adj.get(cur as usize) {
                    for t in next {
                        if (*t as usize) < seen.len() && !seen[*t as usize] {
                            seen[*t as usize] = true;
                            q.push_back(*t);
                        }
                    }
                }
            }
        }
    }
    seen
}

/// 把一个元数据令牌解析成 `[Asm]Type::Method`，并给出同程序集内的 MethodDef 行号。
fn resolve(
    tok: u32,
    md: &meta::Metadata<'_>,
    owner: &[Option<u32>],
) -> Option<(String, Option<u32>)> {
    let table = (tok >> 24) as usize;
    let row = tok & 0x00FF_FFFF;
    match table {
        tables::METHOD_DEF => {
            if row == 0 || row as usize >= owner.len() {
                return None;
            }
            let ty = owner[row as usize]
                .and_then(|t| md.type_def_name(t))
                .unwrap_or_else(|| "<Module>".to_string());
            let name = md.method_def_name(row)?;
            Some((format!("{ty}::{name}"), Some(row)))
        }
        tables::MEMBER_REF => Some((md.member_ref_name(row)?, None)),
        tables::METHOD_SPEC => {
            let method = md.tables.field(tables::METHOD_SPEC, row, 0)?;
            let (t, r) = tables::decode_coded(tables::Coded::MethodDefOrRef, method)?;
            match t {
                tables::METHOD_DEF => {
                    let ty = owner
                        .get(r as usize)
                        .and_then(|o| *o)
                        .and_then(|ty| md.type_def_name(ty))
                        .unwrap_or_else(|| "<Module>".to_string());
                    let name = md.method_def_name(r)?;
                    Some((format!("{ty}::{name}<>"), Some(r)))
                }
                tables::MEMBER_REF => {
                    let n = md.member_ref_name(r)?;
                    Some((format!("{n}<>"), None))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_uses_body_methods_as_denominator() {
        let s = ManagedSummary {
            runtime: "v4.0.30319".into(),
            assembly: None,
            methods_total: 10,
            methods_with_body: 8,
            methods_parsed: 8,
            methods_failed: 0,
            call_sites: 4,
            call_tokens_resolved: 4,
            entry: None,
            rooted: false,
            reachable: 8,
            reachability_weak: false,
            sinks: Vec::new(),
            calls: Vec::new(),
            recovered: Vec::new(),
            strings: Vec::new(),
            truncated: false,
        };
        assert!(s.coverage_ok());
        assert!((s.coverage() - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn low_coverage_must_not_claim_clean() {
        let mut s = ManagedSummary {
            runtime: String::new(),
            assembly: None,
            methods_total: 10,
            methods_with_body: 10,
            methods_parsed: 5,
            methods_failed: 5,
            call_sites: 10,
            call_tokens_resolved: 10,
            entry: None,
            rooted: false,
            reachable: 5,
            reachability_weak: false,
            sinks: Vec::new(),
            calls: Vec::new(),
            recovered: Vec::new(),
            strings: Vec::new(),
            truncated: false,
        };
        assert!(!s.coverage_ok());
        assert!(s.summary_line().contains("覆盖不足"));
        assert!(!s.summary_line().contains("未观察到"));
        s.methods_parsed = 10;
        s.methods_failed = 0;
        s.call_tokens_resolved = 0;
        assert!(!s.coverage_ok());
    }

    #[test]
    fn weak_reachability_only_reports_seen() {
        // 可达 7/100：能说"看到 ProcessStart"，不能说"未见 Registry"。
        let mut s = ManagedSummary {
            runtime: String::new(),
            assembly: None,
            methods_total: 100,
            methods_with_body: 100,
            methods_parsed: 100,
            methods_failed: 0,
            call_sites: 10,
            call_tokens_resolved: 10,
            entry: Some("A::Main".into()),
            rooted: true,
            reachable: 7,
            reachability_weak: true,
            sinks: vec![SinkHit {
                kind: SinkKind::ProcessStart,
                target: "X".into(),
                caller: "A::Main".into(),
                count: 1,
            }],
            calls: Vec::new(),
            recovered: Vec::new(),
            strings: Vec::new(),
            truncated: false,
        };
        assert_eq!(s.evidence(), Evidence::Partial);
        let line = s.summary_line();
        assert!(line.contains("部分"), "{line}");
        assert!(line.contains("ProcessStart×1"), "{line}");
        assert!(!line.contains("未见"), "{line}");
        // 一个 sink 都没有时也不许说"未见"，只能说可达部分没命中。
        s.sinks.clear();
        let line = s.summary_line();
        assert!(line.contains("已见部分未命中"), "{line}");
        assert!(!line.contains("未见"), "{line}");
    }

    #[test]
    fn low_coverage_is_refused_not_partial() {
        let s = ManagedSummary {
            runtime: String::new(),
            assembly: None,
            methods_total: 10,
            methods_with_body: 10,
            methods_parsed: 5,
            methods_failed: 5,
            call_sites: 10,
            call_tokens_resolved: 10,
            entry: None,
            rooted: false,
            reachable: 5,
            reachability_weak: false,
            sinks: Vec::new(),
            calls: Vec::new(),
            recovered: Vec::new(),
            strings: Vec::new(),
            truncated: false,
        };
        assert_eq!(s.evidence(), Evidence::Refused);
        assert!(!s.coverage_ok());
    }

    #[test]
    fn top_sinks_sums_by_kind() {
        let s = ManagedSummary {
            runtime: String::new(),
            assembly: None,
            methods_total: 1,
            methods_with_body: 1,
            methods_parsed: 1,
            methods_failed: 0,
            call_sites: 3,
            call_tokens_resolved: 3,
            entry: None,
            rooted: false,
            reachable: 1,
            reachability_weak: false,
            sinks: vec![
                SinkHit {
                    kind: SinkKind::NetClient,
                    target: "A".into(),
                    caller: "C".into(),
                    count: 5,
                },
                SinkHit {
                    kind: SinkKind::ProcessStart,
                    target: "B".into(),
                    caller: "C".into(),
                    count: 1,
                },
            ],
            calls: Vec::new(),
            recovered: Vec::new(),
            strings: Vec::new(),
            truncated: false,
        };
        let line = s.top_sinks(6);
        assert!(line.starts_with("NetClient×5、ProcessStart×1"), "{line}");
    }
}
