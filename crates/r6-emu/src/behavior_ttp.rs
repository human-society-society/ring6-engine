//! 四组行为意图规则（AVkiller / Ransom / KillWin / UserManag）——**动态分析层**。
//!
//! 2026-11-23 按用户裁决从 `r6-pe` 静态导入表层迁来：本模块只消费 [`Outcome`]，
//! 即本层仿真真实观察到的 API 调用与 Trigger。它不读 PE 导入表、不搜文件字节、
//! 不写回判决、不进 fuse；输出的是分诊信号，第一行判决恒定不受影响。
//!
//! 三条硬边界：
//! 1. **动态证据优先**：`TerminateProcess` 必须带本层 `OpenProcess` 绑定的 PID，
//!    AV 标识必须来自进程名比较类 API 的候选串。静态导入 `TerminateProcess` 不算意图。
//! 2. **候选不等于事实**：`ProcessNameCandidate` 只表示"样本把某个长串拿去和进程名比较"，
//!    不表示系统里真有这个名字的进程被杀了。
//! 3. **GAP 诚实**：观测不到的原子逐条列出，禁止把"未观测"写成"没有该行为"。
//!
//! 规格与证伪：`docs/四组行为意图规则-AVkiller等-规格与证伪-2026-11-22.md`
//! （2026-11-23 动态层迁移续节）。

use crate::emu::{executed_crypto_execution_chain, Outcome, Trigger};
use r6_types::json::JsonValue as J;

pub const SCHEMA: &str = "r6-behavior-ttp/2";

/// 杀软产品标识。只用长名/全名；3–4 字母短进程名在 160MB 高熵样本上与正规安装包
/// 同样随机命中（当次实测 Opera 命中 9 个），禁止作为信号。
pub static AV_PRODUCTS: &[&str] = &[
    "kaspersky",
    "avira",
    "bitdefender",
    "malwarebytes",
    "windows defender",
    "mcafee",
    "norton",
    "360safe",
    "qqpcmgr",
    "huorong",
    "rising",
    "jiangmin",
    "kingsoft",
    "ksafe",
    "猎豹安全",
    "华为终端",
];

/// 进程枚举身份闸：只认**精确**进程文件名，不用子串。
/// `nav.exe` 不得因为含 `av` 命中；`avp.exe` 这类短名只在"枚举身份 + 终止同 PID"组合里生效，
/// 绝不做静态字节搜索（F2）。
pub static AV_PROCESS_NAMES: &[&str] = &[
    "avp.exe",
    "kav.exe",
    "avguard.exe",
    "bdagent.exe",
    "msmpeng.exe",
    "mbam.exe",
    "mcshield.exe",
    "360sd.exe",
    "qhwatchdog.exe",
];

pub fn is_av_process_identity(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    AV_PROCESS_NAMES.iter().any(|p| lower == *p)
}

/// 长串闸：候选本身至少 8 字符，且包含产品全名。短名（avp/kav/qax）不进信号。
pub fn is_av_product_name(name: &str) -> bool {
    if name.chars().count() < 8 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    AV_PRODUCTS.iter().any(|p| lower.contains(*p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TtpGroup {
    AvKiller,
    Ransom,
    KillWin,
    UserManag,
}

impl TtpGroup {
    pub fn tag(self) -> &'static str {
        match self {
            TtpGroup::AvKiller => "av-killer",
            TtpGroup::Ransom => "ransom",
            TtpGroup::KillWin => "kill-win",
            TtpGroup::UserManag => "user-manag",
        }
    }

    pub fn threshold(self) -> u8 {
        match self {
            TtpGroup::AvKiller => 1, // 另有 intent_confirmed 的组合闸
            TtpGroup::Ransom => 2,
            TtpGroup::KillWin => 1,
            TtpGroup::UserManag => 1,
        }
    }

    pub fn all() -> [TtpGroup; 4] {
        [
            TtpGroup::AvKiller,
            TtpGroup::Ransom,
            TtpGroup::KillWin,
            TtpGroup::UserManag,
        ]
    }
}

/// 动态可观测信号。与静态层的 ImportApi 相对：这里全部来自仿真执行事实。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// 仿真里实际调用过的 API（名字小写，A/W 展开）。
    ApiCall(&'static str),
    /// 完整加密执行链（获取上下文 + 生成密钥 + 加/解密），有独立 oracle。
    CryptoChain,
    /// `TerminateProcess` 的目标 PID 被本层 `OpenProcess` 绑定过。
    ProcessTerminateTarget,
    /// 进程名比较 API 里出现过长名杀软标识候选。
    ProcessNameCandidate,
    /// 进程枚举写出的杀软身份，与实际终止目标的 PID 逐位相等。
    ProcessIdentityTarget,
    /// 显式 GAP：当前动态层无法可靠观测。
    Unobservable,
}

pub struct TtpRule {
    pub id: &'static str,
    pub group: TtpGroup,
    pub behavior: &'static str,
    pub signal: Signal,
    pub falsepositives: &'static str,
}

pub static RULES: &[TtpRule] = &[
    // ---- AVkiller ----
    TtpRule {
        id: "avk.terminate",
        group: TtpGroup::AvKiller,
        behavior: "结束杀毒软件进程",
        signal: Signal::ProcessTerminateTarget,
        falsepositives: "自身退出（-1）不是他杀；本层只认 OpenProcess 绑定的 PID",
    },
    TtpRule {
        id: "avk.openprocess",
        group: TtpGroup::AvKiller,
        behavior: "打开目标进程句柄",
        signal: Signal::ApiCall("openprocess"),
        falsepositives: "任何跨进程操作；仅作原子，不定罪",
    },
    TtpRule {
        id: "avk.enum_process",
        group: TtpGroup::AvKiller,
        behavior: "枚举系统进程",
        signal: Signal::ApiCall("createtoolhelp32snapshot"),
        falsepositives: "任务管理器、进程监控；仅作原子",
    },
    TtpRule {
        id: "avk.av_product",
        group: TtpGroup::AvKiller,
        behavior: "运行时比较杀软进程名",
        signal: Signal::ProcessNameCandidate,
        falsepositives: "兼容性检测、卸载器也可能比名字；需与终止目标共现",
    },
    TtpRule {
        id: "avk.identity_target",
        group: TtpGroup::AvKiller,
        behavior: "枚举到杀软 PID 后终止该 PID",
        signal: Signal::ProcessIdentityTarget,
        falsepositives: "只认同一个 PID；枚举但没终止不算",
    },
    TtpRule {
        id: "avk.runtime_list",
        group: TtpGroup::AvKiller,
        behavior: "运行时解密名单/API hashing 构造进程名",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    // ---- Ransom ----
    TtpRule {
        id: "ran.gen_key",
        group: TtpGroup::Ransom,
        behavior: "创建公私钥",
        signal: Signal::ApiCall("cryptgenkey"),
        falsepositives: "合法加密通信",
    },
    TtpRule {
        id: "ran.crypt",
        group: TtpGroup::Ransom,
        behavior: "加密数据",
        signal: Signal::ApiCall("cryptencrypt"),
        falsepositives: "合法加密",
    },
    TtpRule {
        id: "ran.chain",
        group: TtpGroup::Ransom,
        behavior: "仿真确证完整加密执行链",
        signal: Signal::CryptoChain,
        falsepositives: "—",
    },
    TtpRule {
        id: "ran.suffix_enum",
        group: TtpGroup::Ransom,
        behavior: "添加文件后缀（前置：遍历文件）",
        signal: Signal::ApiCall("findfirstfile"),
        falsepositives: "文件浏览器/备份工具",
    },
    TtpRule {
        id: "ran.suffix_move",
        group: TtpGroup::Ransom,
        behavior: "添加文件后缀（重命名）",
        signal: Signal::ApiCall("movefile"),
        falsepositives: "安装器、更新器",
    },
    TtpRule {
        id: "ran.disable_sec",
        group: TtpGroup::Ransom,
        behavior: "禁用安全服务",
        signal: Signal::ApiCall("changeserviceconfig"),
        falsepositives: "服务管理控制台",
    },
    TtpRule {
        id: "ran.hide_file",
        group: TtpGroup::Ransom,
        behavior: "隐藏文件",
        signal: Signal::ApiCall("setfileattributes"),
        falsepositives: "安装器、同步工具",
    },
    TtpRule {
        id: "ran.weak_brute",
        group: TtpGroup::Ransom,
        behavior: "弱密码爆破",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    // ---- KillWin ----
    TtpRule {
        id: "kw.del_sysfile",
        group: TtpGroup::KillWin,
        behavior: "删除系统文件",
        signal: Signal::ApiCall("deletefile"),
        falsepositives: "清理工具、卸载器",
    },
    TtpRule {
        id: "kw.disable_svc",
        group: TtpGroup::KillWin,
        behavior: "禁用系统服务",
        signal: Signal::ApiCall("controlservice"),
        falsepositives: "服务管理控制台",
    },
    TtpRule {
        id: "kw.disable_func",
        group: TtpGroup::KillWin,
        behavior: "禁用系统功能",
        signal: Signal::ApiCall("systemparametersinfo"),
        falsepositives: "系统设置工具",
    },
    TtpRule {
        id: "kw.fork",
        group: TtpGroup::KillWin,
        behavior: "fork 炸弹（创建进程循环）",
        signal: Signal::ApiCall("createprocess"),
        falsepositives: "安装器、启动器；循环语义本层不判",
    },
    TtpRule {
        id: "kw.boot",
        group: TtpGroup::KillWin,
        behavior: "破坏引导",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    TtpRule {
        id: "kw.regdel",
        group: TtpGroup::KillWin,
        behavior: "删除注册表",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    TtpRule {
        id: "kw.format",
        group: TtpGroup::KillWin,
        behavior: "格式化系统分区",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    TtpRule {
        id: "kw.disk",
        group: TtpGroup::KillWin,
        behavior: "删除磁盘",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
    // ---- UserManag ----
    TtpRule {
        id: "um.add",
        group: TtpGroup::UserManag,
        behavior: "添加用户",
        signal: Signal::ApiCall("netuseradd"),
        falsepositives: "账户管理工具",
    },
    TtpRule {
        id: "um.del",
        group: TtpGroup::UserManag,
        behavior: "删除用户",
        signal: Signal::ApiCall("netuserdel"),
        falsepositives: "账户管理工具",
    },
    TtpRule {
        id: "um.passwd",
        group: TtpGroup::UserManag,
        behavior: "设置用户密码",
        signal: Signal::ApiCall("netusersetinfo"),
        falsepositives: "账户管理工具",
    },
    TtpRule {
        id: "um.disable_admin",
        group: TtpGroup::UserManag,
        behavior: "禁用管理员账户 / 启用 Guest",
        signal: Signal::Unobservable,
        falsepositives: "—",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub id: &'static str,
    pub group: TtpGroup,
    pub behavior: &'static str,
    pub via: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReport {
    pub group: TtpGroup,
    pub hits: Vec<RuleHit>,
    pub gaps: Vec<(&'static str, &'static str)>,
    pub observed: u8,
    pub threshold: u8,
    pub triggered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtpReport {
    pub schema: &'static str,
    pub source: &'static str,
    pub groups: Vec<GroupReport>,
    pub observation_gaps: Vec<(&'static str, &'static str, TtpGroup)>,
    pub triggered_groups: Vec<TtpGroup>,
}

fn api_key(raw: &str) -> String {
    raw.rsplit_once('!')
        .map(|(_, n)| n)
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn has_api(calls: &[String], needle: &str) -> bool {
    calls.iter().any(|api| {
        if api == needle {
            return true;
        }
        api.len() == needle.len() + 1
            && matches!(api.as_bytes().last(), Some(b'a') | Some(b'w'))
            && api.starts_with(needle)
    })
}

/// 意图确证：动态层仍不靠"原子计数 ≥ 阈值"定罪。
fn intent_confirmed(g: TtpGroup, calls: &[String], facts: &Facts) -> bool {
    match g {
        TtpGroup::AvKiller => {
            (facts.name_candidate && facts.terminate_target && has_api(calls, "terminateprocess"))
                || (facts.av_identity_pid.is_some() && has_api(calls, "terminateprocess"))
        }
        TtpGroup::Ransom => {
            facts.crypto_chain
                && (has_api(calls, "findfirstfile")
                    || has_api(calls, "movefile")
                    || has_api(calls, "setfileattributes"))
        }
        TtpGroup::KillWin => {
            has_api(calls, "deletefile")
                && (has_api(calls, "controlservice") || has_api(calls, "systemparametersinfo"))
        }
        TtpGroup::UserManag => {
            has_api(calls, "netuseradd")
                || has_api(calls, "netuserdel")
                || has_api(calls, "netusersetinfo")
        }
    }
}

#[derive(Default)]
struct Facts {
    terminate_target: bool,
    name_candidate: bool,
    crypto_chain: bool,
    /// 枚举身份为杀软且被实际终止的 PID；同一 PID 才算（F6）。
    av_identity_pid: Option<u32>,
}

/// 只从仿真结果取事实。`Outcome` 是唯一输入——这是"不在静态层"的可检查证据。
pub fn analyze(o: &Outcome) -> TtpReport {
    let calls: Vec<String> = o.api_calls.keys().map(|k| api_key(k)).collect();
    let av_identity_pids: Vec<u32> = o
        .triggers
        .iter()
        .filter_map(|t| match t {
            Trigger::ProcessIdentityObserved { pid, name, .. } if is_av_process_identity(name) => {
                Some(*pid)
            }
            _ => None,
        })
        .collect();
    let terminated_pids: Vec<u32> = o
        .triggers
        .iter()
        .filter_map(|t| match t {
            Trigger::ProcessTerminateRequested { pid: Some(p), .. } => Some(*p),
            _ => None,
        })
        .collect();
    let av_identity_pid = av_identity_pids
        .into_iter()
        .find(|p| terminated_pids.contains(p));
    let facts = Facts {
        terminate_target: o
            .triggers
            .iter()
            .any(|t| matches!(t, Trigger::ProcessTerminateRequested { pid: Some(_), .. })),
        name_candidate: o.triggers.iter().any(
            |t| matches!(t, Trigger::ProcessNameCandidate { name, .. } if is_av_product_name(name)),
        ),
        crypto_chain: executed_crypto_execution_chain(o),
        av_identity_pid,
    };

    let mut groups = Vec::new();
    let mut observation_gaps = Vec::new();
    let mut triggered_groups = Vec::new();

    for g in TtpGroup::all() {
        let mut hits = Vec::new();
        let mut gaps = Vec::new();
        let mut observed: u8 = 0;

        for r in RULES.iter().filter(|r| r.group == g) {
            let (hit, via) = match r.signal {
                Signal::ApiCall(api) => (has_api(&calls, api), "emu-api"),
                Signal::CryptoChain => (facts.crypto_chain, "emu-executed-chain"),
                Signal::ProcessTerminateTarget => (facts.terminate_target, "emu-target"),
                Signal::ProcessNameCandidate => (facts.name_candidate, "emu-string-compare"),
                Signal::ProcessIdentityTarget => {
                    (facts.av_identity_pid.is_some(), "emu-enum-pid-match")
                }
                Signal::Unobservable => {
                    gaps.push((r.id, r.behavior));
                    observation_gaps.push((r.id, r.behavior, g));
                    (false, "")
                }
            };
            if hit {
                observed += 1;
                hits.push(RuleHit {
                    id: r.id,
                    group: g,
                    behavior: r.behavior,
                    via,
                });
            }
        }

        let threshold = g.threshold();
        let triggered = observed >= threshold && intent_confirmed(g, &calls, &facts);
        if triggered {
            triggered_groups.push(g);
        }
        groups.push(GroupReport {
            group: g,
            hits,
            gaps,
            observed,
            threshold,
            triggered,
        });
    }

    TtpReport {
        schema: SCHEMA,
        source: "emu-dynamic",
        groups,
        observation_gaps,
        triggered_groups,
    }
}

pub fn to_json(r: &TtpReport) -> J {
    let groups: Vec<J> = r
        .groups
        .iter()
        .map(|g| {
            let hits: Vec<J> = g
                .hits
                .iter()
                .map(|h| {
                    J::obj(vec![
                        ("id", J::str(h.id)),
                        ("behavior", J::str(h.behavior)),
                        ("via", J::str(h.via)),
                    ])
                })
                .collect();
            let gaps: Vec<J> = g
                .gaps
                .iter()
                .map(|(id, b)| J::obj(vec![("id", J::str(*id)), ("behavior", J::str(*b))]))
                .collect();
            J::obj(vec![
                ("group", J::str(g.group.tag())),
                ("observed", J::int(i64::from(g.observed))),
                ("threshold", J::int(i64::from(g.threshold))),
                ("triggered", J::Bool(g.triggered)),
                ("hits", J::Array(hits)),
                ("observation_gaps", J::Array(gaps)),
            ])
        })
        .collect();
    let gaps: Vec<J> = r
        .observation_gaps
        .iter()
        .map(|(id, b, g)| {
            J::obj(vec![
                ("id", J::str(*id)),
                ("behavior", J::str(*b)),
                ("group", J::str(g.tag())),
            ])
        })
        .collect();
    J::obj(vec![
        ("schema", J::str(r.schema)),
        ("source", J::str(r.source)),
        (
            "boundary",
            J::str("动态分诊：不写回 Fused，不改 tier/score/verdict，不调阈值"),
        ),
        ("groups", J::Array(groups)),
        ("observation_gaps", J::Array(gaps)),
        (
            "triggered_groups",
            J::Array(r.triggered_groups.iter().map(|g| J::str(g.tag())).collect()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Mode;
    use crate::emu::{Halt, Stop};
    use std::collections::BTreeMap;

    fn outcome(api_calls: &[&str], triggers: Vec<Trigger>) -> Outcome {
        Outcome {
            stop: Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                at: 0,
            },
            mode: Mode::I386,
            steps: 0,
            triggers,
            dumps: Vec::new(),
            api_calls: api_calls
                .iter()
                .map(|k| (k.to_string(), 1u32))
                .collect::<BTreeMap<_, _>>(),
            bytes_written: 0,
            pools: 0,
            instructions_decoded: 0,
            image_base: 0,
            entry_rva: 0,
            rip_at_stop: 0,
            exec_on_nonexec: 0,
        }
    }

    fn group<'a>(r: &'a TtpReport, g: TtpGroup) -> &'a GroupReport {
        r.groups.iter().find(|x| x.group == g).unwrap()
    }

    // ---- 共现闸：emu.evasion_probe 的唯一判据（两处消费者共用）----

    #[test]
    fn evasion_probe_gate_requires_strong_signal_cooccurrence() {
        let anti = Trigger::AntiAnalysis {
            kind: crate::AntiKind::CpuidVendor,
            at: 0,
        };
        // 光探测环境（系统 DLL 的 CRT 初始化就会做）不算规避意图。
        assert!(!outcome(&[], vec![anti.clone()]).evasion_probe_confirmed());
        // 必须与动态解析 API 或直接发 syscall 之一共现。
        let dyn_res = Trigger::DynamicResolve {
            name: "wine_get_version".into(),
        };
        let syscall = Trigger::DirectSyscall {
            at: 0,
            via: "ntdll",
        };
        assert!(outcome(&[], vec![anti.clone(), dyn_res]).evasion_probe_confirmed());
        assert!(outcome(&[], vec![anti, syscall]).evasion_probe_confirmed());
    }

    #[test]
    fn self_decoding_is_distinct_from_plain_unpacking() {
        // 只有真正"向已可执行页写指令"才算自解码；空观测不算。
        assert!(!outcome(&[], Vec::new()).has_self_decoding());
        let sdc = Trigger::SelfDecodingWrite { va: 0x1000, len: 4 };
        assert!(outcome(&[], vec![sdc]).has_self_decoding());
    }

    #[test]
    fn evasion_probe_gate_strong_signal_alone_is_not_anti_analysis() {
        // 反向证伪：只有 DynamicResolve/DirectSyscall、没有 AntiAnalysis，
        // 不出 evasion_probe（这两类各自已经独立出 api_hashing/direct_syscall 证据）。
        let dyn_res = Trigger::DynamicResolve {
            name: "GetProcAddress".into(),
        };
        let syscall = Trigger::DirectSyscall {
            at: 0,
            via: "ntdll",
        };
        assert!(!outcome(&[], vec![dyn_res]).evasion_probe_confirmed());
        assert!(!outcome(&[], vec![syscall]).evasion_probe_confirmed());
    }

    #[test]
    fn schema_pinned_to_dynamic_source() {
        assert_eq!(SCHEMA, "r6-behavior-ttp/2");
        let r = analyze(&outcome(&[], Vec::new()));
        assert_eq!(r.source, "emu-dynamic");
    }

    #[test]
    fn avkiller_needs_dynamic_target_and_name_not_static_api_alone() {
        let api = ["kernel32.dll!TerminateProcess", "kernel32.dll!OpenProcess"];
        let no_name = analyze(&outcome(
            &api,
            vec![Trigger::ProcessTerminateRequested {
                handle: 0x1000,
                pid: Some(4242),
                exit_code: 1,
                at: 0,
            }],
        ));
        assert!(!group(&no_name, TtpGroup::AvKiller).triggered);

        let named = analyze(&outcome(
            &api,
            vec![
                Trigger::ProcessTerminateRequested {
                    handle: 0x1000,
                    pid: Some(4242),
                    exit_code: 1,
                    at: 0,
                },
                Trigger::ProcessNameCandidate {
                    name: "Kaspersky Antivirus".into(),
                    source: "string-compare",
                    at: 0,
                },
            ],
        ));
        assert!(group(&named, TtpGroup::AvKiller).triggered);
    }

    #[test]
    fn self_termination_never_counts_as_killing_someone() {
        let api = ["kernel32.dll!TerminateProcess"];
        let r = analyze(&outcome(
            &api,
            vec![Trigger::ProcessTerminateRequested {
                handle: u64::MAX,
                pid: None,
                exit_code: 1,
                at: 0,
            }],
        ));
        assert!(!group(&r, TtpGroup::AvKiller).triggered);
    }

    #[test]
    fn short_names_never_form_av_identity() {
        assert!(!is_av_product_name("avp"));
        assert!(!is_av_product_name("kav.exe"));
        assert!(is_av_product_name("Kaspersky Antivirus"));
        assert!(is_av_product_name("huorong.exe"));
    }

    #[test]
    fn ransom_needs_executed_chain_plus_file_behavior() {
        let chain = [
            "advapi32.dll!CryptAcquireContextW",
            "advapi32.dll!CryptGenKey",
            "advapi32.dll!CryptEncrypt",
        ];
        let only_chain = analyze(&outcome(&chain, Vec::new()));
        assert!(!group(&only_chain, TtpGroup::Ransom).triggered);

        let mut full = chain.to_vec();
        full.push("kernel32.dll!MoveFileW");
        let r = analyze(&outcome(&full, Vec::new()));
        assert!(group(&r, TtpGroup::Ransom).triggered);
    }

    #[test]
    fn killwin_and_usermanag_dynamic_combinations() {
        let kw = analyze(&outcome(
            &["kernel32.dll!DeleteFileW", "advapi32.dll!ControlService"],
            Vec::new(),
        ));
        assert!(group(&kw, TtpGroup::KillWin).triggered);

        let um = analyze(&outcome(&["netapi32.dll!NetUserAdd"], Vec::new()));
        assert!(group(&um, TtpGroup::UserManag).triggered);
    }

    #[test]
    fn enumerated_av_identity_only_counts_with_the_exact_same_terminated_pid() {
        let api = ["kernel32.dll!OpenProcess", "kernel32.dll!TerminateProcess"];
        let identity = |pid| Trigger::ProcessIdentityObserved {
            pid,
            name: "avp.exe".into(),
            source: "toolhelp-enum",
            at: 0,
        };
        let kill = |pid| Trigger::ProcessTerminateRequested {
            handle: 0x1000,
            pid: Some(pid),
            exit_code: 1,
            at: 0,
        };

        let matched = analyze(&outcome(&api, vec![identity(2336), kill(2336)]));
        assert!(group(&matched, TtpGroup::AvKiller).triggered);
        assert!(matched
            .groups
            .iter()
            .any(|g| g.hits.iter().any(|h| h.id == "avk.identity_target")));

        let wrong_pid = analyze(&outcome(&api, vec![identity(2336), kill(9999)]));
        assert!(!group(&wrong_pid, TtpGroup::AvKiller).triggered);

        let no_kill = analyze(&outcome(&api, vec![identity(2336)]));
        assert!(!group(&no_kill, TtpGroup::AvKiller).triggered);
    }

    #[test]
    fn av_process_identity_uses_exact_names_not_substrings() {
        assert!(is_av_process_identity("avp.exe"));
        assert!(is_av_process_identity("MsMpEng.exe"));
        assert!(!is_av_process_identity("nav.exe"));
        assert!(!is_av_process_identity("avp.exe.bak"));
        assert!(!is_av_process_identity("notepad.exe"));
    }

    #[test]
    fn gaps_are_never_claimed_as_absence() {
        let r = analyze(&outcome(&[], Vec::new()));
        assert!(!r.observation_gaps.is_empty());
        for (id, _, g) in &r.observation_gaps {
            let gr = group(&r, *g);
            assert!(gr.gaps.iter().any(|(i, _)| i == id));
        }
        assert!(r.triggered_groups.is_empty());
    }
}
