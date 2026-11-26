//! NDJSON 摄取：把外部生产者（ETW 采集器 / 驱动服务 / 测试夹具）输出的事件行
//! 变成 [`TraceEvent`]。
//!
//! # 为什么是 NDJSON 而不是二进制
//!
//! 生产者可能用任意语言写（ETW 那条多半是 Win32/C++ 或 Rust，驱动事件是服务侧）。
//! 一个逐行文本格式让每个生产者都能在**不共享 ABI** 的前提下接入，
//! 也让测试夹具可以手写。
//!
//! # fail-closed：未知键一律拒收
//!
//! 这是本模块最重要的行为。如果生产者塞了 `"path": "C:\\Users\\..."`，
//! 而解析器"忽略未知字段"，那条路径就已经进了我们的内存 —— 白名单在类型上成立、
//! 在入口处被绕过。所以：**任何不在下表里的键，整行拒收并计数**。
//!
//! 行格式（键顺序无关）：
//!
//! ```text
//! {"seq":1,"at_ms":1000,"pid":200,"kind":"proc_start","ppid":4,"class":"office","image_sha256":"<64hex>","session":1}
//! {"seq":2,"at_ms":1500,"pid":200,"kind":"file_write","class":"startup","ext":"exe","bytes":1024}
//! {"seq":3,"at_ms":1600,"pid":200,"kind":"image_load","class":"unsigned"}
//! {"seq":4,"at_ms":1700,"pid":200,"kind":"reg_write","class":"run_key"}
//! {"seq":5,"at_ms":1800,"pid":200,"kind":"net_connect","host":"public","port":443}
//! {"seq":6,"at_ms":1900,"pid":200,"kind":"script_block","engine":"powershell","digest":"<64hex>"}
//! {"seq":7,"at_ms":2000,"pid":200,"kind":"proc_exit","status":0}
//! ```

use r6_types::json::JsonValue;

use crate::event::{
    EventKind, Ext, HostClass, ModuleClass, PathClass, ProcClass, RegClass, ScriptEngine,
    TraceEvent,
};

/// 一种摄取失败。**带行号**，否则生产者侧无法定位是哪一条被拒。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestError {
    pub line: usize,
    pub why: String,
}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "第 {} 行：{}", self.line, self.why)
    }
}

/// 每行允许出现的键（`kind` 决定其余字段）。**其余一律拒收**。
const COMMON_KEYS: &[&str] = &["seq", "at_ms", "pid", "kind"];

pub fn parse_line(line_no: usize, line: &str) -> Result<TraceEvent, IngestError> {
    let err = |why: &str| IngestError {
        line: line_no,
        why: why.to_string(),
    };
    let v = r6_types::json::parse(line).map_err(|e| err(&format!("不是合法 JSON：{e:?}")))?;
    let obj = match &v {
        JsonValue::Object(kv) => kv,
        _ => return Err(err("顶层必须是对象")),
    };
    let kind_str = get_str(obj, "kind").ok_or_else(|| err("缺 kind"))?;
    let mut allowed: Vec<&str> = COMMON_KEYS.to_vec();
    allowed.extend(match kind_str.as_str() {
        "proc_start" => &["ppid", "class", "image_sha256", "session"][..],
        "proc_exit" => &["status"][..],
        "image_load" => &["class"][..],
        "file_write" => &["class", "ext", "bytes"][..],
        "file_rename" => &["class", "from_ext", "to_ext"][..],
        "reg_write" => &["class"][..],
        "net_connect" => &["host", "port"][..],
        "script_block" => &["engine", "digest"][..],
        _ => return Err(err(&format!("未知 kind：{kind_str}"))),
    });
    for (k, _) in obj {
        if !allowed.contains(&k.as_str()) {
            // 这一条是白名单的执行点，不是可选的严格性。
            return Err(err(&format!("不允许的字段 {k}（可能夹带路径/命令行）")));
        }
    }

    let seq = get_u64(obj, "seq").ok_or_else(|| err("缺 seq"))?;
    let at_ms = get_i64(obj, "at_ms").ok_or_else(|| err("缺 at_ms"))?;
    let pid = get_u64(obj, "pid").ok_or_else(|| err("缺 pid"))? as u32;

    let kind = match kind_str.as_str() {
        "proc_start" => {
            let ppid = get_u64(obj, "ppid").ok_or_else(|| err("proc_start 缺 ppid"))? as u32;
            let class = parse_proc_class(&get_str(obj, "class").ok_or_else(|| err("缺 class"))?)
                .ok_or_else(|| err("未知 proc class"))?;
            let sha = match get_str(obj, "image_sha256") {
                Some(s) => Some(parse_sha256(&s).ok_or_else(|| err("image_sha256 不是 64 hex"))?),
                None => None,
            };
            let session = get_u64(obj, "session").unwrap_or(0) as u32;
            EventKind::ProcStart {
                ppid,
                class,
                image_sha256: sha,
                session,
            }
        }
        "proc_exit" => EventKind::ProcExit {
            status: get_u64(obj, "status").unwrap_or(0) as u32,
        },
        "image_load" => {
            let c = get_str(obj, "class").ok_or_else(|| err("缺 class"))?;
            let class = match c.as_str() {
                "system" => ModuleClass::System,
                "third_party_signed" => ModuleClass::ThirdPartySigned,
                "unsigned" => ModuleClass::Unsigned,
                _ => return Err(err("未知 module class")),
            };
            EventKind::ImageLoad { class }
        }
        "file_write" => {
            let class = parse_path_class(&get_str(obj, "class").ok_or_else(|| err("缺 class"))?)
                .ok_or_else(|| err("未知 path class"))?;
            let ext = parse_ext(&get_str(obj, "ext").ok_or_else(|| err("缺 ext"))?);
            let bytes = get_u64(obj, "bytes").unwrap_or(0);
            EventKind::FileWrite { class, ext, bytes }
        }
        "file_rename" => {
            let class = parse_path_class(&get_str(obj, "class").ok_or_else(|| err("缺 class"))?)
                .ok_or_else(|| err("未知 path class"))?;
            let from_ext = parse_ext(&get_str(obj, "from_ext").ok_or_else(|| err("缺 from_ext"))?);
            let to_ext = parse_ext(&get_str(obj, "to_ext").ok_or_else(|| err("缺 to_ext"))?);
            EventKind::FileRename {
                class,
                from_ext,
                to_ext,
            }
        }
        "reg_write" => {
            let c = get_str(obj, "class").ok_or_else(|| err("缺 class"))?;
            let class = match c.as_str() {
                "run_key" => RegClass::RunKey,
                "services" => RegClass::Services,
                "image_hijack" => RegClass::ImageHijack,
                "shell_ext" => RegClass::ShellExt,
                "policies" => RegClass::Policies,
                "other" => RegClass::Other,
                _ => return Err(err("未知 reg class")),
            };
            EventKind::RegWrite { class }
        }
        "net_connect" => {
            let c = get_str(obj, "host").ok_or_else(|| err("缺 host"))?;
            let host = match c.as_str() {
                "loopback" => HostClass::Loopback,
                "lan" => HostClass::Lan,
                "public" => HostClass::Public,
                "unknown" => HostClass::Unknown,
                _ => return Err(err("未知 host class")),
            };
            let port = get_u64(obj, "port").unwrap_or(0) as u16;
            EventKind::NetConnect { host, port }
        }
        "script_block" => {
            let e = get_str(obj, "engine").ok_or_else(|| err("缺 engine"))?;
            let engine = match e.as_str() {
                "powershell" => ScriptEngine::PowerShell,
                "wscript" => ScriptEngine::WScript,
                "mshta" => ScriptEngine::Mshta,
                "cmd" => ScriptEngine::Cmd,
                "other" => ScriptEngine::Other,
                _ => return Err(err("未知脚本引擎")),
            };
            let digest = parse_sha256(&get_str(obj, "digest").ok_or_else(|| err("缺 digest"))?)
                .ok_or_else(|| err("digest 不是 64 hex"))?;
            EventKind::ScriptBlock { engine, digest }
        }
        _ => unreachable!("上面已匹配"),
    };
    Ok(TraceEvent {
        seq,
        at_ms,
        pid,
        kind,
    })
}

/// 整段解析。坏行**不中断**（一条坏行不该让整份事件流作废），
/// 但每一行都记进 `errors`，调用方必须把条数带进报告。
pub fn parse_stream(text: &str) -> (Vec<TraceEvent>, Vec<IngestError>) {
    let mut ok = Vec::new();
    let mut errs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_line(i + 1, line) {
            Ok(ev) => ok.push(ev),
            Err(e) => errs.push(e),
        }
    }
    (ok, errs)
}

fn get<'a>(obj: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_str(obj: &[(String, JsonValue)], key: &str) -> Option<String> {
    match get(obj, key)? {
        JsonValue::Str(s) => Some(s.clone()),
        _ => None,
    }
}

fn get_u64(obj: &[(String, JsonValue)], key: &str) -> Option<u64> {
    match get(obj, key)? {
        JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
        _ => None,
    }
}

fn get_i64(obj: &[(String, JsonValue)], key: &str) -> Option<i64> {
    match get(obj, key)? {
        JsonValue::Int(i) => Some(*i),
        _ => None,
    }
}

fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_proc_class(s: &str) -> Option<ProcClass> {
    Some(match s {
        "office" => ProcClass::Office,
        "browser" => ProcClass::Browser,
        "mail" => ProcClass::Mail,
        "script" => ProcClass::Script,
        "system" => ProcClass::System,
        "installer" => ProcClass::Installer,
        "unknown" => ProcClass::Unknown,
        _ => return None,
    })
}

fn parse_path_class(s: &str) -> Option<PathClass> {
    Some(match s {
        "startup" => PathClass::Startup,
        "temp" => PathClass::Temp,
        "systemdir" => PathClass::SystemDir,
        "program_files" => PathClass::ProgramFiles,
        "user_data" => PathClass::UserData,
        "browser_profile" => PathClass::BrowserProfile,
        "other" => PathClass::Other,
        _ => return None,
    })
}

/// 扩展名：既接受闭集标签（`shortcut`），也接受常见扩展名（`lnk`）。
///
/// 为什么两种都收：生产者手里只有扩展名，让它先查一张映射表再输出标签，
/// 那张表就会在每个生产者里各存一份、各错一次。映射只放在这里一处。
fn parse_ext(s: &str) -> Ext {
    match s {
        "exe" | "scr" | "com" | "pif" => Ext::Exe,
        "dll" | "ocx" | "cpl" => Ext::Dll,
        "script" | "js" | "jse" | "vbs" | "vbe" | "ps1" | "bat" | "cmd" | "hta" | "wsf" => {
            Ext::Script
        }
        "shortcut" | "lnk" | "url" => Ext::Shortcut,
        "document" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "rtf" | "txt" => {
            Ext::Document
        }
        "archive" | "zip" | "7z" | "rar" | "tar" | "gz" => Ext::Archive,
        _ => Ext::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_well_formed_proc_start_round_trips() {
        let line = r#"{"seq":1,"at_ms":1000,"pid":200,"kind":"proc_start","ppid":4,"class":"office","session":1}"#;
        let ev = parse_line(1, line).expect("must parse");
        assert_eq!(ev.pid, 200);
        match ev.kind {
            EventKind::ProcStart { ppid, class, .. } => {
                assert_eq!(ppid, 4);
                assert_eq!(class, ProcClass::Office);
            }
            other => panic!("{other:?}"),
        }
    }

    /// **最关键的一条**：生产者夹带路径 ⇒ 整行拒收，不是"忽略未知字段"。
    #[test]
    fn a_line_carrying_a_path_is_rejected_whole() {
        let line = r#"{"seq":1,"at_ms":1,"pid":2,"kind":"file_write","class":"startup","ext":"exe","bytes":1,"path":"C:\\Users\\a\\b.exe"}"#;
        let e = parse_line(7, line).expect_err("必须拒收");
        assert_eq!(e.line, 7);
        assert!(e.why.contains("path"), "{}", e.why);
    }

    #[test]
    fn unknown_kinds_and_labels_are_rejected() {
        assert!(parse_line(1, r#"{"seq":1,"at_ms":1,"pid":2,"kind":"proc_spawn"}"#).is_err());
        assert!(parse_line(
            1,
            r#"{"seq":1,"at_ms":1,"pid":2,"kind":"file_write","class":"desktop","ext":"exe","bytes":1}"#
        )
        .is_err());
    }

    #[test]
    fn a_bad_sha_is_rejected_not_zero_filled() {
        let line = r#"{"seq":1,"at_ms":1,"pid":2,"kind":"proc_start","ppid":4,"class":"office","image_sha256":"abc","session":1}"#;
        assert!(parse_line(1, line).is_err());
    }

    #[test]
    fn one_bad_line_does_not_kill_the_stream() {
        let text = concat!(
            r#"{"seq":1,"at_ms":1,"pid":2,"kind":"proc_start","ppid":4,"class":"office","session":0}"#,
            "\n",
            r#"{"seq":2,"at_ms":2,"pid":2,"kind":"oops"}"#,
            "\n",
            r#"{"seq":3,"at_ms":3,"pid":2,"kind":"file_write","class":"startup","ext":"exe","bytes":9}"#,
            "\n"
        );
        let (ok, errs) = parse_stream(text);
        assert_eq!(ok.len(), 2);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].line, 2);
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let text = "# 事件流\n\n{\"seq\":1,\"at_ms\":1,\"pid\":2,\"kind\":\"proc_exit\",\"status\":0}\n";
        let (ok, errs) = parse_stream(text);
        assert_eq!(ok.len(), 1);
        assert!(errs.is_empty());
    }
}
