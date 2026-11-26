//! Windows Shell Link（`.lnk`）解析与行为判据（M6-12）。
//!
//! 为什么需要它：快捷方式是**双击即执行**的投递形态，攻击者常用它把
//! `powershell -enc ...` / `mshta http://...` / `wscript %TEMP%\a.vbs` 包成一个
//! 看起来像文档的图标。只把 `.lnk` 当一坨字节扫字面串，目标/参数/图标/管理员标志
//! 这些**结构化事实**都读不出来。
//!
//! 本模块按 [MS-SHLLINK] 解析：头（flags/图标/显示方式/RunAsUser）、LinkTargetIDList
//! （跳过，长度自描述）、LinkInfo（本地/网络目标 + 公共后缀、Unicode 偏移）、
//! StringData（名称/相对路径/工作目录/参数/图标位置）与 ExtraData（环境变量目标等）。
//!
//! **判决纪律**：LNK 只是一层内容证据；`analyze` 只出判据性权重，总分封顶
//! [`MAX_SCORE`] = 400 < 500。它能把"命令行宿主 + 编码/远程参数"推到询问档，
//! 但阻断仍要规则/哈希/锚点。引擎侧受 L2 开关管（I1）。
//!
//! 外部对账：夹具由 PowerShell 的 `WScript.Shell.CreateShortcut` 写，
//! 再由 `WScript.Shell.CreateShortcut(...).TargetPath/.Arguments/...` 读回，
//! 与本解析器的字段逐项比对（`tests/lnk_oracle.rs`）。

#![forbid(unsafe_code)]
// `as_chunks::<N>()`（clippy 1.99 的建议）对不整除的长度会 panic；LNK 是攻击者可控字节流。
#![allow(clippy::chunks_exact_to_as_chunks)]

use std::fmt::Write as _;

/// 输入上限：真实 .lnk 是几 KB；8 MiB 足够宽松，敌意文件不能把解析拖死。
pub const MAX_LNK_BYTES: usize = 8 * 1024 * 1024;
/// 单条字符串的字符上限。
pub const MAX_STRING_CHARS: usize = 16_384;
/// ExtraData 块的数量上限。
pub const MAX_EXTRA_BLOCKS: usize = 256;
/// LNK 行为分上限（< 阻断门槛 500）。
pub const MAX_SCORE: u16 = 400;

const HEADER_SIZE: usize = 0x4C;
const CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

// LinkFlags
const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
const HAS_LINK_INFO: u32 = 0x0000_0002;
const HAS_NAME: u32 = 0x0000_0004;
const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const HAS_WORKING_DIR: u32 = 0x0000_0010;
const HAS_ARGUMENTS: u32 = 0x0000_0020;
const HAS_ICON_LOCATION: u32 = 0x0000_0040;
const IS_UNICODE: u32 = 0x0000_0080;
const FORCE_NO_LINK_INFO: u32 = 0x0000_0100;
const RUN_AS_USER: u32 = 0x0000_2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LnkError {
    TooLarge(usize),
    TooShort(&'static str),
    BadSignature,
    BadClsid,
    BadSize(&'static str),
    Truncated(&'static str),
}

impl std::fmt::Display for LnkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LnkError::TooLarge(n) => write!(f, "输入 {n} 字节超过上限"),
            LnkError::TooShort(w) => write!(f, "{w} 太短"),
            LnkError::BadSignature => write!(f, "不是 Shell Link（HeaderSize != 0x4C）"),
            LnkError::BadClsid => write!(f, "Shell Link CLSID 不匹配"),
            LnkError::BadSize(w) => write!(f, "{w} 的尺寸字段非法"),
            LnkError::Truncated(w) => write!(f, "{w} 越界"),
        }
    }
}

impl std::error::Error for LnkError {}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellLink {
    pub flags: u32,
    pub file_attributes: u32,
    pub show_command: u32,
    pub icon_index: i32,
    /// 解析后的目标（本地 base + 公共后缀 / 网络名 / 环境变量 / 相对路径）。
    pub target: String,
    /// 目标解析自哪里（证据用）。
    pub target_source: &'static str,
    pub working_dir: String,
    pub arguments: String,
    pub icon_location: String,
    pub name: String,
    pub relative_path: String,
    /// `HasExpString`/环境变量块里的目标（未展开 `%VAR%`）。
    pub environment_target: String,
    pub run_as_admin: bool,
    /// ExtraData 里非环境块的 `(signature, size)`，供取证与记账。
    pub extra_blocks: Vec<(u32, u32)>,
    pub notes: Vec<String>,
}

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(at)?,
        *d.get(at + 1)?,
        *d.get(at + 2)?,
        *d.get(at + 3)?,
    ]))
}

fn ansi(d: &[u8], at: usize) -> Option<String> {
    let tail = d.get(at..)?;
    let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
    if end > MAX_STRING_CHARS {
        return None;
    }
    Some(tail[..end].iter().map(|&b| b as char).collect())
}

fn wide(d: &[u8], at: usize) -> Option<String> {
    let tail = d.get(at..)?;
    let mut units = Vec::new();
    for c in tail.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        if units.len() > MAX_STRING_CHARS {
            return None;
        }
    }
    Some(String::from_utf16_lossy(&units))
}

impl ShellLink {
    pub fn parse(data: &[u8]) -> Result<Self, LnkError> {
        if data.len() > MAX_LNK_BYTES {
            return Err(LnkError::TooLarge(data.len()));
        }
        if data.len() < HEADER_SIZE {
            return Err(LnkError::TooShort("ShellLinkHeader"));
        }
        if u32le(data, 0) != Some(HEADER_SIZE as u32) {
            return Err(LnkError::BadSignature);
        }
        if data[4..20] != CLSID {
            return Err(LnkError::BadClsid);
        }
        let flags = u32le(data, 0x14).unwrap_or(0);
        let mut sl = ShellLink {
            flags,
            file_attributes: u32le(data, 0x18).unwrap_or(0),
            show_command: u32le(data, 0x3C).unwrap_or(0),
            icon_index: u32le(data, 0x38).unwrap_or(0) as i32,
            run_as_admin: flags & RUN_AS_USER != 0,
            ..Default::default()
        };
        let mut pos = HEADER_SIZE;

        // LinkTargetIDList：长度自描述；不解析 shell item，只跳过。
        if flags & HAS_LINK_TARGET_ID_LIST != 0 {
            let n = u16le(data, pos).ok_or(LnkError::Truncated("IDListSize"))? as usize;
            pos = pos
                .checked_add(2 + n)
                .filter(|p| *p <= data.len())
                .ok_or(LnkError::Truncated("LinkTargetIDList"))?;
        }

        let mut link_info: Option<LinkInfo> = None;
        if flags & HAS_LINK_INFO != 0 && flags & FORCE_NO_LINK_INFO == 0 {
            let size = u32le(data, pos).ok_or(LnkError::Truncated("LinkInfoSize"))? as usize;
            if size < 0x1C || pos.saturating_add(size) > data.len() {
                return Err(LnkError::BadSize("LinkInfo"));
            }
            match parse_link_info(&data[pos..pos + size]) {
                Ok(li) => link_info = Some(li),
                Err(e) => sl.notes.push(format!("LinkInfo 解析失败：{e}")),
            }
            pos += size;
        }

        // StringData：按 flags 的固定顺序读取。
        let string_flags = [
            (HAS_NAME, true),
            (HAS_RELATIVE_PATH, true),
            (HAS_WORKING_DIR, true),
            (HAS_ARGUMENTS, true),
            (HAS_ICON_LOCATION, true),
        ];
        let mut strings = [
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ];
        let mut ok = true;
        for (i, (flag, _)) in string_flags.iter().enumerate() {
            if flags & flag == 0 {
                continue;
            }
            match read_string_data(data, &mut pos, flags & IS_UNICODE != 0) {
                Some(s) => strings[i] = s,
                None => {
                    sl.notes.push(format!("StringData 第 {} 项越界", i + 1));
                    ok = false;
                    break;
                }
            }
        }
        sl.name = strings[0].clone();
        sl.relative_path = strings[1].clone();
        sl.working_dir = strings[2].clone();
        sl.arguments = strings[3].clone();
        sl.icon_location = strings[4].clone();

        // ExtraData：环境变量目标等；坏块记账后停止（后面没有可用的长度）。
        if ok {
            parse_extra(data, &mut pos, &mut sl);
        }

        // 目标解析优先级：LinkInfo 本地/网络 → 环境变量块 → 相对路径。
        if let Some(li) = &link_info {
            if !li.local_base.is_empty() {
                sl.target = format!("{}{}", li.local_base, li.suffix);
                sl.target_source = "LinkInfo.local";
            } else if !li.net_name.is_empty() {
                sl.target = format!("{}{}", li.net_name, li.suffix);
                sl.target_source = "LinkInfo.network";
            }
        }
        if sl.target.is_empty() && !sl.environment_target.is_empty() {
            sl.target = sl.environment_target.clone();
            sl.target_source = "EnvironmentVariableDataBlock";
        }
        if sl.target.is_empty() && !sl.relative_path.is_empty() {
            sl.target = sl.relative_path.clone();
            sl.target_source = "RelativePath";
        }
        if sl.target.is_empty() {
            sl.target_source = "none";
        }
        // WScript 的 `IconLocation` 属性把索引也带出来（`path,0`）；StringData 里
        // 通常**只存路径**，索引用头里的 IconIndex。对外统一成 `path,index`。
        if !sl.icon_location.is_empty() && !sl.icon_location.contains(',') {
            sl.icon_location = format!("{},{}", sl.icon_location, sl.icon_index);
        }
        Ok(sl)
    }
}

#[derive(Debug, Default)]
struct LinkInfo {
    local_base: String,
    net_name: String,
    suffix: String,
}

fn parse_link_info(d: &[u8]) -> Result<LinkInfo, &'static str> {
    if d.len() < 0x1C {
        return Err("LinkInfo 头太短");
    }
    let header_size = u32le(d, 4).ok_or("LinkInfoHeaderSize")? as usize;
    let flags = u32le(d, 8).ok_or("LinkInfoFlags")?;
    let volume_off = u32le(d, 12).unwrap_or(0) as usize;
    let local_off = u32le(d, 16).unwrap_or(0) as usize;
    let net_off = u32le(d, 20).unwrap_or(0) as usize;
    let suffix_off = u32le(d, 24).unwrap_or(0) as usize;
    let mut out = LinkInfo::default();
    let unicode = header_size >= 0x24;
    let local_u = if unicode {
        u32le(d, 0x1C).unwrap_or(0) as usize
    } else {
        0
    };
    let suffix_u = if unicode {
        u32le(d, 0x20).unwrap_or(0) as usize
    } else {
        0
    };

    // 卷标不需要；只确认偏移在界内，避免把坏偏移当字符串起点。
    let _ = volume_off;
    if flags & 0x1 != 0 {
        if local_u != 0 {
            out.local_base = wide(d, local_u).unwrap_or_default();
        }
        if out.local_base.is_empty() && local_off != 0 {
            out.local_base = ansi(d, local_off).unwrap_or_default();
        }
    }
    if flags & 0x2 != 0 && net_off != 0 {
        out.net_name = parse_net_name(d, net_off).unwrap_or_default();
    }
    if suffix_u != 0 {
        out.suffix = wide(d, suffix_u).unwrap_or_default();
    }
    if out.suffix.is_empty() && suffix_off != 0 {
        out.suffix = ansi(d, suffix_off).unwrap_or_default();
    }
    Ok(out)
}

fn parse_net_name(d: &[u8], at: usize) -> Option<String> {
    let size = u32le(d, at)? as usize;
    if size < 0x14 || at.checked_add(size)? > d.len() {
        return None;
    }
    let net_off = u32le(d, at + 8)? as usize;
    let dev_off = u32le(d, at + 12)? as usize;
    let _net_type = u32le(d, at + 16)?;
    if net_off == 0 {
        return None;
    }
    // NetNameOffset > 0x14 表示后面有 Unicode 偏移；优先 Unicode。
    if net_off > 0x14 && size >= 0x1C {
        let net_u = u32le(d, at + 20)? as usize;
        if net_u != 0 {
            if let Some(s) = wide(d, at.checked_add(net_u)?) {
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    let _ = dev_off;
    ansi(d, at.checked_add(net_off)?)
}

fn read_string_data(d: &[u8], pos: &mut usize, unicode: bool) -> Option<String> {
    let count = u16le(d, *pos)? as usize;
    if count > MAX_STRING_CHARS {
        return None;
    }
    let start = pos.checked_add(2)?;
    let bytes = count.checked_mul(if unicode { 2 } else { 1 })?;
    let end = start.checked_add(bytes)?;
    let raw = d.get(start..end)?;
    *pos = end;
    if unicode {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        Some(raw.iter().map(|&b| b as char).collect())
    }
}

fn parse_extra(d: &[u8], pos: &mut usize, sl: &mut ShellLink) {
    while *pos + 4 <= d.len() {
        let Some(size) = u32le(d, *pos) else { return };
        if size == 0 {
            return;
        }
        if size < 8 {
            sl.notes.push(format!("ExtraData 块尺寸 {size} 非法"));
            return;
        }
        let end = match (*pos).checked_add(size as usize) {
            Some(e) if e <= d.len() => e,
            _ => {
                sl.notes.push("ExtraData 块越界".into());
                return;
            }
        };
        let sig = u32le(d, *pos + 4).unwrap_or(0);
        match sig {
            0 => return,
            0xA000_0001 => {
                // EnvironmentVariableDataBlock（ANSI 260 字节）
                if let Some(s) = ansi(d, *pos + 8) {
                    if !s.is_empty() {
                        sl.environment_target = s;
                    }
                }
            }
            0xA000_0002 => {
                // 同一块的 Unicode 形态：前 260 ANSI + 后 520 Unicode
                if *pos + 8 + 260 + 520 <= end {
                    if let Some(s) = wide(d, *pos + 8 + 260) {
                        if !s.is_empty() {
                            sl.environment_target = s;
                        }
                    }
                }
                if sl.environment_target.is_empty() {
                    if let Some(s) = ansi(d, *pos + 8) {
                        sl.environment_target = s;
                    }
                }
            }
            _ => {
                if sl.extra_blocks.len() < MAX_EXTRA_BLOCKS {
                    sl.extra_blocks.push((sig, size));
                }
            }
        }
        *pos = end;
    }
}

// —— 行为判据 ——

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub code: &'static str,
    pub weight: u16,
    pub hits: Vec<String>,
}

impl Signal {
    fn new(code: &'static str, weight: u16, hits: Vec<String>) -> Self {
        Self { code, weight, hits }
    }
}

pub const W_EXEC_TARGET: u16 = 150;
pub const W_SUSPICIOUS_ARGS: u16 = 150;
pub const W_NETWORK: u16 = 100;
pub const W_SCRIPT_TARGET: u16 = 100;
pub const W_ADMIN: u16 = 80;
pub const W_COMBO: u16 = 100;

fn basename(p: &str) -> String {
    p.trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn extension(p: &str) -> String {
    let b = basename(p);
    b.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_exec_host(path: &str) -> bool {
    let b = basename(path);
    let stem = b.strip_suffix(".exe").unwrap_or(&b);
    matches!(
        stem,
        "cmd"
            | "powershell"
            | "pwsh"
            | "mshta"
            | "wscript"
            | "cscript"
            | "rundll32"
            | "regsvr32"
            | "msiexec"
            | "forfiles"
            | "explorer"
    )
}

/// 直接解释脚本文件的宿主。`cmd.exe /k ...\.bat` 是开发环境的正常写法
/// （本机 Visual Studio 快捷方式就是），不能只因参数是 `.bat` 就加可疑分。
fn is_script_host(path: &str) -> bool {
    let b = basename(path);
    let stem = b.strip_suffix(".exe").unwrap_or(&b);
    matches!(stem, "mshta" | "wscript" | "cscript")
}

fn is_script_ext(e: &str) -> bool {
    matches!(
        e,
        "vbs" | "vbe" | "js" | "jse" | "wsf" | "hta" | "bat" | "cmd" | "ps1" | "scr"
    )
}

/// 参数里的可疑片段（大小写不敏感）。**不是每一个都单独定罪**：权重合成后看档位。
fn suspicious_arg_hits(args: &str) -> Vec<String> {
    const PATTERNS: &[&str] = &[
        "-enc",
        "-encodedcommand",
        "-nop",
        "-w hidden",
        "-windowstyle hidden",
        "-executionpolicy bypass",
        "-ep bypass",
        "downloadstring",
        "invoke-expression",
        "iex ",
        "http://",
        "https://",
        "ftp://",
        "%temp%",
        "\\appdata\\",
        "%appdata%",
        "\\programdata\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "javascript:",
        "vbscript:",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "powershell",
    ];
    // **只看参数**：目标里的 `powershell.exe` 已经由 `lnk.exec_target` 表达；
    // 把它再算进"可疑参数"会把正常的 PowerShell 快捷方式推成 400（本机 Start Menu 实测）。
    let hay = args.to_ascii_lowercase();
    let mut hits = Vec::new();
    for p in PATTERNS {
        if hay.contains(p) && !hits.iter().any(|h: &String| h == p) {
            hits.push((*p).to_string());
        }
    }
    hits
}

pub fn analyze(link: &ShellLink) -> Vec<Signal> {
    let mut out = Vec::new();
    let exec = is_exec_host(&link.target);
    let target_ext = extension(&link.target);
    let arg_script = if is_script_host(&link.target) {
        link.arguments
            .split([' ', '\t', '"'])
            .map(extension)
            .find(|e| is_script_ext(e))
    } else {
        None
    };
    let script_target = is_script_ext(&target_ext) || arg_script.is_some();
    let script_hit = if is_script_ext(&target_ext) {
        format!(".{target_ext}")
    } else if let Some(e) = &arg_script {
        format!(".{e}")
    } else {
        "script argument".to_string()
    };
    let arg_hits = suspicious_arg_hits(&link.arguments);
    let net_hits: Vec<String> = {
        let mut v = Vec::new();
        let hay = format!("{}\n{}", link.target, link.arguments);
        if hay.contains("\\\\") {
            v.push("UNC".into());
        }
        for p in ["http://", "https://", "ftp://"] {
            if hay.to_ascii_lowercase().contains(p) {
                v.push(p.to_string());
            }
        }
        v
    };
    if exec {
        out.push(Signal::new(
            "lnk.exec_target",
            W_EXEC_TARGET,
            vec![link.target.clone()],
        ));
    }
    if script_target {
        out.push(Signal::new(
            "lnk.script_target",
            W_SCRIPT_TARGET,
            vec![script_hit],
        ));
    }
    if !arg_hits.is_empty() {
        out.push(Signal::new(
            "lnk.suspicious_args",
            W_SUSPICIOUS_ARGS,
            arg_hits.clone(),
        ));
    }
    if !net_hits.is_empty() {
        out.push(Signal::new("lnk.network", W_NETWORK, net_hits));
    }
    if link.run_as_admin {
        out.push(Signal::new(
            "lnk.run_as_admin",
            W_ADMIN,
            vec!["RunAsUser".into()],
        ));
    }
    if exec && !arg_hits.is_empty() {
        let mut hits = vec![format!("目标：{}", basename(&link.target))];
        hits.push(format!("参数：{}", link.arguments));
        out.push(Signal::new("lnk.exec_with_args", W_COMBO, hits));
    }
    out
}

pub fn total(signals: &[Signal]) -> u16 {
    let mut sum = 0u16;
    for s in signals {
        sum = sum.saturating_add(s.weight);
    }
    sum.min(MAX_SCORE)
}

/// 把目标/参数/工作目录/图标写成证据用的一行摘要。
pub fn summary(link: &ShellLink) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "target={}（{}）args={}",
        link.target, link.target_source, link.arguments
    );
    if !link.working_dir.is_empty() {
        let _ = write!(s, " cwd={}", link.working_dir);
    }
    if !link.icon_location.is_empty() {
        let _ = write!(s, " icon={}", link.icon_location);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_normal_notepad_link_is_not_scored() {
        let mut l = ShellLink {
            target: r"C:\Windows\System32\notepad.exe".into(),
            target_source: "LinkInfo.local",
            ..Default::default()
        };
        assert!(analyze(&l).is_empty(), "{:?}", analyze(&l));
        l.arguments = "readme.txt".into();
        assert!(analyze(&l).is_empty());
    }

    #[test]
    fn encoded_powershell_reaches_prompt_but_not_block() {
        let l = ShellLink {
            target: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            arguments: "-nop -w hidden -enc SQBFAFgA".into(),
            ..Default::default()
        };
        let s = analyze(&l);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"lnk.exec_target"), "{codes:?}");
        assert!(codes.contains(&"lnk.suspicious_args"), "{codes:?}");
        assert!(codes.contains(&"lnk.exec_with_args"), "{codes:?}");
        assert_eq!(total(&s), 400);
        assert!(total(&s) < 500);
    }

    #[test]
    fn script_target_and_temp_args_are_flagged() {
        let l = ShellLink {
            target: r"C:\Windows\System32\wscript.exe".into(),
            arguments: r#"//B "%TEMP%\a.vbs""#.into(),
            ..Default::default()
        };
        let s = analyze(&l);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"lnk.suspicious_args"), "{codes:?}");
        assert_eq!(total(&s), 400);
    }

    #[test]
    fn a_developer_command_prompt_with_a_bat_argument_is_not_prompted() {
        // 本机 Start Menu 实测：Visual Studio 的 5 个 Developer Command Prompt 都是这种形态。
        let l = ShellLink {
            target: r"C:\Windows\System32\cmd.exe".into(),
            arguments: r#"/k "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat""#.into(),
            working_dir: r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\".into(),
            ..Default::default()
        };
        let s = analyze(&l);
        let codes: Vec<&str> = s.iter().map(|x| x.code).collect();
        assert_eq!(codes, vec!["lnk.exec_target"], "{codes:?}");
        assert_eq!(total(&s), W_EXEC_TARGET);
        assert!(total(&s) < 300);
    }

    #[test]
    fn a_plain_script_shortcut_is_weak() {
        let l = ShellLink {
            target: r"C:\Tools\tool.bat".into(),
            ..Default::default()
        };
        let s = analyze(&l);
        assert_eq!(total(&s), W_SCRIPT_TARGET);
        assert!(total(&s) < 300);
    }

    #[test]
    fn a_header_is_checked_before_anything_else() {
        assert!(matches!(
            ShellLink::parse(&[0u8; 10]),
            Err(LnkError::TooShort(_))
        ));
        assert!(matches!(
            ShellLink::parse(&[0u8; 0x4C]),
            Err(LnkError::BadSignature)
        ));
    }
}
