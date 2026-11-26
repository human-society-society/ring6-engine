//! 「这一份状态住在哪」—— 单一决议，CLI 与面板共用（§8.1abk）。
//!
//! 起因是一条实测：面板与 CLI 在没有旗标时都落回**相对当前工作目录**的开发默认目录，
//! 开发机上没人察觉（大家总从仓库根起跑）。把 release 面板从 `%TEMP%` 起跑，屏幕上那句
//! 「内容注册表：0 条（这台机器还没承认过任何一组内容）」是**从另一份空 vault 读出来的**——
//! 句子没错，错在把"这一份读数"说成"这台机器"。装机之后快捷方式的工作目录更不可控，
//! 所以这件事必须在**发行物**之前解决：拷贝文件救不了它。
//!
//! 三条口径写死在这里：
//! 1. **每一层来源都要留下名字**。旗标 / 环境变量 / 装机记录 / 开发默认，谁给的路径就说谁。
//! 2. **空的旗标不是"没给"**。`--vault ""` 静默落回默认，症状是"我明明给了路径，它却在别处记账"，
//!    与 M10-7 那条"CLI 取第一个会静默丢第二个"同族 ⇒ 这里一律报错，不降级。
//! 3. **开发默认必须自带警告**。相对路径意味着"换一个目录打开就是另一份状态"，
//!    这句话由决议本身产出，不靠调用方记得说。

use std::path::{Path, PathBuf};

/// 没有旗标、没有环境变量、也没有装机记录时用的那一份 —— 只在开发机上成立。
pub const DEV_DEFAULT: &str = ".ring6-dev/vault";
/// CLI 侧的环境变量名。
pub const ENV_VAR: &str = "R6_VAULT";
/// 面板侧早就在用的环境变量名（保留兼容，来源要按实际用的那个名字说）。
pub const UI_ENV_VAR: &str = "R6_UI_VAULT";
/// 装机记录的文件名，放在可执行文件同目录（发行物唯一的"我装在哪"凭据）。
pub const RECORD_FILE: &str = "ring6.product.json";
/// 装机记录里那个键。
pub const RECORD_KEY: &str = "vault";

/// 路径是谁给的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// 命令行 `--vault`。
    Flag,
    /// 环境变量（名字记在 [`Decision::env_name`] 里，句子要说它）。
    Env,
    /// 装机记录（可执行文件旁边那份 `ring6.product.json`）。
    Record,
    /// 开发默认 —— 相对当前工作目录。
    DevDefault,
}

impl Source {
    /// 屏幕上那个短标签。不许在这里出现"这台机器"——来源只到"这一份读数"为止。
    pub fn label(self) -> &'static str {
        match self {
            Source::Flag => "旗标",
            Source::Env => "环境变量",
            Source::Record => "装机记录",
            Source::DevDefault => "开发默认",
        }
    }
}

/// 一次决议的结果：路径 + 它是谁给的。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub path: String,
    pub source: Source,
    /// `source == Env` 时是实际读到的那个变量名，其余来源为 `None`。
    pub env_name: Option<String>,
}

impl Decision {
    /// 路径是不是绝对到"换个目录也一样"。Windows 上认三种形态：`C:\`、`\\server\share`、`/`。
    pub fn is_absolute(&self) -> bool {
        is_absolute(&self.path)
    }

    /// 一句话：这一份状态从哪来。相对默认必须自带那句警告 —— 它是这一整条缺陷的现场证据。
    pub fn provenance(&self) -> String {
        match self.source {
            Source::DevDefault => format!(
                "{}（来源：开发默认，相对当前工作目录 ⇒ 换一个目录打开就是另一份状态）",
                self.path
            ),
            Source::Env => format!(
                "{}（来源：环境变量 {}）",
                self.path,
                self.env_name.as_deref().unwrap_or(ENV_VAR)
            ),
            Source::Record => format!("{}（来源：装机记录 {RECORD_FILE}）", self.path),
            Source::Flag => format!("{}（来源：旗标 --vault）", self.path),
        }
    }

    /// 装机之前先问一句：这条路径换目录后还指同一处吗。开发默认之外的人都该答"是"。
    pub fn same_everywhere(&self) -> bool {
        self.source != Source::DevDefault && self.is_absolute()
    }
}

/// 决议失败的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// 给了 `--vault` 但是空的。
    EmptyFlag,
    /// 环境变量存在但是空的（或全空白）。
    EmptyEnv,
    /// 装机记录读得出来却解析不成有用的一句（坏 JSON / 缺键 / 空值）。
    BadRecord(String),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LayoutError::EmptyFlag => write!(
                f,
                "--vault 给了一个空值 ⇒ 不许当成\"没给\"。空路径会被当成相对路径，\
                 症状是账记在了谁都没准备找的地方"
            ),
            LayoutError::EmptyEnv => write!(f, "环境变量给了一个空值 ⇒ 同上，不许静默落回默认"),
            LayoutError::BadRecord(why) => write!(f, "装机记录 {RECORD_FILE} 不能用：{why}"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// 决议的输入。做成结构体是为了让"哪个变量名给的"这件事必须被调用方说清楚，
/// 否则屏幕上那句"来源：环境变量"就不知道指的是 `R6_VAULT` 还是 `R6_UI_VAULT`。
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    /// 命令行 `--vault` 的值（没给就 `None`）。
    pub flag: Option<&'a str>,
    /// 环境变量的值（没设就 `None`）。
    pub env: Option<&'a str>,
    /// 那个环境变量的名字；`env` 为 `None` 时忽略。
    pub env_name: &'a str,
    /// 装机记录的**文本**（读不到就 `None`；读到了却不合法会报错，不会当没读到）。
    pub record: Option<&'a str>,
}

/// 纯决议：旗标 > 环境变量 > 装机记录 > 开发默认。
pub fn resolve(i: Inputs) -> Result<Decision, LayoutError> {
    if let Some(v) = i.flag {
        if v.trim().is_empty() {
            return Err(LayoutError::EmptyFlag);
        }
        return Ok(Decision {
            path: v.to_string(),
            source: Source::Flag,
            env_name: None,
        });
    }
    if let Some(v) = i.env {
        if v.trim().is_empty() {
            return Err(LayoutError::EmptyEnv);
        }
        return Ok(Decision {
            path: v.to_string(),
            source: Source::Env,
            env_name: Some(i.env_name.to_string()),
        });
    }
    if let Some(text) = i.record {
        let v = record_vault(text)?;
        return Ok(Decision {
            path: v,
            source: Source::Record,
            env_name: None,
        });
    }
    Ok(Decision {
        path: DEV_DEFAULT.to_string(),
        source: Source::DevDefault,
        env_name: None,
    })
}

/// 从装机记录文本里取那个键。**不猜**：坏 JSON、缺键、空值、非字符串一律报错，
/// 因为"装机记录在、却读成默认路径"比读不到更坏 —— 它会把状态写到没人找的地方。
pub fn record_vault(text: &str) -> Result<String, LayoutError> {
    let v: crate::json::JsonValue = crate::json::parse(text)
        .map_err(|e| LayoutError::BadRecord(format!("不是合法 JSON：{e}")))?;
    if !matches!(v, crate::json::JsonValue::Object(_)) {
        return Err(LayoutError::BadRecord(format!(
            "顶层不是对象（是 {}）",
            kind(&v)
        )));
    }
    let raw = match v.get(RECORD_KEY) {
        None => return Err(LayoutError::BadRecord(format!("缺 {RECORD_KEY} 键"))),
        Some(j) => j,
    };
    let s = match raw {
        crate::json::JsonValue::Str(s) => s.clone(),
        other => {
            return Err(LayoutError::BadRecord(format!(
                "{RECORD_KEY} 不是字符串（是 {}）⇒ 不猜",
                kind(other)
            )))
        }
    };
    if s.trim().is_empty() {
        return Err(LayoutError::BadRecord(format!("{RECORD_KEY} 是空串")));
    }
    Ok(s)
}

/// 报错里要说"是哪种东西"，而 `Debug` 会把整棵值树打出来（一份好记录可能带几十个字节，
/// 一句"顶层不是对象（是 Array [Object …]）"没人读得完）。
fn kind(v: &crate::json::JsonValue) -> &'static str {
    use crate::json::JsonValue as J;
    match v {
        J::Null => "null",
        J::Bool(_) => "布尔",
        J::Int(_) => "整数",
        J::Real(_) => "小数",
        J::Str(_) => "字符串",
        J::Array(_) => "数组",
        J::Object(_) => "对象",
    }
}

/// 可执行文件所在目录；问不到就 `None`（这一条不报错：没有装机记录就走下一层）。
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// 读可执行文件旁边那份装机记录的文本；不存在/读不出 ⇒ `None`（**不**报错）。
/// 存在但读不成 UTF-8 ⇒ 报错：一份损坏的凭据不能被当成"没装过"。
pub fn read_record_text() -> Result<Option<String>, LayoutError> {
    let dir = match exe_dir() {
        Some(d) => d,
        None => return Ok(None),
    };
    let p: PathBuf = [dir.as_path(), Path::new(RECORD_FILE)].iter().collect();
    let bytes = match std::fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(LayoutError::BadRecord(format!("读 {p:?} 失败：{e}"))),
    };
    match String::from_utf8(bytes) {
        Ok(t) => Ok(Some(t)),
        Err(_) => Err(LayoutError::BadRecord(format!(
            "{p:?} 不是 UTF-8 ⇒ 不猜它写的是哪条路径"
        ))),
    }
}

/// 便捷入口：旗标之外自己去问环境变量与装机记录。CLI 与面板都走这一条，规则只有一份。
pub fn decide(flag: Option<&str>) -> Result<Decision, LayoutError> {
    decide_named(flag, ENV_VAR)
}

/// 同 [`decide`]，但指定用哪个环境变量名（面板沿用它的历史名字 `R6_UI_VAULT`）。
pub fn decide_named(flag: Option<&str>, env_name: &str) -> Result<Decision, LayoutError> {
    let env = std::env::var(env_name).ok();
    let record = read_record_text()?;
    resolve(Inputs {
        flag,
        env: env.as_deref(),
        env_name,
        record: record.as_deref(),
    })
}

/// Windows 上"换个目录也一样"的三种写法。只认前缀，不做存在性检查（那是调用方的事）。
/// 注意 `c:` 单独出现是**驱动器相对**（`c:foo` 就落在当前目录），不能算绝对 ⇒ 第三字符必须是分隔符。
pub fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        return true;
    }
    p.starts_with(r"\\") || p.starts_with('\\') || p.starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(flag: Option<&str>, env: Option<&str>, record: Option<&str>) -> Decision {
        resolve(Inputs {
            flag,
            env,
            env_name: ENV_VAR,
            record,
        })
        .unwrap()
    }

    #[test]
    fn flag_beats_env_and_record_and_default() {
        let got = d(
            Some(r"D:\given"),
            Some(r"C:\from-env"),
            Some(r#"{"vault":"C:\\from-record"}"#),
        );
        assert_eq!(got.path, r"D:\given");
        assert_eq!(got.source, Source::Flag);
    }

    #[test]
    fn env_beats_record_and_default() {
        let got = d(
            None,
            Some(r"C:\from-env"),
            Some(r#"{"vault":"C:\\from-record"}"#),
        );
        assert_eq!(got.path, r"C:\from-env");
        assert_eq!(got.source, Source::Env);
        // 句子要说**实际用的那个变量名**，而不是别的层用的名字。
        assert!(got.provenance().contains(ENV_VAR), "{}", got.provenance());
    }

    #[test]
    fn record_beats_default() {
        let got = d(
            None,
            None,
            Some(r#"{"vault":"D:\\Ring6Data\\vault","version":"1"}"#),
        );
        assert_eq!(got.path, r"D:\Ring6Data\vault");
        assert_eq!(got.source, Source::Record);
        assert!(got.provenance().contains(RECORD_FILE));
    }

    /// 这一条是整个模块存在的理由：默认值是相对当前工作目录的，而屏幕上那句
    /// 「这台机器还没承认过任何一组内容」就是从这个默认里读出来的。
    #[test]
    fn the_dev_default_announces_that_it_is_relative() {
        let got = d(None, None, None);
        assert_eq!(got.path, DEV_DEFAULT);
        assert_eq!(got.source, Source::DevDefault);
        let p = got.provenance();
        assert!(p.contains("相对当前工作目录"), "{p}");
        assert!(!p.contains("这台机器"), "来源只到这一份读数为止：{p}");
        assert!(!got.same_everywhere(), "开发默认换目录就不是同一处");
    }

    /// 空的旗标不能被当成"没给"：那会把账记到没人准备找的地方。
    #[test]
    fn an_empty_flag_is_an_error_not_an_absence() {
        for bad in ["", "   "] {
            let e = resolve(Inputs {
                flag: Some(bad),
                env: None,
                env_name: ENV_VAR,
                record: None,
            });
            assert_eq!(e.err(), Some(LayoutError::EmptyFlag), "旗标 {bad:?}");
        }
        let e = resolve(Inputs {
            flag: None,
            env: Some(""),
            env_name: ENV_VAR,
            record: None,
        });
        assert_eq!(e.err(), Some(LayoutError::EmptyEnv));
    }

    #[test]
    fn absolute_shapes_on_windows() {
        assert!(is_absolute(r"C:\Windows"));
        assert!(is_absolute(r"D:\Ring6Data\vault"));
        assert!(is_absolute(r"\\nas\share\vault"));
        assert!(is_absolute("/volumes/x"));
        assert!(!is_absolute(r".scratch\vault"));
        assert!(!is_absolute(r"vault"));
        assert!(!is_absolute(r"..\vault"));
        // 一个字母加冒号但没有分隔符的情形**不算**绝对：`c:` 与 `c:foo` 都是驱动器相对，
        // 换目录就换地方 —— 正是这一格要盯的那个形状。
        assert!(!is_absolute("c:"));
        assert!(!is_absolute(r"c:vault"));
        assert!(is_absolute(r"c:\vault"));
    }

    #[test]
    fn a_broken_install_record_is_refused_not_ignored() {
        // 坏 JSON
        let e = record_vault("{不是 JSON").unwrap_err();
        assert!(matches!(e, LayoutError::BadRecord(_)), "{e}");
        // 缺键 / 空值 / 非字符串：三种"读不到有用的一句"都要报错，而不是落回默认
        assert!(matches!(
            record_vault(r#"{"version":"1"}"#).unwrap_err(),
            LayoutError::BadRecord(_)
        ));
        assert!(matches!(
            record_vault(r#"{"vault":"  "}"#).unwrap_err(),
            LayoutError::BadRecord(_)
        ));
        assert!(matches!(
            record_vault(r#"{"vault":7}"#).unwrap_err(),
            LayoutError::BadRecord(_)
        ));
        // 走一遍决议：坏记录**不会**安静地变成开发默认
        let e = resolve(Inputs {
            flag: None,
            env: None,
            env_name: ENV_VAR,
            record: Some("[]"),
        })
        .expect_err("坏记录不许落回默认");
        assert!(matches!(e, LayoutError::BadRecord(_)), "{e}");
    }

    /// 四个来源的标签都要出现在句子里，且没有一个把自己说成"这台机器"。
    #[test]
    fn every_source_names_itself_and_none_claims_the_machine() {
        for (flag, env, record) in [
            (Some(r"D:\a"), None, None),
            (None, Some(r"D:\b"), None),
            (None, None, Some(r#"{"vault":"D:\\c"}"#)),
            (None, None, None),
        ] {
            let got = d(flag, env, record);
            let p = got.provenance();
            assert!(p.contains(got.source.label()), "{} 没说自己是谁给的", p);
            assert!(!p.contains("这台机器"), "{p}");
        }
    }

    #[test]
    fn an_absolute_flag_path_is_the_same_state_everywhere() {
        let got = d(Some(r"D:\Ring6Data\vault"), None, None);
        assert!(got.is_absolute());
        assert!(got.same_everywhere());
    }

    /// 面板沿用的历史变量名要能在句子里被点名（否则"来源：环境变量"不知道指谁）。
    #[test]
    fn the_env_name_in_the_sentence_is_the_one_actually_read() {
        let got = resolve(Inputs {
            flag: None,
            env: Some(r"E:\ui-vault"),
            env_name: UI_ENV_VAR,
            record: None,
        })
        .unwrap();
        assert_eq!(got.env_name.as_deref(), Some(UI_ENV_VAR));
        assert!(
            got.provenance().contains(UI_ENV_VAR),
            "{}",
            got.provenance()
        );
        assert!(
            !got.provenance().contains(ENV_VAR),
            "说的是实际用的那个名字"
        );
    }
}
