//! sink 目录：把"调用了谁"收成"对主机做了什么"。
//!
//! **这里只归类，不定罪。** `File::Delete` 出现在 `.part` 收尾里是正常行为，
//! 出现在 `System32` 上才是破坏 —— 参数要 L5 解释器（v2）才看得见。
//! 所以 v1 的产物是"调用事实"，判决仍归 fuse；把 sink 计数直接当分数是下一轮最容易犯的错。

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SinkKind {
    ProcessStart,
    RegistryWrite,
    RegistryRead,
    ServiceCreate,
    ScheduledTask,
    FileWrite,
    FileDelete,
    FileMove,
    NetClient,
    AssemblyLoad,
    ReflectionInvoke,
    PInvoke,
    Base64,
    Crypto,
    Clipboard,
    ScreenCapture,
}

impl SinkKind {
    /// 稳定标签：进 JSON / 日志用，改它等于改协议。
    pub const fn label(self) -> &'static str {
        match self {
            SinkKind::ProcessStart => "ProcessStart",
            SinkKind::RegistryWrite => "RegistryWrite",
            SinkKind::RegistryRead => "RegistryRead",
            SinkKind::ServiceCreate => "ServiceCreate",
            SinkKind::ScheduledTask => "ScheduledTask",
            SinkKind::FileWrite => "FileWrite",
            SinkKind::FileDelete => "FileDelete",
            SinkKind::FileMove => "FileMove",
            SinkKind::NetClient => "NetClient",
            SinkKind::AssemblyLoad => "AssemblyLoad",
            SinkKind::ReflectionInvoke => "ReflectionInvoke",
            SinkKind::PInvoke => "PInvoke",
            SinkKind::Base64 => "Base64",
            SinkKind::Crypto => "Crypto",
            SinkKind::Clipboard => "Clipboard",
            SinkKind::ScreenCapture => "ScreenCapture",
        }
    }

    /// 是否属于"对主机有副作用"的一类（读注册表、加密算法本身不算）。
    pub const fn is_host_effect(self) -> bool {
        matches!(
            self,
            SinkKind::ProcessStart
                | SinkKind::RegistryWrite
                | SinkKind::ServiceCreate
                | SinkKind::ScheduledTask
                | SinkKind::FileWrite
                | SinkKind::FileDelete
                | SinkKind::FileMove
                | SinkKind::AssemblyLoad
                | SinkKind::ReflectionInvoke
                | SinkKind::Clipboard
                | SinkKind::ScreenCapture
        )
    }
}

impl fmt::Display for SinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 归类一条已解析的调用目标（`[Asm]Namespace.Type::Method`）。
pub fn classify(target: &str) -> Option<SinkKind> {
    let (ty, meth) = target.rsplit_once("::")?;
    let ty = strip_assembly(ty);

    if ty == "System.Diagnostics.Process" && meth == "Start" {
        return Some(SinkKind::ProcessStart);
    }
    if ty == "Microsoft.Win32.RegistryKey" {
        if matches!(
            meth,
            "SetValue"
                | "CreateSubKey"
                | "DeleteSubKey"
                | "DeleteSubKeyTree"
                | "DeleteValue"
                | "SetValueKind"
        ) {
            return Some(SinkKind::RegistryWrite);
        }
        if matches!(
            meth,
            "GetValue" | "GetValueKind" | "OpenSubKey" | "OpenBaseKey"
        ) {
            return Some(SinkKind::RegistryRead);
        }
    }
    if ty == "Microsoft.Win32.Registry" && meth == "SetValue" {
        return Some(SinkKind::RegistryWrite);
    }
    if ty == "System.IO.File" {
        if matches!(meth, "Delete") {
            return Some(SinkKind::FileDelete);
        }
        if matches!(meth, "Move" | "Replace") {
            return Some(SinkKind::FileMove);
        }
        if meth.starts_with("Write")
            || meth.starts_with("Append")
            || matches!(meth, "Create" | "CreateText" | "Copy")
        {
            return Some(SinkKind::FileWrite);
        }
    }
    if ty == "System.IO.Directory" {
        if meth == "Delete" {
            return Some(SinkKind::FileDelete);
        }
        if meth == "Move" {
            return Some(SinkKind::FileMove);
        }
        if matches!(meth, "CreateDirectory" | "CreateTempSubdirectory") {
            return Some(SinkKind::FileWrite);
        }
    }
    if ty == "System.IO.StreamWriter" && meth == ".ctor" {
        return Some(SinkKind::FileWrite);
    }
    if is_net_type(ty) && is_net_call(meth) {
        return Some(SinkKind::NetClient);
    }
    if ty == "System.Reflection.Assembly"
        && matches!(
            meth,
            "Load" | "LoadFrom" | "LoadFile" | "LoadWithPartialName" | "UnsafeLoadFrom"
        )
    {
        return Some(SinkKind::AssemblyLoad);
    }
    if ty == "System.AppDomain" && meth == "Load" {
        return Some(SinkKind::AssemblyLoad);
    }
    if ty == "System.Activator" && matches!(meth, "CreateInstance" | "CreateInstanceFrom") {
        return Some(SinkKind::AssemblyLoad);
    }
    if matches!(
        ty,
        "System.Reflection.MethodInfo" | "System.Reflection.MethodBase"
    ) && meth == "Invoke"
    {
        return Some(SinkKind::ReflectionInvoke);
    }
    if ty == "System.Type" && meth == "InvokeMember" {
        return Some(SinkKind::ReflectionInvoke);
    }
    if ty == "System.Convert" && matches!(meth, "FromBase64String" | "ToBase64String") {
        return Some(SinkKind::Base64);
    }
    if ty.starts_with("System.Security.Cryptography.") {
        return Some(SinkKind::Crypto);
    }
    if ty == "System.Windows.Forms.Clipboard" && meth.starts_with("Set") {
        return Some(SinkKind::Clipboard);
    }
    if ty == "System.Drawing.Graphics" && meth == "CopyFromScreen" {
        return Some(SinkKind::ScreenCapture);
    }
    // VB.NET 专有面：`My.Computer.*` 与 `Interaction.Shell` 是 VB 恶意件的常用写法，
    // 它们不经过 `System.IO` / `Process`，只看 .NET 通用目录会整类漏掉。
    if ty == "Microsoft.VisualBasic.Interaction" && meth == "Shell" {
        return Some(SinkKind::ProcessStart);
    }
    if matches!(
        ty,
        "Microsoft.VisualBasic.FileIO.FileSystem"
            | "Microsoft.VisualBasic.MyServices.FileSystemProxy"
    ) {
        if matches!(
            meth,
            "DeleteFile" | "DeleteDirectory" | "DeleteFileIfExists" | "DeleteDirectoryIfExists"
        ) {
            return Some(SinkKind::FileDelete);
        }
        if matches!(
            meth,
            "MoveFile" | "MoveDirectory" | "RenameFile" | "RenameDirectory"
        ) {
            return Some(SinkKind::FileMove);
        }
        if meth.starts_with("Write")
            || meth.starts_with("Copy")
            || meth.starts_with("Create")
            || meth == "MoveToRecycleBin"
        {
            return Some(SinkKind::FileWrite);
        }
    }
    if ty == "Microsoft.VisualBasic.MyServices.RegistryProxy" {
        if meth.starts_with("Set") || meth.starts_with("Delete") || meth.starts_with("Create") {
            return Some(SinkKind::RegistryWrite);
        }
        if meth.starts_with("Get") || meth.starts_with("Open") {
            return Some(SinkKind::RegistryRead);
        }
    }
    if ty == "Microsoft.VisualBasic.MyServices.NetworkProxy"
        && matches!(meth, "DownloadFile" | "UploadFile")
    {
        return Some(SinkKind::NetClient);
    }
    if ty == "System.ServiceProcess.ServiceInstaller" {
        return Some(SinkKind::ServiceCreate);
    }
    if ty.starts_with("Microsoft.Win32.TaskScheduler.") {
        return Some(SinkKind::ScheduledTask);
    }
    None
}

fn strip_assembly(ty: &str) -> &str {
    match ty.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(_, tail)| tail),
        None => ty,
    }
}

/// 只认"发起网络请求"的类型。`System.Net.WebUtility` 这类工具类不算。
fn is_net_type(ty: &str) -> bool {
    matches!(
        ty,
        "System.Net.Http.HttpClient"
            | "System.Net.Http.HttpMessageInvoker"
            | "System.Net.WebClient"
            | "System.Net.WebRequest"
            | "System.Net.HttpWebRequest"
            | "System.Net.Sockets.Socket"
            | "System.Net.Sockets.TcpClient"
            | "System.Net.Sockets.UdpClient"
            | "System.Net.Dns"
    )
}

/// 只认真正发请求的方法。属性访问器（`set_UserAgent` / `get_DefaultRequestHeaders`）
/// 也是 `System.Net.Http` 的调用，但它们不发包 —— 把它们算成 NetClient 会让"网络行为"
/// 从 1 次变成 25 次，正好是那种"看起来很有证据"的假信号。
fn is_net_call(meth: &str) -> bool {
    matches!(
        meth,
        "Send"
            | "SendAsync"
            | "GetAsync"
            | "PostAsync"
            | "PutAsync"
            | "DeleteAsync"
            | "PatchAsync"
            | "GetStringAsync"
            | "GetByteArrayAsync"
            | "GetStreamAsync"
            | "DownloadString"
            | "DownloadStringAsync"
            | "DownloadData"
            | "DownloadDataAsync"
            | "DownloadFile"
            | "DownloadFileAsync"
            | "UploadString"
            | "UploadData"
            | "UploadFile"
            | "UploadValues"
            | "OpenRead"
            | "OpenWrite"
            | "Create"
            | "GetResponse"
            | "GetResponseAsync"
            | "BeginGetResponse"
            | "Connect"
            | "ConnectAsync"
            | "BeginConnect"
            | "Receive"
            | "ReceiveAsync"
            | "GetStream"
            | "GetHostAddresses"
            | "GetHostAddressesAsync"
            | "GetHostEntry"
            | "GetHostEntryAsync"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_start_only_counts_start() {
        assert_eq!(
            classify("[System]System.Diagnostics.Process::Start"),
            Some(SinkKind::ProcessStart)
        );
        assert_eq!(
            classify("[System]System.Diagnostics.Process::GetCurrentProcess"),
            None
        );
    }

    #[test]
    fn registry_write_and_read_are_split() {
        assert_eq!(
            classify("[mscorlib]Microsoft.Win32.RegistryKey::SetValue"),
            Some(SinkKind::RegistryWrite)
        );
        assert_eq!(
            classify("[mscorlib]Microsoft.Win32.RegistryKey::GetValue"),
            Some(SinkKind::RegistryRead)
        );
    }

    #[test]
    fn file_delete_is_not_file_write() {
        assert_eq!(
            classify("[mscorlib]System.IO.File::Delete"),
            Some(SinkKind::FileDelete)
        );
        assert_eq!(
            classify("[mscorlib]System.IO.File::WriteAllText"),
            Some(SinkKind::FileWrite)
        );
        assert_eq!(
            classify("[mscorlib]System.IO.File::Move"),
            Some(SinkKind::FileMove)
        );
    }

    #[test]
    fn vb_my_namespace_is_covered() {
        // VB 的 `Interaction.Shell` / `My.Computer.FileSystem` 不走 System.*，
        // 漏掉它们等于整类 VB 恶意件的"主机副作用"为 0。
        assert_eq!(
            classify("[Microsoft.VisualBasic]Microsoft.VisualBasic.Interaction::Shell"),
            Some(SinkKind::ProcessStart)
        );
        assert_eq!(
            classify(
                "[Microsoft.VisualBasic]Microsoft.VisualBasic.MyServices.FileSystemProxy::DeleteFile"
            ),
            Some(SinkKind::FileDelete)
        );
        assert_eq!(
            classify(
                "[Microsoft.VisualBasic]Microsoft.VisualBasic.FileIO.FileSystem::WriteAllText"
            ),
            Some(SinkKind::FileWrite)
        );
        assert_eq!(
            classify(
                "[Microsoft.VisualBasic]Microsoft.VisualBasic.MyServices.RegistryProxy::SetValue"
            ),
            Some(SinkKind::RegistryWrite)
        );
        assert_eq!(
            classify("[Microsoft.VisualBasic]Microsoft.VisualBasic.Interaction::MsgBox"),
            None
        );
    }

    #[test]
    fn net_utility_is_not_net_client() {
        assert_eq!(classify("[System]System.Net.WebUtility::HtmlEncode"), None);
        assert_eq!(
            classify("[System.Net.Http]System.Net.Http.HttpClient::GetAsync"),
            Some(SinkKind::NetClient)
        );
        assert_eq!(
            classify("[System.Net.Http]System.Net.Http.HttpClient::.ctor"),
            None
        );
    }
}
