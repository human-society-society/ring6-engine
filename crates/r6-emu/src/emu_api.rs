// 闭合 API 模拟集。被 `include!` 进 `emu` 模块。
//
// # 集合是**闭合**的，不是"尽力而为"
//
// 名单里每一个都写了参数个数与调用约定（stdcall 的 calle 清栈：不照做的话 ESP 会一路漂，
// 后面的 `ret` 就返回到错误的地址 —— 那同样是编轨迹，而且比停在第一条更隐蔽）。
// 名单之外的：停在 `Stop::Api { why: "not-in-closed-set" }` 并把名字记下来。
//
// # 三条策略性拒绝
//
// - **不加载别的模块**（LoadLibrary）：我们没有第二个模块的内容，返回假基址等于替样本决定；
// - **不写别的进程**（WriteProcessMemory 到非自身）：这是注入语义，仿真里执行它没有意义，
//   而且"它试图写别的进程"应该作为 C 环/R 环的事实上报，不是被我们模拟成功；
// - **不读别的文件**（ReadFile 只服务"样本自己这份文件"）：§7.7.4 允许自读脱壳（很多壳靠重读
//   自身取载荷），但任何其它路径都要求真实文件系统 —— 停下并记 `Trigger::IoRefused`。
//
// 这三条都进 §19 的开放项：它们的正确归宿是 L5（真执行 + 观测），不是在这一层假装会。

/// 一个被模拟的 API：`(参数个数, 是否 cdecl)`。`cdecl` 意味着调用方清栈，我们不碰 ESP。
#[derive(Debug, Clone, Copy)]
struct ApiSig {
    argc: usize,
    cdecl: bool,
}

/// Toolhelp 枚举的唯一合成快照句柄。不是真实 HANDLE，也没有内核对象。
const TOOLHELP_SNAPSHOT_HANDLE: u64 = 0x0000_2400;

/// 固定 synthetic 进程表：顺序与 PID 都是常量，无墙钟、无随机（F8）。
/// 包含三条杀软进程身份，供"枚举身份 + 终止同 PID"做动态归因；
/// 不读取真实进程名单，也不假设样本一定检查了 szExeFile 字段。
static SYNTH_PROCESSES: &[(u32, &str)] = &[
    (4, "System"),
    (412, "svchost.exe"),
    (1288, "explorer.exe"),
    (2004, "MsMpEng.exe"),
    (2336, "avp.exe"),
    (2712, "avguard.exe"),
    (3104, "bdagent.exe"),
];

impl Session<'_> {
    /// stdcall 约定：参数在返回地址之上。x64 前四个在 RCX/RDX/R8/R9。
    fn arg(&self, i: usize) -> Result<u64, Stop> {
        if self.mode.x64() {
            let regs = [RCX, RDX, 8, 9];
            if i < 4 {
                return Ok(self.gpr(regs[i], Width::W64));
            }
            let w = Width::W64;
            // 第 5 个及以后的参数在调用者栈帧里，位于它执行 call 之前的 [rsp+0x20]、
            // [rsp+0x28]……；call 压入返回地址后，在被调方视角就是 [rsp+0x28]、[rsp+0x30]……
            // （mingw 编译的样本用函数入口的 4 次 push 充当 32 字节 shadow space，
            //  再 sub rsp 分配局部帧，实参就放在局部帧里，见 stage_memcrypt 的 Crypt* 调用）。
            // 原来按 (i-4+2)*8 读，正好错开一个槽：把 shadow space 的第二格当成第 5 参数。
            let off = (i - 4) as u64 * 8 + 0x28;
            let sp = self.gpr(RSP, w);
            return self
                .mem
                .read_u64(sp + off)
                .map_err(|f| Stop::Memory { at: sp + off, fault: f });
        }
        let w = Width::W32;
        let sp = self.gpr(RSP, w);
        let at = sp + 4 + (i as u64) * 4;
        self.mem
            .read_u32(at)
            .map(u64::from)
            .map_err(|f| Stop::Memory { at, fault: f })
    }

    /// 把一个 u32 写回调用者给的输出指针（很多 API 的结果只在 out-param 里）。
    fn put_u32(&mut self, ptr: u64, v: u32) -> Result<(), Stop> {
        if ptr == 0 {
            return Ok(());
        }
        self.mem
            .write_u32(ptr, v, self.budget)
            .map_err(|f| Stop::Memory { at: ptr, fault: f })
    }

    fn put_bytes(&mut self, ptr: u64, b: &[u8]) -> Result<(), Stop> {
        if ptr == 0 {
            return Ok(());
        }
        self.mem
            .write(ptr, b, self.budget)
            .map_err(|f| Stop::Memory { at: ptr, fault: f })
    }

    /// API 返回：弹返回地址，按调用约定清栈，把结果放进 EAX/RAX。
    fn api_return(&mut self, v: u64, sig: ApiSig) -> Result<Flow, Stop> {
        let w = self.stack_width();
        let ret = match self.pop_val(w) {
            Ok(v) => v,
            Err(f) => return Err(Stop::Memory { at: self.rip, fault: f }),
        };
        // x64（Microsoft ABI）只有一种约定：调用方清栈，被调方绝不改 RSP。
        // 原来这里不分架构照 stdcall 加 argc*8，mingw 的每次 API 调用都漏 8~32 字节，
        // 几十步之后 ret 从错的槽位取返回地址，落到 0 上（伪装成"样本越界"）。
        if !sig.cdecl && !self.mode.x64() {
            let sp = self.gpr(RSP, w).wrapping_add((sig.argc as u64) * w.bytes() as u64);
            self.set_gpr(RSP, w, sp);
        }
        self.set_gpr(RAX, w, v);
        if ret == HALT_MARK {
            return Err(Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                at: ret,
            });
        }
        Ok(Flow::To(ret))
    }

    fn stop_api(&mut self, dll: &str, name: &str, why: &'static str) -> Stop {
        Stop::Api {
            at: self.rip,
            dll: dll.to_string(),
            name: name.to_string(),
            why,
        }
    }

    fn call_api(&mut self, dll: &str, name: &str) -> Result<Flow, Stop> {
        // VB6 的 PE 入口不在样本自己的本机指令里：`push offset Form_Load` 之后
        // `call [msvbvm60.dll!#100]`（ThunRTMain）把控制权交给运行库，真正的程序逻辑
        // 由运行库调度（p-code 或编译后的事件过程）。这与 .NET 的 `_CorExeMain` 同类：
        // **对象不在 L4 的观测面上**，不是"少模拟了一个 API"。
        // 量测里 18 件恶意样本卡在 `msvbvm60/50!#100` 的 `api_gap` 上，
        // 按那个口径去补 closed-set 只会把 18 件假缺口写进工单。
        // 限定在入口附近（<=64 步），免得把"运行中途碰了一下 VB 运行库"也误判。
        if self.steps <= 64
            && (dll.eq_ignore_ascii_case("msvbvm60.dll") || dll.eq_ignore_ascii_case("msvbvm50.dll"))
            && name.starts_with('#')
        {
            use r6_pe::machine;
            return Err(Stop::NotEmulable {
                machine: if self.mode.x64() { machine::AMD64 } else { machine::I386 },
                name: "VB6/MSVBVM runtime",
                why: "VB6 入口在运行库，样本逻辑不在本机指令里，需运行库专项层或 L5",
            });
        }
        let key = format!("{dll}!{name}");
        *self.api_calls.entry(key.clone()).or_insert(0) += 1;
        if self.api_calls.len() as u64 > self.budget.max_api_calls {
            return Err(Stop::Budget {
                kind: "api_calls",
                used: self.api_calls.len() as u64,
                limit: self.budget.max_api_calls,
                at: self.rip,
            });
        }
        self.trigger(Trigger::ApiCall {
            dll: dll.to_string(),
            name: name.to_string(),
        });
        let n: &str = name;
        // ---- 分配类：脱壳的必需品。保护位映射见 protect_from_win ----
        if matches!(
            n,
            "VirtualAlloc" | "VirtualAllocEx" | "HeapAlloc" | "LocalAlloc" | "GlobalAlloc"
        ) {
            if n == "VirtualAllocEx" {
                // 只对"当前进程句柄"放行：-1 与我们的合成句柄都算自身
                let h = self.arg(0)?;
                if h != 0xFFFF_FFFF && h != 0 && h != self.next_subject_handle() {
                    self.trigger(Trigger::IoRefused {
                        api: key.clone(),
                        at: self.rip,
                    });
                    return Err(self.stop_api(dll, n, "remote-write"));
                }
            }
            let size = match n {
                "VirtualAlloc" | "VirtualAllocEx" => self.arg(1)?,
                "HeapAlloc" => self.arg(2)?,
                _ => self.arg(1)?,
            };
            let protect = match n {
                "VirtualAlloc" => self.arg(3)?,
                "VirtualAllocEx" => self.arg(4)?,
                "LocalAlloc" | "GlobalAlloc" => self.arg(0)?,
                _ => 0x04,
            };
            let p = protect_from_win(protect);
            let va = self
                .mem
                .alloc(size.max(1), p, self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            // 清栈字数按**各自的原型**算：这四个名字参数个数不同，全写成 4 会让 ESP 每次调用漂
            // 1~2 个字，而后面的 `ret` 就从漂过的槽位取返回地址 —— 那正是"编轨迹"。
            let argc = match n {
                "VirtualAlloc" => 4,
                "VirtualAllocEx" => 5,
                "HeapAlloc" => 3,
                _ => 2, // LocalAlloc / GlobalAlloc：(flags, bytes)
            };
            return self.api_return(va, ApiSig { argc, cdecl: false });
        }
        if matches!(n, "GetProcessHeap" | "HeapCreate") {
            return self.api_return(0x00C0_0000, ApiSig { argc: if n == "HeapCreate" { 3 } else { 0 }, cdecl: false });
        }
        // ---- 释放类：答应"释放成功"，但不真的回收 ----
        // 回收会让后续分配复用地址，破坏确定性（同一件样本两次跑出不同布局）；
        // 而且真机上的释放本来就不保证地址立刻失效。样本释放后继续访问那块内存
        // 在真机上是 UAF（通常不崩），我们这里同样能读到旧内容 —— 行为一致。
        if n == "HeapFree" || n == "VirtualFree" {
            let argc = if n == "HeapFree" { 3 } else { 3 };
            // 释放类只有 HeapFree(hHeap, dwFlags, lpMem) 与
            // VirtualFree(lpAddress, dwSize, dwFreeType) 两种三元组。
            let _ = self.arg(0)?;
            let _ = self.arg(1)?;
            let _ = self.arg(2)?;
            return self.api_return(1, ApiSig { argc, cdecl: false });
        }
        if n == "HeapReAlloc" {
            // LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes)
            let ptr = self.arg(2)?;
            let size = self.arg(3)?;
            let old = self
                .mem
                .region_at(ptr)
                .map(|r| r.len())
                .unwrap_or(0);
            let va = self
                .mem
                .alloc(size.max(1), Protect(READ | WRITE), self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            // 只有 HEAP_REALLOC_IN_PLACE_EXISTS 才保持地址；我们一律搬新块并拷旧内容。
            // 拷多少按**旧块实际长度**，不是按新 size —— 读越界会把我们的池布局写进产物。
            let n_copy = old.min(size);
            if ptr != 0 && n_copy > 0 {
                let src = self
                    .mem
                    .read_n(ptr, n_copy as usize)
                    .map_err(|f| Stop::Memory { at: ptr, fault: f })?;
                self.put_bytes(va, &src)?;
            }
            return self.api_return(va, ApiSig { argc: 4, cdecl: false });
        }
        // CRT 的 FILE* 取用：返回一块可写池内存当 FILE 对象。样本只把它当不透明句柄传下去，
        // 内容不被解释；给真实可写地址比给 0 更接近真机（NULL 会让后续分支走进错误路径）。
        if n == "__acrt_iob_func" {
            let _idx = self.arg(0)?;
            let va = self
                .mem
                .alloc(0x40, Protect(READ | WRITE), self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            return self.api_return(va, ApiSig { argc: 1, cdecl: true });
        }
        // ---- 保护位改动：这一条同时是 dump 触发条件的来源 ----
        if matches!(n, "VirtualProtect" | "VirtualProtectEx") {
            let (a_addr, a_size, a_new, a_old) = if n == "VirtualProtect" {
                (0, 1, 2, 3)
            } else {
                (1, 2, 3, 4)
            };
            let argc = if n == "VirtualProtect" { 4 } else { 5 };
            let addr = self.arg(a_addr)?;
            let size = self.arg(a_size)?.max(1);
            let to = protect_from_win(self.arg(a_new)?);
            // 先看 out-param 有效与否：Windows 在 lpflOldProtect 无效时返回 FALSE 并且**不动保护**，
            // 进程继续跑。让整场仿真停在这条访存上，等于把"样本传了个垃圾指针"记成"我们不会模拟
            // VirtualProtect"，而且会把此前已经解出来的字节和它们的 dump 一起丢掉。
            // 只有这一条走"失败而非停止"：ReadFile/GetModuleFileName 的缓冲区无效在真机上是访问违例，
            // 那是样本自己的崩溃，不是可以温和返回 FALSE 的参数校验。
            let old_ptr = self.arg(a_old)?;
            // NULL 也算无效：真机上 lpflOldProtect 为空同样返回 FALSE，这里不替样本"顺手补一个"。
            if !self.mem.writable(old_ptr, self.stack_width().bytes() as u64) {
                self.trigger(Trigger::ApiFailed {
                    api: key.clone(),
                    at: self.rip,
                    why: "bad-out-pointer",
                });
                return self.api_return(0, ApiSig { argc, cdecl: false });
            }
            let old = self.mem.protect_of(addr);
            // 顺序照 Windows：**先**把旧保护交给调用方，**再**改保护。反过来做的话，
            // lpflOldProtect 落在被改成 RX 的那块内存里（脱壳壳真的这么写）就会在改完保护后
            // 撞一次写权限 —— 整场仿真停在一条访存上，而真机上这次调用是成功的、dump 也就没了。
            if let Some(o) = old {
                self.put_u32(old_ptr, win_from_protect(o))?;
            }
            let applied = self
                .mem
                .set_protect(addr, size, to)
                .map_err(|f| Stop::Memory { at: addr, fault: f })?;
            if let Some(o) = applied {
                if Protect::upgrades_exec(o, to) {
                    self.trigger(Trigger::ProtectUpgraded { va: addr, from: o, to });
                }
            }
            return self.api_return(1, ApiSig { argc, cdecl: false });
        }
        // ---- 模块与名字 ----
        if matches!(n, "GetModuleHandleA" | "GetModuleHandleW" | "GetModuleHandleExA" | "GetModuleHandleExW")
        {
            let p = self.arg(if n.starts_with("GetModuleHandleEx") { 1 } else { 0 })?;
            if p == 0 {
                return self.api_return(self.image_base, ApiSig { argc: 1, cdecl: false });
            }
            let raw = if n.ends_with('W') {
                self.wide_str(p, 260).map_err(|f| Stop::Memory { at: p, fault: f })?
            } else {
                self.read_cstr(p, 260).map_err(|f| Stop::Memory { at: p, fault: f })?
            };
            let want = lower(&raw);
            let ly = self.mem.layout;
            if let Some(i) = SYNTH_MODULES
                .iter()
                .position(|m| *m == want || want.trim_end_matches(".dll") == m.trim_end_matches(".dll"))
            {
                return self.api_return(synth_module_base(&ly, i), ApiSig { argc: 1, cdecl: false });
            }
            // 样本要一个我们没给的模块：返回 NULL 是**真实行为**（模块不存在时确实返回 NULL），
            // 所以这里不是编轨迹 —— 但也必须让上层看得见，记成探针。
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::GlobalStateProbe,
                at: self.rip,
            });
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        if n == "GetProcAddress" {
            let hmod = self.arg(0)?;
            let p = self.arg(1)?;
            // Win32 规则（《Platform SDK》: lpProcName 的 HIWORD 为 0 表示序号）：
            // **p < 0x10000 才是序号**。原来写的 `(p as u32) >> 16 != 0` 恰好相反 ——
            // x86 上字符串指针 0x00402010 的 bits16-31 = 0x0040 非 0，于是每个动态解析
            // 都被当成序号、名字读成空串，停机原因报 `dll! (dynamic-resolve-unknown)`，
            // 完全看不出样本想解析什么。量测里 4 件样本卡在这里。
            let ordinal = p != 0 && p < 0x1_0000;
            let raw = if p == 0 || ordinal {
                Vec::new()
            } else {
                self.read_cstr(p, 256).map_err(|f| Stop::Memory { at: p, fault: f })?
            };
            let want = if ordinal {
                format!("#{}", p as u16)
            } else {
                ascii(&raw)
            };
            // (1) 导入表里已有的名字 → 返回**真实槽位**。这条路径不是动态解析，
            //     API hashing 的证据不该在这里产生（原来无条件查表，语义正好）。
            let hit = self
                .iat
                .iter()
                .find(|(_, (_, nm))| *nm == want)
                .map(|(va, _)| *va);
            if let Some(va) = hit {
                return self.api_return(va, ApiSig { argc: 2, cdecl: false });
            }
            if want.is_empty() {
                // 名字读不出来（p 指向的不是可打印串，或 p==0）：真机返回 NULL。
                // 这是样本自己给的入参，不是我们能力不足，所以不停机。
                return self.api_return(0, ApiSig { argc: 2, cdecl: false });
            }
            // (2) 导入表之外的名字 = 动态解析（API hashing 的形态）。**证据先记**：
            //     即使后面解析成功，这条 trigger 也不撤销 —— 它记录的是"样本没走
            //     静态导入表"这个事实，与解析成不成功无关。
            self.trigger(Trigger::DynamicResolve { name: want.clone() });
            // (3) 给一个稳定桩地址。真机上这些导出**是存在的**（量测里 16 件解析的是
            //     VirtualAlloc / SetDefaultDllDirectories / FlsAlloc / LdrEnumerateLoadedModules，
            //     全部是 kernel32 的真实导出），返回 NULL 等于替样本宣布"解析失败"。
            //
            //     模块名取自 hMod 反查；反查不到时用 "(unknown)" —— **不做 hMod 校验**：
            //     我们的 PEB 还没有 Ldr 链表，样本拿模块基址的路径本身不完整，
            //     此时拒绝会把"我们没实现 PEB 遍历"记成"样本传错参数"。
            //     分发只按函数名（见 `call_api` 的 `let n: &str = name`），模块名只进统计键。
            let modname = synth_module_name(&self.mem.layout, hmod).unwrap_or("(unknown)");
            let slot = self.stub_for(modname, &want)?;
            return self.api_return(slot, ApiSig { argc: 2, cdecl: false });
        }
        if matches!(n, "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExA" | "LoadLibraryExW") {
            return Err(self.stop_api(dll, n, "module-load"));
        }
        if matches!(n, "GetModuleFileNameA" | "GetModuleFileNameW") {
            let buf = self.arg(1)?;
            let out: Vec<u8> = if n.ends_with('W') {
                SYNTH_PATH.iter().flat_map(|b| [*b, 0]).collect()
            } else {
                SYNTH_PATH.to_vec()
            };
            self.put_bytes(buf, &out)?;
            return self.api_return(out.len() as u64, ApiSig { argc: 3, cdecl: false });
        }
        // ---- Toolhelp 进程枚举：给出 synthetic 身份表，不打开真实进程 ----
        // 这一步专门绕开"运行时短名 + 内联比较"两个 GAP：样本哪怕把名字 hash 掉、
        // 或手写循环比对，只要随后 OpenProcess(pid)+TerminateProcess(handle)，
        // 动态分诊就能用同一个 PID 对齐我们写出的身份。
        if n == "CreateToolhelp32Snapshot" {
            let (_flags, _pid) = (self.arg(0)?, self.arg(1)?);
            self.toolhelp_handle = TOOLHELP_SNAPSHOT_HANDLE;
            self.toolhelp_index = 0;
            return self.api_return(self.toolhelp_handle, ApiSig { argc: 2, cdecl: false });
        }
        if matches!(
            n,
            "Process32FirstW"
                | "Process32FirstA"
                | "Process32First"
                | "Process32NextW"
                | "Process32NextA"
                | "Process32Next"
        ) {
            let (h, out) = (self.arg(0)?, self.arg(1)?);
            if h != self.toolhelp_handle || out == 0 {
                // 真机上无效句柄/空指针返回 FALSE，不是仿真失败。
                return self.api_return(0, ApiSig { argc: 2, cdecl: false });
            }
            let first = n.contains("First");
            if first {
                self.toolhelp_index = 0;
            } else {
                self.toolhelp_index = self.toolhelp_index.saturating_add(1);
            }
            if self.toolhelp_index >= SYNTH_PROCESSES.len() {
                return self.api_return(0, ApiSig { argc: 2, cdecl: false });
            }
            // 无后缀名在 Windows 上由 UNICODE 宏决定；kernel32 只导出 A/W。
            // 这里保守选 A，并把来源记成 closed tag，不让拼写漂移影响分诊。
            let wide = n.ends_with('W');
            self.write_toolhelp_entry(out, self.toolhelp_index, wide)?;
            return self.api_return(1, ApiSig { argc: 2, cdecl: false });
        }
        // ---- 反沙箱探针类：给"正常机器"的答案，并记下它查了什么 ----
        if matches!(
            n,
            "IsDebuggerPresent" | "CheckRemoteDebuggerPresent" | "NtQueryInformationProcess"
        ) {
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::DebuggerProbe,
                at: self.rip,
            });
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        // ---- 时间探针 ----
        // 两类语义不能混：① 返回值型（GetTickCount / timeGetTime）结果就在 EAX；
        // ② 输出参数型（QueryPerformance*、GetSystemTime*、NtQuerySystemTime）在真机上返回
        //    BOOL/NTSTATUS，**结果只在 out-param 里** —— 只填 EAX 就是让样本读到全零的时间，
        //    那是"看着跑通了、其实日期是 1601 年"的假轨迹。
        // 两边都不读墙钟：值由**已执行步数**导出，单调、可重放（§7.9.1）。
        // "它来问过时间"由 AntiAnalysis{TimingProbe} 记账，不由返回值暗示。
        if matches!(n, "GetTickCount" | "GetTickCount64" | "timeGetTime" | "GetStartupTime") {
            let t = self.steps.wrapping_mul(3) + 0x1000;
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::TimingProbe,
                at: self.rip,
            });
            // 这几个都是无参调用：不清栈会让 ESP 一路漂
            return self.api_return(t, ApiSig { argc: 0, cdecl: false });
        }
        if matches!(
            n,
            "QueryPerformanceCounter" | "QueryPerformanceFrequency" | "NtQueryPerformanceCounter"
        ) {
            // 频率取 10 MHz（Windows 上 QPC 的实际分辨率就是这个量级），计数由步数导出
            let v = if n.ends_with("Frequency") {
                10_000_000
            } else {
                self.steps.wrapping_mul(10) + 0x1000
            };
            let argc = if n == "NtQueryPerformanceCounter" { 2 } else { 1 };
            for i in 0..argc {
                let ptr = self.arg(i)?;
                self.mem
                    .write_u64(ptr, v, self.budget)
                    .map_err(|f| Stop::Memory { at: ptr, fault: f })?;
            }
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::TimingProbe,
                at: self.rip,
            });
            // Nt* 返回 NTSTATUS（0=成功），Win32 返回 BOOL（非 0=成功）
            return self.api_return(
                if n.starts_with("Nt") { 0 } else { 1 },
                ApiSig { argc, cdecl: false },
            );
        }
        if matches!(
            n,
            "GetSystemTime" | "GetLocalTime" | "GetSystemTimeAsFileTime"
                | "GetSystemTimePreciseAsFileTime" | "NtQuerySystemTime"
        ) {
            let ptr = self.arg(0)?;
            let ft = synthetic_filetime(self.steps);
            let out: Vec<u8> = if n == "GetSystemTime" || n == "GetLocalTime" {
                systemtime_from_ft(ft).to_vec()
            } else {
                ft.to_le_bytes().to_vec()
            };
            self.mem
                .write(ptr, &out, self.budget)
                .map_err(|f| Stop::Memory { at: ptr, fault: f })?;
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::TimingProbe,
                at: self.rip,
            });
            // GetSystemTime/GetLocalTime 在真机上是 void：EAX 本来就是被调用方毁掉的寄存器，
            // 这里给 1 不代表"返回成功"，只是为了不把未定义的 EAX 当成样本能读到的事实。
            return self.api_return(
                if n.starts_with("Nt") { 0 } else { 1 },
                ApiSig { argc: 1, cdecl: false },
            );
        }
        // ---- 系统信息探针：结果同样只在 out-param 里 ----
        // 只 `return TRUE` 不填结构，等于让样本读到"版本 0、0 个 CPU、0 字节内存"的机器 ——
        // 真实系统不会给出这种结构，而样本的分支恰恰是按这些字段走的。
        // 布局对齐 SDK 的 `um/winnt.h` 与 `shared/ksamd64.inc`，取值是"一台干净的现代 PC"。
        if matches!(n, "GetVersionExA" | "GetVersionExW" | "RtlGetVersion") {
            let p = self.arg(0)?;
            // 前 4 字节是**调用方自己填的** dwOSVersionInfoSize；填 0 说明它没按规矩来，
            // 真机上这时 API 返回 FALSE（ERROR_OLD_WIN_VERSION），这里照做。
            let size = self
                .mem
                .read_u32(p)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            if size < 20 {
                self.trigger(Trigger::AntiAnalysis {
                    kind: AntiKind::SysInfoApi,
                    at: self.rip,
                });
                return self.api_return(0, ApiSig { argc: 1, cdecl: false });
            }
            for (i, v) in [10u32, 0, 26200, 2].iter().enumerate() {
                let at = p + 4 + (i as u64) * 4;
                self.mem
                    .write_u32(at, *v, self.budget)
                    .map_err(|f| Stop::Memory { at, fault: f })?;
            }
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if n == "GetSystemInfo" || n == "GetNativeSystemInfo" {
            let p = self.arg(0)?;
            // x86 的指针 4 字节、x64 是 8 字节，SYSTEMINFO 因此分别是 36 / 48 字节
            let pw: u64 = if self.mode.x64() { 8 } else { 4 };
            let fields: Vec<(u64, u64)> = {
                let mut off = 0u64;
                let mut push = |size: u64| {
                    let at = off;
                    off += size;
                    at
                };
                let arch = push(4); // union：wProcessorArchitecture(WORD) + 保留
                let page = push(4);
                let minaddr = push(pw);
                let maxaddr = push(pw);
                let mask = push(pw);
                let cpus = push(4);
                let _ptype = push(4);
                let gran = push(4);
                let level = push(2);
                let rev = push(2);
                vec![
                    (arch, if self.mode.x64() { 9 } else { 0 }), // PROCESSOR_ARCHITECTURE_AMD64=9 / INTEL=0
                    (page, 0x1000),
                    // 32 位与 64 位进程的最小应用地址都是 0x10000（SDK 里就是个常量）
                    (minaddr, 0x10000),
                    (maxaddr, if self.mode.x64() { 0x7fff_ffff_f000 } else { 0x7ff0_0000 }),
                    (mask, 0),
                    (cpus, 4),
                    (gran, 0x10000),
                    (level, 6),
                    (rev, 0x5e0a),
                ]
            };
            for (at, v) in fields {
                let va = p + at;
                self.mem
                    .write_u64(va, v, self.budget)
                    .map_err(|f| Stop::Memory { at: va, fault: f })?;
            }
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            return self.api_return(0, ApiSig { argc: 0, cdecl: false });
        }
        if n == "GlobalMemoryStatus" || n == "GlobalMemoryStatusEx" {
            let p = self.arg(0)?;
            let size = self
                .mem
                .read_u32(p)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            if size == 0 {
                self.trigger(Trigger::AntiAnalysis {
                    kind: AntiKind::SysInfoApi,
                    at: self.rip,
                });
                return self.api_return(0, ApiSig { argc: 1, cdecl: false });
            }
            // MEMORYSTATUSEX：dwLength, dwMemoryLoad, 然后 7 个 64 位量
            let total: u64 = 8 << 30;
            let avail: u64 = 5 << 30;
            let qwords = [total, avail, total + (1 << 30), avail + (1 << 30), total, avail, 0];
            for (i, v) in qwords.iter().enumerate() {
                let at = p + 8 + (i as u64) * 8;
                self.mem
                    .write_u64(at, *v, self.budget)
                    .map_err(|f| Stop::Memory { at, fault: f })?;
            }
            self.mem
                .write_u32(p + 4, 35, self.budget)
                .map_err(|f| Stop::Memory { at: p + 4, fault: f })?;
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "GetCurrentProcessId" | "GetCurrentThreadId") {
            // 句柄/ID 的取值必须是**合成**的：真实 PID 会把"它在探测什么机器"泄漏进轨迹，
            // 也让两次重放得到不同的数（§7.9.1 的可重放前提）。
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            let v = if n.ends_with("ProcessId") { 0x1000 } else { 0x1004 };
            return self.api_return(v, ApiSig { argc: 0, cdecl: false });
        }
        if matches!(n, "GetComputerNameA" | "GetComputerNameW" | "GetUserNameA" | "GetUserNameW") {
            let buf = self.arg(0)?;
            let psize = self.arg(1)?;
            let ascii: &[u8] = if n.starts_with("GetComputerName") { b"MACH-01" } else { b"user" };
            let wide = n.ends_with('W');
            // 两个版本都要以 NUL 结尾；宽字符版是 UTF-16LE，且 lpnSize 数的是**字符数**（不含 NUL）
            let bytes: Vec<u8> = if wide {
                let mut v = Vec::with_capacity(ascii.len() * 2 + 2);
                for b in ascii {
                    v.extend_from_slice(&[*b, 0]);
                }
                v.extend_from_slice(&[0, 0]);
                v
            } else {
                let mut v = ascii.to_vec();
                v.push(0);
                v
            };
            self.put_bytes(buf, &bytes)?;
            self.put_u32(psize, ascii.len() as u32)?;
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            return self.api_return(1, ApiSig { argc: 2, cdecl: false });
        }
        if n == "GetVersion" {
            // GetVersion 返回的是打包的 DWORD（低 16 位是版本，最高位标志是 NT）：
            // 与 GetVersionEx 同族，但它是**返回值**型，没有 out-param
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::SysInfoApi,
                at: self.rip,
            });
            return self.api_return(0x0000_1A46 | 0x8000_0000, ApiSig { argc: 0, cdecl: false });
        }
        if matches!(n, "GetCommandLineA") {
            let va = self.synth_string(b"cmd.exe /c \0")?;
            return self.api_return(va, ApiSig { argc: 0, cdecl: false });
        }
        if matches!(n, "lstrlenA" | "lstrlenW" | "lstrlenAEx") {
            let p = self.arg(0)?;
            let raw = self.read_cstr(p, 4096).map_err(|f| Stop::Memory { at: p, fault: f })?;
            return self.api_return(raw.len() as u64, ApiSig { argc: 1, cdecl: false });
        }
        // ---- 自读：只服务样本自己这份文件 ----
        if matches!(n, "CreateFileA" | "CreateFileW") {
            let p = self.arg(0)?;
            let raw = if n.ends_with('W') {
                self.wide_str(p, 260).map_err(|f| Stop::Memory { at: p, fault: f })?
            } else {
                self.read_cstr(p, 260).map_err(|f| Stop::Memory { at: p, fault: f })?
            };
            let got = lower(&raw);
            if got.trim_end_matches('\0') == lower(SYNTH_PATH) {
                return self.api_return(self.next_subject_handle(), ApiSig { argc: 7, cdecl: false });
            }
            self.trigger(Trigger::IoRefused {
                api: key.clone(),
                at: self.rip,
            });
            return Err(self.stop_api(dll, n, "foreign-path"));
        }
        if matches!(n, "ReadFile" | "SetFilePointer" | "SetFilePointerEx" | "GetFileSize" | "CloseHandle")
        {
            let h = self.arg(0)?;
            if h != self.next_subject_handle() && h != 0xFFFF_FFFF {
                self.trigger(Trigger::IoRefused {
                    api: key.clone(),
                    at: self.rip,
                });
                return Err(self.stop_api(dll, n, "foreign-path"));
            }
            if n == "GetFileSize" {
                // 返回值是低 32 位；高位只在给了 lpFileSizeHigh 时才写进去（NULL = 跳过，put_u32 已经这样处理）
                let len = self.file.len() as u64;
                self.put_u32(self.arg(1)?, (len >> 32) as u32)?;
                return self.api_return(len & 0xFFFF_FFFF, ApiSig { argc: 2, cdecl: false });
            }
            if n == "CloseHandle" {
                return self.api_return(1, ApiSig { argc: 1, cdecl: false });
            }
            if n == "SetFilePointer" || n == "SetFilePointerEx" {
                // 两个原型的**栈槽数不同**：SetFilePointer(h, LONG dist, PLONG high, DWORD method)
                // 在 x86 是 4 槽；SetFilePointerEx(h, LARGE_INTEGER by value, PLARGE_INTEGER new,
                // DWORD method) 里那个 8 字节按值参数占 2 槽，是 5 槽。stdcall 是 callee 清栈，
                // argc 写错等于 ESP 从此漂掉 —— 之后每一次"返回"落到的地址都是我编的。
                let ex = n == "SetFilePointerEx";
                let (argc, method_ix, out_ix) = if ex && !self.mode.x64() {
                    (5, 4, 3)
                } else {
                    (4, 3, 2)
                };
                let dist: i64 = if ex && !self.mode.x64() {
                    (((self.arg(2)? & 0xFFFF_FFFF) << 32) | (self.arg(1)? & 0xFFFF_FFFF)) as i64
                } else if ex {
                    self.arg(1)? as i64
                } else {
                    // 非 Ex 的距离参数是 32 位有符号，必须按 32 位扩展而不是当成 u64
                    (self.arg(1)? & 0xFFFF_FFFF) as u32 as i32 as i64
                };
                let base: u64 = match self.arg(method_ix)? & 0xFFFF_FFFF {
                    0 => 0, // FILE_BEGIN
                    1 => self.cursor, // FILE_CURRENT
                    2 => self.file.len() as u64, // FILE_END
                    // 别的移动方式（没有）不许当成"按当前算"：那等于把未知折叠成猜测
                    _ => {
                        self.trigger(Trigger::IoRefused {
                            api: key.clone(),
                            at: self.rip,
                        });
                        return Err(self.stop_api(dll, n, "move-method"));
                    }
                };
                let new = base as i64 + dist;
                if new < 0 {
                    // Windows 这里就是失败、且不移动指针；失败码的形状两个原型不一样。
                    self.trigger(Trigger::ApiFailed {
                        api: key.clone(),
                        at: self.rip,
                        why: "seek-before-begin",
                    });
                    let v = if ex { 0 } else { 0xFFFF_FFFF }; // FALSE / INVALID_SET_FILE_POINTER
                    return self.api_return(v, ApiSig { argc, cdecl: false });
                }
                self.cursor = new as u64;
                if ex {
                    self.put_u32(self.arg(out_ix)?, (new as u64 & 0xFFFF_FFFF) as u32)?;
                    self.put_u32(self.arg(out_ix)?.wrapping_add(4), (new as u64 >> 32) as u32)?;
                    // SetFilePointerEx 返回 BOOL，不是新位置 —— 把新位置当返回值给出去，
                    // 样本里任何 `if (SetFilePointerEx(...))` 都会因为高位非零而判成失败。
                    return self.api_return(1, ApiSig { argc, cdecl: false });
                }
                self.put_u32(self.arg(out_ix)?, (new as u64 >> 32) as u32)?;
                return self.api_return(new as u64 & 0xFFFF_FFFF, ApiSig { argc, cdecl: false });
            }
            let buf = self.arg(1)?;
            let want = self.arg(2)? as usize;
            // 游标允许越过文件尾（Windows 不拦），所以下界必须夹住：
            // `self.file[cursor..]` 在 cursor > len 时是 panic，而这个 crate 的零 panic 是不变量。
            let from = (self.cursor as usize).min(self.file.len());
            let take = want.min(self.file.len() - from);
            self.put_bytes(buf, &self.file[from..from + take])?;
            self.put_u32(self.arg(3)?, take as u32)?;
            self.cursor = from as u64 + take as u64;
            // ReadFile 是 **4 个参数**（hFile / lpBuffer / nNumberOfBytesToRead / lpNumberOfBytesRead）。
            // 这里写过 5：每次调用多清一个栈字，三次之后 ESP 就漂到哨兵之外，
            // 最后那条 `ret` 弹回一个 0 —— 表面症状是"控制流跳到了 0x0"，真因是栈。
            return self.api_return(1, ApiSig { argc: 4, cdecl: false });
        }
        // ---- 自写内存：脱壳壳常用的"把载荷写回自己"；跨进程一律拒绝 ----
        if n == "WriteProcessMemory" {
            let h = self.arg(0)?;
            if h != 0xFFFF_FFFF && h != 0 && h != self.next_subject_handle() {
                self.trigger(Trigger::IoRefused {
                    api: key.clone(),
                    at: self.rip,
                });
                return Err(self.stop_api(dll, n, "remote-write"));
            }
            let dst = self.arg(1)?;
            let src = self.arg(2)?;
            let len = self.arg(3)? as usize;
            let b = self
                .mem
                .read_n(src, len)
                .map_err(|f| Stop::Memory { at: src, fault: f })?;
            self.put_bytes(dst, &b)?;
            self.trigger(Trigger::SelfDecodingWrite {
                va: dst,
                len: len as u64,
            });
            return self.api_return(1, ApiSig { argc: 5, cdecl: false });
        }
        if matches!(n, "Sleep" | "SleepEx" | "SwitchToThread" | "Beep") {
            // 不睡（不碰墙钟），但"它睡了"是反沙箱时间对抗的形态，记下来
            self.trigger(Trigger::AntiAnalysis {
                kind: AntiKind::TimingProbe,
                at: self.rip,
            });
            return self.api_return(0, ApiSig { argc: if n == "SleepEx" { 2 } else { 1 }, cdecl: false });
        }
        if n == "OpenProcess" {
            // DWORD OpenProcess(DWORD access, BOOL inherit, DWORD pid)
            let access = self.arg(0).unwrap_or(0) as u32;
            let pid = self.arg(2).unwrap_or(0) as u32;
            self.arg(1)?;
            let handle = self.note_process_handle_open(pid, access);
            return self.api_return(handle, ApiSig { argc: 3, cdecl: false });
        }
        if matches!(n, "ExitProcess" | "TerminateProcess" | "RtlExitUserProcess") {
            if n == "TerminateProcess" {
                // BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode)：目标句柄是事实，
                // 退出码不是"目标进程名"。只记本层能确证的部分：句柄 + 由 OpenProcess 绑定的 PID。
                let handle = self.arg(0).unwrap_or(0);
                let code = self.arg(1).unwrap_or(0) as u32;
                let pid = self.resolve_process_target(handle);
                self.trigger(Trigger::ProcessTerminateRequested {
                    handle,
                    pid,
                    exit_code: code,
                    at: self.rip,
                });
            }
            let code = self.arg(if n == "TerminateProcess" { 1 } else { 0 }).unwrap_or(0) as u32;
            return Err(Stop::Halted {
                halt: Halt::Exited { code },
                at: self.rip,
            });
        }
        // ---- mingw x64 CRT 初始化链（x64 只有一种调用约定：调用方清栈，故 cdecl=true）----
        // 这些是"设置/注册"类：参数个数按 CRT 原型定，返回值样本要么忽略、要么用
        // `test eax,eax; je ...` 判成功。0 是"成功/之前没设置过"的真实值。
        if matches!(n, "setvbuf" | "_set_invalid_parameter_handler" | "_configthreadlocale"
            | "__setusermatherr" | "__set_app_type" | "_set_app_type" | "_crt_atexit"
                | "SetUnhandledExceptionFilter" | "_amsg_exit" | "_set_new_mode"
                | "_initialize_narrow_environment" | "_configure_narrow_argv") {
            // x64 调用方清栈（cdecl=true），argc 只作记账；仍按各原型如实填写。
            let argc = match n {
                "setvbuf" => 4,
                "_initialize_narrow_environment" => 0,
                _ => 1,
            };
            return self.api_return(0, ApiSig { argc, cdecl: true });
        }
        if matches!(n, "_initterm" | "_initterm_e") {
            // 全局构造/析构回调表 `__xi_a..__xi_z` / `__xc_a..__xc_z`。
            // 原注释写"本样本的表经静态核对均为空条目"——那是对**夹具样本**的核对，
            // 却被当成所有样本的结论。量测 10 件调 `_initterm` 的真实样本：
            // **7 件的表非空**（最极端一件 20 个槽全非空），槽里存的是镜像内的 VA。
            // 不回调，CRC 就把那些全局停在零初始化：MSVC 的 `_encode_pointer`
            // 本来在初始化项里种 cookie，于是 `DecodePointer(0)` 得到 0，
            // 再 `call eax` 就跳到 0 —— 记账上却写成"样本访存越界 @0"。
            // 量与证的经过（见 `docs/P0-4-L4失败轨迹量测-2026-11-20.md` 的续节）：
            // 原注释"本样本的表经静态核对均为空条目"是对**夹具样本**的核对，被当成了
            // 所有样本的结论。实测 10 件调 `_initterm` 的真实样本里 **7 件表非空**
            // （最极端一件 20 个槽全非空），槽里是镜像内的 VA。
            // 于是实现了回调接力（合成续跑点 + 主循环接力），但**证伪条件成立**：
            // 那 4 件 `crt_state_gap` 的 `_initterm` 表恰好是空的那种，回调后全局编码指针
            // 仍然是 0，且**没有任何样本的步数显著增加**。根因不在 `_initterm`，
            // 而在更下层（`__onexit` 表的第一项未被 CRT 填充）。机制已回滚，
            // 只留下具名停机（见 `DecodePointer`），不为解出率装一个不成立的状态。
            self.arg(0)?;
            self.arg(1)?;
            return self.api_return(0, ApiSig { argc: 2, cdecl: true });
        }
        if matches!(
            n,
            "__p__fmode" | "__p__commode" | "__p___initenv" | "__p__environ"
                | "__p___argc" | "__p___argv"
        ) {
            // 返回指向静态变量的指针，样本随后往里写一个值或读出来 —— 必须是可写地址。
            let va = self
                .mem
                .alloc(8, Protect(READ | WRITE), self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            self.mem
                .write_u64(va, 0, self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            return self.api_return(va, ApiSig { argc: 0, cdecl: true });
        }
        if n == "__getmainargs" {
            // int __getmainargs(int *argc, char ***argv, char ***envp,
            //                   int dowildcard, _startupinfo *startinfo)
            // 给一个自洽的 argc=1 / argv[] / envp[]，免得后面的 duplicate_ppstrings 在空指针上崩。
            let (p_argc, p_argv, p_envp) = (self.arg(0)?, self.arg(1)?, self.arg(2)?);
            let alloc = |s: &mut Session<'_>, n: u64| -> Result<u64, Stop> {
                s.mem.alloc(n, Protect(READ | WRITE), s.budget)
                    .map_err(|f| Stop::Memory { at: s.rip, fault: f })
            };
            let argv = alloc(self, 16)?;
            let prog = alloc(self, 8)?;
            let envp = alloc(self, 8)?;
            for (p, v) in [
                (prog, 0u64),
                (argv, prog),
                (argv.wrapping_add(8), 0),
                (envp, 0),
            ] {
                self.mem
                    .write_u64(p, v, self.budget)
                    .map_err(|f| Stop::Memory { at: p, fault: f })?;
            }
            self.mem
                .write_u32(p_argc, 1, self.budget)
                .map_err(|f| Stop::Memory { at: p_argc, fault: f })?;
            self.mem
                .write_u64(p_argv, argv, self.budget)
                .map_err(|f| Stop::Memory { at: p_argv, fault: f })?;
            self.mem
                .write_u64(p_envp, envp, self.budget)
                .map_err(|f| Stop::Memory { at: p_envp, fault: f })?;
            return self.api_return(0, ApiSig { argc: 5, cdecl: true });
        }
        // ---- 基础堆与串 API：CRT 初始化和 unpack 样本普遍依赖 ----
        if matches!(n, "malloc" | "calloc") {
            let (a, b) = (self.arg(0)?, if n == "calloc" { self.arg(1)? } else { 1 });
            let size = a.checked_mul(b).unwrap_or(0).max(1);
            let va = self
                .mem
                .alloc(size, Protect(READ | WRITE), self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            return self.api_return(va, ApiSig { argc: if n == "calloc" { 2 } else { 1 }, cdecl: true });
        }
        if n == "free" {
            // 池不支持回收；不动内存、返回即可（真机 free 后内容未定义，样本不该再读）。
            return self.api_return(0, ApiSig { argc: 1, cdecl: true });
        }
        if n == "strlen" {
            let s = self.arg(0)?;
            let bytes = self
                .read_cstr(s, self.budget.max_rep_bytes.min(1 << 20) as usize)
                .map_err(|f| Stop::Memory { at: s, fault: f })?;
            return self.api_return(bytes.len() as u64, ApiSig { argc: 1, cdecl: true });
        }
        if n == "memcpy" {
            let (dst, src, len) = (self.arg(0)?, self.arg(1)?, self.arg(2)? as usize);
            let bytes = self
                .mem
                .read_n(src, len)
                .map_err(|f| Stop::Memory { at: src, fault: f })?;
            self.put_bytes(dst, &bytes)?;
            return self.api_return(dst, ApiSig { argc: 3, cdecl: true });
        }
        if n == "memset" {
            // void *memset(void *dst, int c, size_t n)。真写 n 个字节 —— 这是样本要的事实，
            // 不写就等于让它后面读到自己没填过的内存（那是编轨迹）。
            let (dst, c, len) = (self.arg(0)?, self.arg(1)? as u8, self.arg(2)? as usize);
            let len = len.min(self.budget.max_rep_bytes as usize);
            self.put_bytes(dst, &vec![c; len])?;
            return self.api_return(dst, ApiSig { argc: 3, cdecl: true });
        }
        if n == "memmove" {
            // 与 memcpy 的区别只在重叠语义；我们整段读出来再写回去，天然就是 memmove 的行为。
            let (dst, src, len) = (self.arg(0)?, self.arg(1)?, self.arg(2)? as usize);
            let len = len.min(self.budget.max_rep_bytes as usize);
            let bytes = self
                .mem
                .read_n(src, len)
                .map_err(|f| Stop::Memory { at: src, fault: f })?;
            self.put_bytes(dst, &bytes)?;
            return self.api_return(dst, ApiSig { argc: 3, cdecl: true });
        }
        // ---- 同步原语 / 堆策略 / 浮点控制字（CRT 初始化的一次性设置）----
        if n == "HeapSetInformation" {
            // BOOL HeapSetInformation(HANDLE, HEAP_INFORMATION_CLASS, PVOID, SIZE_T)。
            // 我们不建真实堆元数据，但"打开堆终止腐败检查"在真机上就是返回 TRUE。
            // 4 个参数都要读一遍（否则调试器看不出我们按原型处理过）。
            for i in 0..4 {
                self.arg(i)?;
            }
            return self.api_return(1, ApiSig { argc: 4, cdecl: false });
        }
        if matches!(
            n,
            "InitializeCriticalSection"
                | "InitializeCriticalSectionEx"
                | "InitializeCriticalSectionAndSpinCount"
                | "DeleteCriticalSection"
        ) {
            // CRITICAL_SECTION 是调用方栈上的结构，真机初始化后处于"未锁定、零计数"。
            // 尺寸只取决于指针宽度：x86 = 24 字节、x64 = 40 字节。
            // 按 W 那种"取大值"写会踩栈 —— 我刚在 STARTUPINFO 上犯过一次一模一样的错。
            let p = self.arg(0)?;
            let sz = if self.mode.x64() { 40usize } else { 24usize };
            if n != "DeleteCriticalSection" {
                self.put_bytes(p, &vec![0u8; sz])?;
            }
            if n == "InitializeCriticalSectionEx" {
                // BOOL InitializeCriticalSectionEx(LPCRITICAL_SECTION, DWORD dwSpinCount, DWORD Flags)。
                // 三个参数都要读；Flags 只影响"是否允许自旋/优先级反转策略"，
                // 结构布局与 AndSpinCount 完全一致，所以按同一处写 SpinCount。
                let spin = self.arg(1)? as u32;
                self.arg(2)?;
                let off = if self.mode.x64() { 36 } else { 20 };
                self.put_u32(p + off, spin)?;
                return self.api_return(1, ApiSig { argc: 3, cdecl: false });
            }
            if n == "InitializeCriticalSectionAndSpinCount" {
                let spin = self.arg(1)? as u32;
                // SpinCount 在结构末尾 4 字节（x86 +20、x64 +36）
                let off = if self.mode.x64() { 36 } else { 20 };
                self.put_u32(p + off, spin)?;
                return self.api_return(1, ApiSig { argc: 2, cdecl: false });
            }
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        // Enter/Leave/TryEnter 是**单线程**仿真里的纯 no-op：没有第二个执行流，
        // 临界区永远不会被别处占着。这里唯一要正确的事是**参数个数**（stdcall 清栈），
        // 少清一个字会让 ESP 每次漂 4 字节，几十次之后 ret 就取错槽位。
        // 不读 p 的内容：结构里是我们自己写的 0，读了也只是 0，没有信息。
        if matches!(
            n,
            "EnterCriticalSection" | "LeaveCriticalSection" | "TryEnterCriticalSection"
        ) {
            let _ = self.arg(0)?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if n == "SetDefaultDllDirectories" {
            // BOOL SetDefaultDllDirectories(DWORD DirectoryFlags)。加载器的一次性配置，
            // 成功后返回 TRUE，且没有任何可观测副作用（它影响的是后续 LoadLibrary 的搜索路径）。
            // 我们本来就不真的加载模块，所以"设置成功"是唯一自洽的答复。
            let _ = self.arg(0)?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "_controlfp" | "_controlfp_s") {
            // CRT 的浮点控制字：返回**原值**而不是 0。样本常把返回值与 _CW_DEFAULT
            // 比较来决定要不要重新初始化 FPU；给 0 会走进真机上不存在的分支。
            self.arg(0)?;
            if n == "_controlfp_s" {
                let p = self.arg(1)?;
                self.put_u32(p, 0x0000_001F)?; // _CW_DEFAULT
                return self.api_return(0, ApiSig { argc: 2, cdecl: true }); // errno_t: 0=成功
            }
            return self.api_return(0x0000_001F, ApiSig { argc: 2, cdecl: true });
        }

        // ---- CRT 启动簇（P0-4 量测排出来的工单，见 docs 的量测记录）----
        // 这些东西挡住的不是"某个家族"，而是**所有按 MSVC 默认选项编译的样本**：
        // 它们在 main 之前就跑这一串。缺一个就停，而停的位置与样本意图无关。
        // 每一项的 argc/约定都按 MSDN 原型写死，不按"看起来像几个参数"猜 ——
        // 猜错会让栈漂，后面的 ret 从漂过的槽位取地址，那比停在第一条更坏。
        if n == "IsProcessorFeaturePresent" {
            // BOOL WINAPI IsProcessorFeaturePresent(DWORD). 返回"本机有没有这个特性"。
            // 这里给一台**确定的现代 x86-64 机器**的答案（有 XMM/SSE2/SSE3/NX/XSAVE/128 位 CAS），
            // 这些值决定 CRT 走 SSE2 路径还是 fallback 路径 —— 给 0 会让它走一条真机上不存在的分支。
            let id = self.arg(0)? as u32;
            // 0=浮点精度勘误 1=浮点仿真：真机都返回 FALSE；2,3,6,8,10,12,13,17 返回 TRUE
            let present = matches!(id, 2 | 3 | 6 | 8 | 10 | 12 | 13 | 17);
            return self.api_return(u64::from(present), ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "GetStartupInfoA" | "GetStartupInfoW") {
            // void WINAPI GetStartupInfoX(LPSTARTUPINFOX). 无返回值（VOID），不是 BOOL。
            // cb 必须与结构体大小一致（A=68、W=104），否则 CRT 会按 cb 决定读多少字段。
            let p = self.arg(0)?;
            // sizeof(STARTUPINFOA/W) 只取决于**指针宽度**，不取决于字符宽度：
            // A 与 W 的成员数完全一样，只是字符串指针指向的目标编码不同。
            // x86 = 68、x64 = 104。第一版按 A/W 分（A=68/W=104）是错的：
            // 32 位样本 sub esp,68 后调 GetStartupInfoW，我们写 104 字节，
            // 正好把 [ebp+4] 的返回地址盖成 0 —— 量测里表现为 85 步后 `ret` 到 0，
            // 而记录上写着"样本越界"。真机上这里根本不会踩栈。
            let full = if self.mode.x64() { 104u32 } else { 68u32 };
            // **按调用方声明的 cb 写**，不按我们自己的结构体大小硬写。
            // 真机确实按自己的大小写（所以 SDK 版本不一致才会踩栈），但那会让调用方
            // 栈上紧邻的返回地址被我们覆盖 —— 量测里表现为 `ret` 到 0（`Unmapped{va:0,len:1}`），
            // 看上去像"样本跳到 0"。我们没有"真机可能踩栈"这个事实要复现，
            // 只复现它填了哪些字段：写 min(cb, 我们的大小)，cb=0 时按我们的大小。
            let cb_in = if p == 0 { 0 } else { self.mem.read_u32(p).unwrap_or(0) };
            let n_write = if cb_in == 0 {
                full
            } else {
                cb_in.min(full)
            };
            if p != 0 {
                self.put_u32(p, n_write)?;
                if n_write > 4 {
                    self.put_bytes(p + 4, &vec![0u8; (n_write - 4) as usize])?;
                }
            }
            // 字段全 0：没有重定向的标准句柄、没有 STARTF_USESTDHANDLES。
            // 这是"从资源管理器双击启动"的形态，也是绝大多数真实样本的形态。
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        // ---- 标准流：CRT 初始化必走的一步 ----
        // 真机返回的是内核句柄；我们只需要一个**稳定、非空、非 INVALID_HANDLE_VALUE**
        // 且三个流互不相同的值（有程序用 `stdout == stderr` 判断是否合并输出）。
        // 不返回真实句柄也不编轨迹：样本对句柄只做透传与比较，不解引用。
        if n == "GetStdHandle" {
            let which = self.arg(0)? as u32 as i32;
            let h = match which {
                -10 => 0x0000_2A00, // STD_INPUT_HANDLE
                -11 => 0x0000_2A04, // STD_OUTPUT_HANDLE
                -12 => 0x0000_2A08, // STD_ERROR_HANDLE
                _ => 0,             // 非法入参：真机返回 NULL
            };
            return self.api_return(h, ApiSig { argc: 1, cdecl: false });
        }
        if n == "SetStdHandle" {
            self.arg(0)?;
            self.arg(1)?;
            return self.api_return(1, ApiSig { argc: 2, cdecl: false });
        }
        if n == "GetFileType" {
            self.arg(0)?;
            // FILE_TYPE_CHAR：这些句柄在真机上指向控制台（双击启动形态）。
            // 返回 FILE_TYPE_DISK 会让部分 CRT 改走"重定向到文件"的缓冲策略，
            // 与我们要复现的形态不符。
            return self.api_return(0x0002, ApiSig { argc: 1, cdecl: false });
        }
        // ---- 错误码与原子操作：Win32 基础设施 ----
        // 这两个族原来都不在闭合集里，这不是"策略性拒绝"，是遗漏：
        // 任何程序（含良性）都会在失败分支里查 GetLastError，在引用计数上用 Interlocked*。
        if n == "GetLastError" {
            return self.api_return(u64::from(self.last_error), ApiSig { argc: 0, cdecl: false });
        }
        if n == "SetLastError" {
            self.last_error = self.arg(0)? as u32;
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        // Interlocked* 在**单线程**仿真里就是普通读写：原子性没有第二个执行流可争。
        // 但返回值语义必须照做（返回旧值还是新值），否则引用计数会差一。
        if matches!(n, "InterlockedIncrement" | "InterlockedDecrement") {
            let p = self.arg(0)?;
            let cur = self
                .mem
                .read_u32(p)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            let next = if n == "InterlockedIncrement" {
                cur.wrapping_add(1)
            } else {
                cur.wrapping_sub(1)
            };
            self.mem
                .write_u32(p, next, self.budget)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            return self.api_return(u64::from(next), ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "InterlockedExchange" | "InterlockedExchangeAdd") {
            let (p, v) = (self.arg(0)?, self.arg(1)? as u32);
            let cur = self
                .mem
                .read_u32(p)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            let next = if n == "InterlockedExchange" {
                v
            } else {
                cur.wrapping_add(v)
            };
            self.mem
                .write_u32(p, next, self.budget)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            return self.api_return(u64::from(cur), ApiSig { argc: 2, cdecl: false });
        }
        if n == "InterlockedCompareExchange" {
            let (p, exch, comp) = (self.arg(0)?, self.arg(1)? as u32, self.arg(2)? as u32);
            let cur = self
                .mem
                .read_u32(p)
                .map_err(|f| Stop::Memory { at: p, fault: f })?;
            if cur == comp {
                self.mem
                    .write_u32(p, exch, self.budget)
                    .map_err(|f| Stop::Memory { at: p, fault: f })?;
            }
            return self.api_return(u64::from(cur), ApiSig { argc: 3, cdecl: false });
        }
        if n == "SetErrorMode" {            // UINT WINAPI SetErrorMode(UINT)。返回**之前**的模式；我们从来没设过，所以是 0。
            self.arg(0)?;
            return self.api_return(0, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(
            n,
            "FlsAlloc" | "FlsFree" | "FlsSetValue" | "FlsGetValue" | "FlsGetValue2"
        ) {
            // FLS（纤程局部存储）。**与 TLS 不同**：没有 `__declspec(thread)` 那样的编译器
            // 内建直接发 `gs:[TlsSlots+i*8]`，FLS 只有 API 入口，所以槽位放在仿真自己的
            // 表里就是忠实的 —— 不存在"API 设的值与直接读内存的值不一致"那种编轨迹。
            // 真机上限 128 个下标（Vista 起），分配只增、释放不回收下标，与 Windows 一致。
            const NFLS: u32 = 128;
            if n == "FlsAlloc" {
                // DWORD FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)：回调参数要读，
                // 但真机只在纤程/线程退出时调用它，我们不模拟退出清理，所以只记账不调用。
                self.arg(0)?;
                if self.next_fls >= NFLS {
                    return self.api_return(0xFFFF_FFFF, ApiSig { argc: 1, cdecl: false });
                }
                let i = self.next_fls;
                self.next_fls += 1;
                self.fls[i as usize] = None;
                return self.api_return(i as u64, ApiSig { argc: 1, cdecl: false });
            }
            let i = self.arg(0)? as u32;
            if i >= NFLS {
                // 越界下标：FlsSetValue/FlsFree 返回 FALSE，FlsGetValue 返回 NULL（并置
                // ERROR_INVALID_PARAMETER）。真机不崩，照做。
                return self.api_return(
                    0,
                    ApiSig {
                        argc: if n == "FlsSetValue" { 2 } else { 1 },
                        cdecl: false,
                    },
                );
            }
            if n == "FlsSetValue" {
                let v = self.arg(1)?;
                self.fls[i as usize] = Some(v);
                return self.api_return(1, ApiSig { argc: 2, cdecl: false });
            }
            if n == "FlsGetValue" || n == "FlsGetValue2" {
                let v = self.fls[i as usize].unwrap_or(0);
                return self.api_return(v, ApiSig { argc: 1, cdecl: false });
            }
            // FlsFree：清槽并返回 TRUE
            self.fls[i as usize] = None;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "TlsAlloc" | "TlsFree" | "TlsSetValue" | "TlsGetValue") {
            // TLS 槽位**就存在 TEB 里**（TlsSlots），不再另开一份 Rust 数组：
            // 编译器为 `__declspec(thread)` 发出的访问是 `mov rax, gs:[0x1480 + i*8]`，
            // 走的是内存，不走 API。两套存储会让"经 API 设的值"和"直接读内存的值"不一致 ——
            // 那正是"编轨迹"：真机上它们必然一致。
            // x64 TEB 的 TlsSlots 在 +0x1480；x86 TEB 的在 +0xE10。各 64 格。
            let slots = self.mem.layout.teb
                + if self.mode.x64() { 0x1480 } else { 0x0E10 };
            const NSLOT: u32 = 64;
            if n == "TlsAlloc" {
                if self.next_tls >= NSLOT {
                    return self.api_return(0xFFFF_FFFF, ApiSig { argc: 0, cdecl: false });
                }
                let i = self.next_tls;
                self.next_tls += 1;
                self.mem
                    .write_u64(slots + i as u64 * 8, 0, self.budget)
                    .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
                return self.api_return(i as u64, ApiSig { argc: 0, cdecl: false });
            }
            let i = self.arg(0)? as u32;
            if i >= NSLOT {
                // 真机对越界下标返回 FALSE / 0（不是崩），照做。
                return self.api_return(
                    if n == "TlsSetValue" { 0 } else { 0 },
                    ApiSig {
                        argc: if n == "TlsSetValue" { 2 } else { 1 },
                        cdecl: false,
                    },
                );
            }
            let at = slots + i as u64 * 8;
            if n == "TlsSetValue" {
                let v = self.arg(1)?;
                self.mem
                    .write_u64(at, v, self.budget)
                    .map_err(|f| Stop::Memory { at, fault: f })?;
                return self.api_return(1, ApiSig { argc: 2, cdecl: false });
            }
            if n == "TlsGetValue" {
                // 未设过的槽位读出 0 并把 LastError 置成 ERROR_SUCCESS —— 文档行为。
                let v = self
                    .mem
                    .read_u64(at)
                    .map_err(|f| Stop::Memory { at, fault: f })?;
                return self.api_return(v, ApiSig { argc: 1, cdecl: false });
            }
            // TlsFree：清槽并返回 TRUE（下标不回收，与"分配只增"一致）
            self.mem
                .write_u64(at, 0, self.budget)
                .map_err(|f| Stop::Memory { at, fault: f })?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "_onexit" | "atexit") {
            // _onexit_t _onexit(_onexit_t func)。成功时返回**同一个函数指针**（失败返回 NULL）。
            // 我们不真的在退出时回调它 —— 但那不影响控制流：样本只判返回值非 0。
            let f = self.arg(0)?;
            return self.api_return(f, ApiSig { argc: 1, cdecl: true });
        }
        if matches!(n, "EncodePointer" | "DecodePointer") {
            // 真机用进程级 cookie 做异或；恒等映射是其中一个合法实例，
            // 且 Encode/Decode 互逆的性质保持（样本只用这两个成对调用）。
            // **但 DecodePointer(0) 不能恒等返回 0**：真机返回 cookie（非 0）。
            // 量测里那几件样本是 CRT 初始化回调没跑、编码指针全局仍为 0，
            // 解码得到 0 后 `call eax` 跳到 0 —— 记账上写成"样本访存越界 @0"。
            // 我们不造一个 cookie 把 0 变成可跳地址（那是编轨迹），直接具名停机。
            let p = self.arg(0)?;
            if n == "DecodePointer" && p == 0 {
                return Err(self.stop_api(dll, n, "encoded-pointer-zero"));
            }
            return self.api_return(p, ApiSig { argc: 1, cdecl: false });
        }
        if n == "GetCPInfo" {
            // BOOL WINAPI GetCPInfo(UINT CodePage, LPCPINFO lpCPInfo)。
            // CPINFO = { UINT MaxCharSize; BYTE DefaultChar[2]; BYTE LeadByte[12] } = 18 字节。
            // 单字节代码页：MaxCharSize=1、DefaultChar={'?'}、LeadByte 全 0。
            let (cp, p) = (self.arg(0)?, self.arg(1)?);
            let mut b = [0u8; 18];
            b[0..4].copy_from_slice(&1u32.to_le_bytes());
            b[4] = b'?';
            let _ = cp;
            if p != 0 {
                self.put_bytes(p, &b)?;
            }
            return self.api_return(1, ApiSig { argc: 2, cdecl: false });
        }
        // ---- 代码页与区域：CRT 启动时的一次性配置查询 ----
        // 这里唯一要守的不是"像真机"，是**自洽**：GetCPInfo 已经声明 MaxCharSize=1
        // （单字节代码页），GetACP 就不能返回 936 —— 那是双字节页，样本会按 2 字节
        // 分配缓冲、按 LeadByte 拆分字符串，与 GetCPInfo 的答复正好打架。
        // 取 1252/437（英文 Windows 的 ANSI/OEM 默认），与 MaxCharSize=1 一致。
        if n == "GetACP" {
            return self.api_return(1252, ApiSig { argc: 0, cdecl: false });
        }
        if n == "GetOEMCP" {
            return self.api_return(437, ApiSig { argc: 0, cdecl: false });
        }
        if n == "IsValidCodePage" {
            // 样本问的通常是它自己马上要用的那个页。对无效页返回 TRUE 是宽松，
            // 但被拒绝的那条分支只会让样本换一个页继续，不构成证据，也不影响判决。
            self.arg(0)?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        // 空环境块：双 NUL 结尾（A）/ 四字节 0（W）。"双击启动且无自定义环境"的形态。
        // 不返回真实环境变量：那会把宿主机信息带进仿真（路径、用户名），
        // 既不确定也不该出现在任何证据里。
        if matches!(n, "GetEnvironmentStrings" | "GetEnvironmentStringsA") {
            let va = self.synth_string(b"\0")?;
            return self.api_return(va, ApiSig { argc: 0, cdecl: false });
        }
        if n == "GetEnvironmentStringsW" {
            let va = self.synth_string(&[0u8, 0, 0])?;
            return self.api_return(va, ApiSig { argc: 0, cdecl: false });
        }
        if matches!(n, "FreeEnvironmentStringsA" | "FreeEnvironmentStringsW") {
            // 那块内存是我们自己池里分配的，真机语义是"释放它"。我们不回收池块
            // （回收会让后续地址复用，破坏确定性），只回 TRUE。
            self.arg(0)?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if n == "SetHandleCount" {
            // UINT WINAPI SetHandleCount(UINT uNumber)。NT 上是个空壳，原样返回入参。
            let c = self.arg(0)?;
            return self.api_return(c, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "WideCharToMultiByte" | "MultiByteToWideChar") {
            // 这一对是 CRT 初始化与全部字符串路径的地基：样本用它们把宽字符资源转成本地
            // 字节串，转出来的**内容**会被后续逻辑（拼路径、比较、写文件、算 hash）直接使用。
            // 所以必须是真转换，返回一个固定长度糊过去等于替样本决定它要处理什么。
            //
            // 代码页与 GetCPInfo 报的 MaxCharSize=1 自洽：CP_ACP(0)/CP_OEMCP(1)/1252/437
            // 走单字节（低 8 位，超出用 '?'）；65001 走真 UTF-8。
            let to_mb = n == "WideCharToMultiByte";
            let cp = self.arg(0)? as u32;
            let _flags = self.arg(1)?;
            let src = self.arg(2)?;
            let cch = self.arg(3)? as u32 as i32; // cchWideChar / cbMultiByte
            let dst = self.arg(4)?;
            let cb = self.arg(5)? as u32 as i32; // cbMultiByte / cchWideChar
            let argc = if to_mb {
                // 只有 WideCharToMultiByte 有后两个参数；MultiByteToWideChar 没读它们，
                // 免得在 x86 上摸到栈上无关的字。
                let _ = self.arg(6)?;
                let _ = self.arg(7)?;
                8
            } else {
                6
            };
            let utf8 = cp == 65001;
            if to_mb {
                // 先按 WCHAR 取输入（cch == -1 时读到 NUL 为止，含 NUL）
                let raw = if cch < 0 {
                    let mut b: Vec<u8> = Vec::new();
                    let mut i: u64 = 0;
                    loop {
                        if i >= 0x2_0000 {
                            break;
                        }
                        let w = self
                            .mem
                            .read_n(src + i, 2)
                            .map_err(|f| Stop::Memory { at: src + i, fault: f })?;
                        b.extend_from_slice(&w);
                        i += 2;
                        if w[0] == 0 && w[1] == 0 {
                            break;
                        }
                    }
                    b
                } else if cch == 0 {
                    Vec::new()
                } else {
                    self.mem
                        .read_n(src, (cch as usize) * 2)
                        .map_err(|f| Stop::Memory { at: src, fault: f })?
                };
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let out: Vec<u8> = if utf8 {
                    String::from_utf16_lossy(&units).into_bytes()
                } else {
                    units
                        .iter()
                        .map(|u| if *u <= 0xFF { *u as u8 } else { b'?' })
                        .collect()
                };
                if cb == 0 {
                    return self.api_return(out.len() as u64, ApiSig { argc, cdecl: false });
                }
                let n_write = out.len().min(cb as usize);
                if dst != 0 && n_write > 0 {
                    self.put_bytes(dst, &out[..n_write])?;
                }
                return self.api_return(n_write as u64, ApiSig { argc, cdecl: false });
            }
            // MultiByteToWideChar：输入是窄字节串（cb == -1 时读到 NUL 为止，含 NUL）
            let raw = if cb < 0 {
                let mut b: Vec<u8> = Vec::new();
                let mut i: u64 = 0;
                loop {
                    if i >= 0x2_0000 {
                        break;
                    }
                    let c = self
                        .mem
                        .read_n(src + i, 1)
                        .map_err(|f| Stop::Memory { at: src + i, fault: f })?;
                    b.push(c[0]);
                    i += 1;
                    if c[0] == 0 {
                        break;
                    }
                }
                b
            } else if cb == 0 {
                Vec::new()
            } else {
                self.mem
                    .read_n(src, cb as usize)
                    .map_err(|f| Stop::Memory { at: src, fault: f })?
            };
            let units: Vec<u16> = if utf8 {
                String::from_utf8_lossy(&raw).encode_utf16().collect()
            } else {
                raw.iter().map(|b| *b as u16).collect()
            };
            if cch == 0 {
                return self.api_return(units.len() as u64, ApiSig { argc, cdecl: false });
            }
            let n_write = units.len().min(cch as usize);
            if dst != 0 && n_write > 0 {
                let mut b: Vec<u8> = Vec::with_capacity(n_write * 2);
                for u in &units[..n_write] {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                self.put_bytes(dst, &b)?;
            }
            return self.api_return(n_write as u64, ApiSig { argc, cdecl: false });
        }
        if matches!(n, "GetSystemDirectoryA" | "GetSystemDirectoryW") {
            // UINT WINAPI GetSystemDirectoryX(LPSTR buf, UINT size)。返回**不含结尾 NUL**的长度；
            // 缓冲区不够则返回所需长度（含 NUL）且不写。
            let (p, size) = (self.arg(0)?, self.arg(1)? as usize);
            let want = r"C:\Windows\System32";
            if n.ends_with('W') {
                let units: Vec<u16> = want.encode_utf16().chain(std::iter::once(0)).collect();
                let need = units.len();
                if size < need {
                    return self.api_return(need as u64, ApiSig { argc: 2, cdecl: false });
                }
                let mut b = Vec::with_capacity(need * 2);
                for u in &units {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                self.put_bytes(p, &b)?;
                return self.api_return((need - 1) as u64, ApiSig { argc: 2, cdecl: false });
            }
            let mut bytes = want.as_bytes().to_vec();
            bytes.push(0);
            if size < bytes.len() {
                return self.api_return(bytes.len() as u64, ApiSig { argc: 2, cdecl: false });
            }
            self.put_bytes(p, &bytes)?;
            return self.api_return((bytes.len() - 1) as u64, ApiSig { argc: 2, cdecl: false });
        }
        if matches!(
            n,
            "GetCommandLineW" | "GetEnvironmentStringsA" | "GetEnvironmentStringsW"
        ) {
            // GetCommandLineW 与 GetEnvironmentStrings*：给一块**可读**的池内存。
            // 命令行给空串（不是 NULL）—— CRT 会把它拼进 argv[0]，NULL 会让它在 strlen 上崩。
            let wide = n.ends_with('W');
            let empty: Vec<u8> = if wide {
                vec![0, 0, 0, 0] // 两个 UTF-16 NUL：宽字符空串 + 环境块终止符
            } else {
                vec![0, 0]
            };
            let va = self
                .mem
                .alloc(empty.len() as u64, Protect(READ), self.budget)
                .map_err(|f| Stop::Memory { at: self.rip, fault: f })?;
            self.put_bytes(va, &empty)?;
            return self.api_return(va, ApiSig {
                argc: 0,
                cdecl: false,
            });
        }
        if matches!(n, "FreeEnvironmentStringsA" | "FreeEnvironmentStringsW") {
            // BOOL WINAPI FreeEnvironmentStringsX(LPCH). 我们给的是池块，不做回收，返回 TRUE。
            self.arg(0)?;
            return self.api_return(1, ApiSig { argc: 1, cdecl: false });
        }
        if matches!(n, "LookupPrivilegeValueA" | "LookupPrivilegeValueW") {
            // BOOL WINAPI LookupPrivilegeValueX(LPCSTR host, LPCSTR name, PLUID luid).
            // 名称→LUID 的映射与"提权"无关，样本只看返回值；LUID 给 0 并写进 out 参数。
            let p = self.arg(2)?;
            self.put_u32(p, 0)?;
            self.put_u32(p + 4, 0)?;
            return self.api_return(1, ApiSig { argc: 3, cdecl: false });
        }
        if n == "strncmp" {
            let (a, b, count) = (self.arg(0)?, self.arg(1)?, self.arg(2)? as usize);
            let max = count.saturating_add(1).min(1 << 20);
            let x = self.read_cstr(a, max).map_err(|f| Stop::Memory { at: a, fault: f })?;
            let y = self.read_cstr(b, max).map_err(|f| Stop::Memory { at: b, fault: f })?;
            self.note_process_name_candidate(&x, "strncmp");
            self.note_process_name_candidate(&y, "strncmp");
            let n = x.len().min(y.len()).min(count);
            let r = match x[..n].cmp(&y[..n]) {
                std::cmp::Ordering::Equal => 0i64,
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Greater => 1,
            };
            return self.api_return(r as u64, ApiSig { argc: 3, cdecl: true });
        }
        // 进程名比对常走 lstrcmp/wcscmp 一族。这里只把"比了什么"记成候选，
        // 不替样本判断两段字符串是否相等——返回值仍按真实比较语义给，控制流不被改写。
        if matches!(
            n,
            "lstrcmpA" | "lstrcmpW" | "lstrcmpiA" | "lstrcmpiW" | "wcscmp" | "wcsncmp" | "_wcsicmp"
        ) {
            let (a, b) = (self.arg(0)?, self.arg(1)?);
            let wide = n.ends_with('W') || n.starts_with("wcs") || n.starts_with("_wcs");
            let max = if n == "wcsncmp" { self.arg(2)? as usize + 1 } else { 512 };
            let max = max.min(1 << 16);
            let x = if wide {
                self.wide_str(a, max).map_err(|f| Stop::Memory { at: a, fault: f })?
            } else {
                self.read_cstr(a, max).map_err(|f| Stop::Memory { at: a, fault: f })?
            };
            let y = if wide {
                self.wide_str(b, max).map_err(|f| Stop::Memory { at: b, fault: f })?
            } else {
                self.read_cstr(b, max).map_err(|f| Stop::Memory { at: b, fault: f })?
            };
            self.note_process_name_candidate(&x, "string-compare");
            self.note_process_name_candidate(&y, "string-compare");
            // 大小写不敏感族统一按小写比；不模拟 locale，只给确定性结果。
            let xl = String::from_utf8_lossy(&x).to_ascii_lowercase();
            let yl = String::from_utf8_lossy(&y).to_ascii_lowercase();
            let r = match xl.cmp(&yl) {
                std::cmp::Ordering::Equal => 0i64,
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Greater => 1,
            };
            let argc = if n == "wcsncmp" { 3 } else { 2 };
            let cdecl = !n.starts_with("lstr");
            return self.api_return(r as u64, ApiSig { argc, cdecl });
        }
        if matches!(n, "exit" | "_exit" | "abort" | "_cexit") {
            let code = self.arg(0).unwrap_or(0) as u32;
            return Err(Stop::Halted {
                halt: Halt::Exited { code },
                at: self.rip,
            });
        }
        // ---- CryptoAPI：样本的核心逻辑（stage_memcrypt）----
        // 这些 API 我们不实现真加密，只给合法句柄与成功返回，让控制流走真实分支；
        // 数据缓冲区原样保留，不替样本"解密"出并不存在的明文（那是编轨迹）。
        if n == "CryptAcquireContextW" {
            let out = self.arg(0)?;
            self.mem
                .write_u64(out, 0x0000_0000_C001_0001, self.budget)
                .map_err(|f| Stop::Memory { at: out, fault: f })?;
            return self.api_return(1, ApiSig { argc: 5, cdecl: true });
        }
        if n == "CryptGenKey" {
            let out = self.arg(3)?;
            self.mem
                .write_u64(out, 0x0000_0000_C002_0002, self.budget)
                .map_err(|f| Stop::Memory { at: out, fault: f })?;
            return self.api_return(1, ApiSig { argc: 4, cdecl: true });
        }
        if matches!(n, "CryptEncrypt" | "CryptDecrypt") {
            let count = if n == "CryptEncrypt" { 7 } else { 6 };
            // 第 6 参数 pdwDataLen 是 DWORD*（数据长度），保持原值即"原地加/解密"。
            let len_ptr = self.arg(5)?;
            let len = self.mem.read_u32(len_ptr).unwrap_or(0);
            let data = self.arg(4)?;
            if len > 0 && data != 0 {
                let _ = self.mem.read_n(data, len.min(1 << 20) as usize);
            }
            return self.api_return(1, ApiSig { argc: count, cdecl: true });
        }
        if matches!(n, "CryptDestroyKey" | "CryptReleaseContext") {
            return self.api_return(1, ApiSig { argc: if n == "CryptDestroyKey" { 1 } else { 2 }, cdecl: true });
        }
        // ---- 文件/目录 API：stage_enum_self_temp（样本第二阶段）----
        if n == "GetTempPathA" {
            let (cap, out) = (self.arg(0)? as usize, self.arg(1)?);
            let path = b"C:\\Temp\\";
            let n = path.len().min(cap.saturating_sub(1));
            if out != 0 {
                let mut buf = vec![0u8; path.len() + 1];
                buf[..path.len()].copy_from_slice(path);
                let _ = self.mem.write(out, &buf[..n + 1], self.budget);
            }
            // 返回不含结尾 NUL 的长度；样本据此把路径转成宽串再拼上子目录名。
            return self.api_return(n as u64, ApiSig { argc: 2, cdecl: true });
        }
        if n == "CreateDirectoryW" {
            // 已存在时真机返回 FALSE（ERROR_ALREADY_EXISTS），样本不检查，给 1 即可继续。
            return self.api_return(1, ApiSig { argc: 2, cdecl: true });
        }
        if n == "FindFirstFileW" {
            // INVALID_HANDLE_VALUE：让样本跳过枚举循环（仿真里没有真实文件系统可读）。
            return self.api_return(u64::MAX, ApiSig { argc: 2, cdecl: true });
        }
        if matches!(n, "FindNextFileW" | "FindClose") {
            return self.api_return(0, ApiSig { argc: 2, cdecl: true });
        }
        Err(self.stop_api(dll, n, "not-in-closed-set"))
    }

    fn next_subject_handle(&self) -> u64 {
        0x0000_00C4
    }

    /// 记一次 OpenProcess：给一个确定性的合成句柄，把句柄映射到目标 PID。
    /// 这里没有打开真实进程，也没有读真实进程名；只是让样本后续的
    /// `TerminateProcess(h, ...)` 能被忠实归因到 h 对应的整数 PID。
    fn note_process_handle_open(&mut self, pid: u32, access: u32) -> u64 {
        let handle = self.next_process_handle;
        self.next_process_handle = self.next_process_handle.wrapping_add(1);
        self.process_handles.insert(handle, pid);
        self.trigger(Trigger::ProcessHandleOpened {
            handle,
            pid,
            access,
        });
        handle
    }

    fn resolve_process_target(&self, handle: u64) -> Option<u32> {
        self.process_handles.get(&handle).copied()
    }

    /// PROCESSENTRY32(A/W) 的 ABI 尺寸。字段偏移按 Windows SDK：
    /// dwSize@0、th32ProcessID@8、th32ParentProcessID@24(x86)/32(x64)、
    /// szExeFile@36(x86)/44(x64)、长度 MAX_PATH=260。
    fn toolhelp_entry_size(&self, wide: bool) -> usize {
        if self.mode.x64() {
            if wide { 568 } else { 304 }
        } else if wide {
            556
        } else {
            296
        }
    }

    /// 写一条 PROCESSENTRY32 并登记 PID↔进程名身份事实。
    /// 只写 synthetic 表里的常量，不碰真实进程；样本是否读这些字段由它自己的指令决定。
    fn write_toolhelp_entry(&mut self, ptr: u64, index: usize, wide: bool) -> Result<(), Stop> {
        let (pid, name) = SYNTH_PROCESSES[index];
        let size = self.toolhelp_entry_size(wide);
        let mut buf = vec![0u8; size];
        buf[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&pid.to_le_bytes());
        let parent_off = if self.mode.x64() { 32 } else { 24 };
        buf[parent_off..parent_off + 4].copy_from_slice(&4u32.to_le_bytes());
        let name_off = if self.mode.x64() { 44 } else { 36 };
        let encoded: Vec<u8> = if wide {
            name.encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .chain([0u8, 0u8])
                .collect()
        } else {
            name.as_bytes().iter().copied().chain(std::iter::once(0)).collect()
        };
        buf[name_off..name_off + encoded.len()].copy_from_slice(&encoded);
        self.mem
            .write(ptr, &buf, self.budget)
            .map_err(|f| Stop::Memory { at: ptr, fault: f })?;
        self.process_identities.insert(pid, name.to_string());
        self.trigger(Trigger::ProcessIdentityObserved {
            pid,
            name: name.to_string(),
            source: "toolhelp-enum",
            at: self.rip,
        });
        Ok(())
    }

    /// 在字符串比较 API 里看到杀软产品标识时留一条候选事实。
    /// `wide` 只影响调用方用哪种读取方式，本函数拿到的已经是 ASCII 字节；
    /// 长度闸与名单闸集中在 `behavior_ttp::is_av_product_name`，不在本层复制第二份。
    fn note_process_name_candidate(
        &mut self,
        raw: &[u8],
        source: &'static str,
    ) {
        let name = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
        if crate::behavior_ttp::is_av_product_name(&name) {
            self.trigger(Trigger::ProcessNameCandidate {
                name,
                source,
                at: self.rip,
            });
        }
    }

}

/// Windows 页面保护常量 → 仿真保护位。数值逐个对齐本机 SDK
/// `10.0.26100.0/um/winnt.h:14975-14982`，不是按"记忆里的顺序"排的：
/// 这张表此前整体错了一行（把 0x10 当成 EXECUTE_READWRITE、0x20 当成 EXECUTE），
/// 于是 `PAGE_EXECUTE_READ(0x20)` 被算成"只有执行权"—— 取指照样能过，所以夹具是绿的，
/// 但之后任何一次读那块内存都会被误判成越权。
/// WRITECOPY 的两个形态按"可读写"处理：copy-on-write 在仿真里没有第二个副本可谈，
/// 而且这条差异只在写的时候才显现，把它记在这里而不是假装它是别的什么。
/// GUARD/NOCACHE/WRITECOMBINE（0x100 以上）对本层没有语义：按位掩掉，不解释成权限。
pub(crate) fn protect_from_win(v: u64) -> Protect {
    let mut p = Protect::none();
    match v & 0xFF {
        0x01 => {}                            // PAGE_NOACCESS
        0x02 => p.0 |= READ,                  // PAGE_READONLY
        0x04 => p.0 |= READ | WRITE,          // PAGE_READWRITE
        0x08 => p.0 |= READ | WRITE,          // PAGE_WRITECOPY（按可写处理，见上）
        0x10 => p.0 |= EXEC,                  // PAGE_EXECUTE
        0x20 => p.0 |= READ | EXEC,           // PAGE_EXECUTE_READ
        0x40 => p.0 |= READ | WRITE | EXEC,   // PAGE_EXECUTE_READWRITE
        0x80 => p.0 |= READ | WRITE | EXEC,   // PAGE_EXECUTE_WRITECOPY
        // 认不出来的组合：给一个保守的 RW，并让调用方的 dump/停止去暴露它
        _ => p.0 |= READ | WRITE,
    }
    p
}

/// 仿真保护位 → Windows 的 `PAGE_*` 编码（[`protect_from_win`] 的反向，数值同样对齐
/// SDK `um/winnt.h`）。必须交回 Windows 的编码而不是我们内部的位图：壳的常见写法是
/// "把 old 存下来，回头再 VirtualProtect(old)"，把内部的 R-X（1|4=5）交出去，
/// 下一次就会被 [`protect_from_win`] 的兜底分支读成 RW —— 一次正常的"还原原保护"
/// 被我们改成"抽掉执行权"，样本随后撞上真机上不存在的访问违例。
pub(crate) fn win_from_protect(p: Protect) -> u32 {
    match (p.read(), p.write(), p.exec()) {
        (false, false, false) => 0x01, // PAGE_NOACCESS
        (true, false, false) => 0x02,  // PAGE_READONLY
        (true, true, false) => 0x04,   // PAGE_READWRITE
        (false, false, true) => 0x10,  // PAGE_EXECUTE
        (true, false, true) => 0x20,   // PAGE_EXECUTE_READ
        (true, true, true) => 0x40,    // PAGE_EXECUTE_READWRITE
        // Windows 没有"只写"和"写+执行"的页面保护，给最接近的可读写形态。
        // 仿真里出现这两种，只可能是内部位图被手工拼出来的，不是真机映射。
        (false, true, false) => 0x04,
        (false, true, true) => 0x40,
    }
}

/// 合成时刻的基准：2026-01-01T00:00:00Z 的 FILETIME（1601-01-01 起的 100ns 计数）。
/// 值由 CPython `(datetime(2026,1,1) - datetime(1601,1,1)).days * 86400 * 10**7` 算出，
/// 不是抄的十六进制魔法数。
const FT_BASE: u64 = 134_116_992_000_000_000;

/// 合成 FILETIME：基准 + 已执行步数，一步恰好推进一个 FILETIME 单位（= 100ns）。
/// **不读墙钟**（引擎不读时钟是 §7.9.1 的前提），因此在一次仿真内单调递增，
/// 且同一输入永远得到同一个值。
///
/// 默认预算 `max_steps = 400_000` 时最大偏移只有 40ms，所以日期部分恒为 2026-01-01
/// —— [`systemtime_from_ft`] 的换算因此不需要历法进位，只算天内。这个前提是这里写死的，
/// 不是"碰巧成立"：要移基准或放大预算，就得同时改那个换算。
pub(crate) fn synthetic_filetime(steps: u64) -> u64 {
    FT_BASE + steps
}

/// FILETIME → SYSTEMTIME（16 字节，8 个 WORD：年/月/星期/日/时/分/秒/毫秒）。
/// 布局对齐 SDK `um/winnt.h`。星期恒为 4 = 星期四（2026-01-01 是星期四，Sunday=0）。
pub(crate) fn systemtime_from_ft(ft: u64) -> [u8; 16] {
    let ms = ft.saturating_sub(FT_BASE) / 10_000;
    let mut out = [0u8; 16];
    let vals: [u64; 8] = [
        2026,                        // wYear
        1,                           // wMonth
        4,                           // wDayOfWeek
        1,                           // wDay
        (ms / 3_600_000) % 24,       // wHour
        (ms / 60_000) % 60,          // wMinute
        (ms / 1_000) % 60,           // wSecond
        ms % 1_000,                  // wMilliseconds
    ];
    for (i, v) in vals.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&(*v as u16).to_le_bytes());
    }
    out
}
