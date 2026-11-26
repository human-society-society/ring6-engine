//! L4 端到端：一份 MASM 写的自解码壳，明文期望由 CPython 独立算出。
//!
//! 这条链跑通了才算"L4 交付"：导入表解析 → VirtualAlloc → 逐字节 XOR 解码 →
//! VirtualProtect(RW→RX) → jmp 进池（OEP 转移）→ 明文执行 → ret 回哨兵。
//! 任何一环靠"宽容"糊过去，取回的字节就不会等于 CPython 那份独立结果。

use r6_emu::emu::{emulate, Halt, Stop, Trigger};
use r6_emu::mem::Fault;
use r6_emu::Budget;
use r6_pe::PeView;

const BIN: &[u8] = include_bytes!("fixtures/selfdecode_x86.bin");
const CTRL: &[u8] = include_bytes!("fixtures/selfdecode_none_x86.bin");
const META: &str = include_str!("fixtures/selfdecode_x86.tsv");
const REP: &[u8] = include_bytes!("fixtures/repfill_x86.bin");
const REP_META: &str = include_str!("fixtures/repfill_x86.tsv");
const ARITH: &[u8] = include_bytes!("fixtures/arith_x86.bin");
const ARITH_META: &str = include_str!("fixtures/arith_x86.tsv");

fn meta_in(meta: &str, key: &str) -> String {
    for line in meta.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut it = line.split('\t');
        if it.next() == Some(key) {
            return it.next().unwrap_or_default().to_string();
        }
    }
    panic!("夹具里没有 {key} —— 重跑 tools/emu_fixtures.py，不要手改这里的期望");
}

fn meta_value(key: &str) -> String {
    meta_in(META, key)
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn run(bytes: &[u8], budget: Budget) -> r6_emu::emu::Outcome {
    let view = PeView::parse(bytes).expect("夹具必须是可解析的 PE");
    emulate(&view, bytes, &budget)
}

/// 期望明文只从夹具元数据取 —— 那份字节由 CPython 独立做一遍 XOR 算出，不是仿真器的输出。
fn want_plain() -> Vec<u8> {
    let want = hex_bytes(&meta_value("plain_hex"));
    assert_eq!(want.len(), 9, "期望明文长度不对");
    want
}

#[test]
fn the_self_decoding_stub_yields_the_bytes_an_independent_computation_predicts() {
    let out = run(BIN, Budget::default());
    let want = want_plain();
    let hit = out
        .dumps
        .iter()
        .find(|d| d.bytes.as_slice() == want.as_slice());
    let Some(d) = hit else {
        let got: Vec<String> = out
            .dumps
            .iter()
            .map(|d| format!("{:02x?}", &d.bytes[..d.bytes.len().min(16)]))
            .collect();
        panic!(
            "没有一块 dump 等于 CPython 独立算出的明文 {}；仿真给出 {} 块：{:?}；停止原因：{}",
            meta_value("plain_hex"),
            out.dumps.len(),
            got,
            out.stop.describe()
        );
    };
    // 哈希也要对得上（同一份明文的另一个表达）
    assert_eq!(
        d.sha256,
        meta_value("plain_sha256"),
        "dump 的 sha256 与独立计算不符"
    );
    assert!(!d.in_image, "解壳产物落在池中，不该被认成文件镜像");
    assert!(d.executed, "被跳转进去执行过的块才算 OEP");
    assert!(!out.anchors().is_empty(), "EmulatedAnchor 必须有构造来源");
    println!(
        "[ok] 脱壳取回 {} 字节，sha256 {}…（步数 {}，API {} 次）",
        d.bytes.len(),
        &d.sha256[..12],
        out.steps,
        out.api_calls.values().sum::<u32>()
    );
}

#[test]
fn the_control_pe_that_decodes_nothing_yields_nothing() {
    // 结构完全相同，入口只有 `ret`。如果这条也产出 dump，上一条的"成功"就毫无信息量。
    let out = run(CTRL, Budget::default());
    assert!(
        out.dumps.is_empty(),
        "对照夹具不该有 dump，实得 {} 块",
        out.dumps.len()
    );
    assert!(out.anchors().is_empty());
    assert!(
        matches!(
            out.stop,
            Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                ..
            }
        ),
        "对照夹具应自然返回，实为 {}",
        out.stop.describe()
    );
    assert_eq!(out.api_calls.len(), 0, "对照夹具不该调用任何 API");
}

#[test]
fn the_protect_upgrade_and_the_oep_transfer_are_both_recorded() {
    let out = run(BIN, Budget::default());
    let up = out
        .triggers
        .iter()
        .find(|t| matches!(t, Trigger::ProtectUpgraded { .. }));
    assert!(
        up.is_some(),
        "VirtualProtect 的 RW→RX 必须被记下来：{}",
        out.stop.describe()
    );
    let oep = out
        .triggers
        .iter()
        .find(|t| matches!(t, Trigger::ControlFlowLeftImage { .. }));
    assert!(oep.is_some(), "控制流进入池中必须被记下来");
    // 顺序也是内容之一：先解完并升权，才可能跳进去
    let idx = |want: fn(&Trigger) -> bool| out.triggers.iter().position(want).unwrap_or(usize::MAX);
    let up_i = idx(|t| matches!(t, Trigger::ProtectUpgraded { .. }));
    let oep_i = idx(|t| matches!(t, Trigger::ControlFlowLeftImage { .. }));
    let alloc_i = idx(|t| matches!(t, Trigger::ApiCall { name, .. } if name == "VirtualAlloc"));
    assert!(
        alloc_i < up_i && up_i < oep_i,
        "事件顺序应为 VirtualAlloc < VirtualProtect < 跳进池中，实为 {alloc_i}/{up_i}/{oep_i}"
    );
    assert!(
        out.api_calls.contains_key("kernel32.dll!VirtualAlloc"),
        "导入表解析出的 API 名字要能查：{:?}",
        out.api_calls.keys().collect::<Vec<_>>()
    );
}

#[test]
fn two_runs_on_the_same_input_are_byte_identical() {
    let a = run(BIN, Budget::default());
    let b = run(BIN, Budget::default());
    assert_eq!(a.stop, b.stop, "同一输入的停止原因必须一致");
    assert_eq!(a.steps, b.steps, "步数必须一致（不读墙钟）");
    let sa: Vec<(u64, String)> = a.dumps.iter().map(|d| (d.va, d.sha256.clone())).collect();
    let sb: Vec<(u64, String)> = b.dumps.iter().map(|d| (d.va, d.sha256.clone())).collect();
    assert_eq!(sa, sb, "dump 的地址与内容必须逐字节可重放");
    assert_eq!(a.triggers, b.triggers);
    assert_eq!(
        entropy_first(&a),
        entropy_first(&b),
        "同一输入的首块熵必须一致"
    );
}

#[test]
fn an_infinite_stub_stops_at_the_instruction_budget_not_the_wall_clock() {
    // 把壳的入口两字节改成 `jmp .`（EB FE）。这条测的是"预算是指令数而不是时间"：
    // 它必须在几步之内确定地停下来，且报的是 Budget，不是"跑完了/没问题"。
    let mut bytes = BIN.to_vec();
    let off = 0x400; // headers_size，见 tools/emu_fixtures.py
    assert_eq!(
        bytes[off], 0x6A,
        "入口第一条指令必须是 2 字节的 push（6A 04），这样 EB FE 才正好盖住它；\
         偏移或首指令变了，这条测试要跟着改"
    );
    bytes[off] = 0xEB;
    bytes[off + 1] = 0xFE;
    let out = run(&bytes, Budget::default());
    match &out.stop {
        Stop::Budget {
            kind, used, limit, ..
        } => {
            assert_eq!(*kind, "steps", "该停在步数预算，实为 {kind}");
            // 逐条执行那条路径停在"步数 == 上限"上；超过上限只该发生在 rep 那种成批推进的指令里
            assert_eq!(
                *used, *limit,
                "逐条执行的死循环必须正好停在上限：{used} vs {limit}"
            );
        }
        other => panic!("死循环应停在步数预算，实为 {}", other.describe()),
    }
    assert!(
        out.stop.needs_dynamic_review(),
        "预算停必须带上【需动态复核】的标记"
    );
    assert!(
        out.stop.is_capability_gap(),
        "预算停也是能力边界：报告要能直接答出'该加预算还是该转 L5'"
    );
    // "不读墙钟"的可检验形式：同一份字节再跑一遍，步数与停机点必须一模一样
    let again = run(&bytes, Budget::default());
    assert_eq!(
        again.steps, out.steps,
        "同一输入两次运行步数不同 => 预算里有时间成分"
    );
    assert_eq!(again.stop, out.stop, "停机原因必须可重放");
}

#[test]
fn an_api_outside_the_closed_set_stops_and_names_it() {
    // 把壳里 `call [0x402100]`（VirtualAlloc 槽）指到一个不存在的名字上：
    // 改导入表里第一个函数名为 GetModuleFileNameA 之外的东西太绕，直接把 ILT 指向
    // 一个我们**没实现**的名字 —— 用 GetStartupInfoA 代替 VirtualAlloc。
    let mut bytes = BIN.to_vec();
    let hint = bytes
        .windows(14)
        .position(|w| w == b"VirtualAlloc\0\0")
        .expect("夹具里有 VirtualAlloc 的名字");
    // 同名长度替换：VirtualQuery -> 不在闭合集里
    let name = b"VirtualQuery\0\0";
    bytes[hint..hint + 14].copy_from_slice(name);
    let out = run(&bytes, Budget::default());
    match &out.stop {
        Stop::Api { name: n, why, .. } => {
            assert_eq!(n, "VirtualQuery", "停下来的原因要点名是哪个 API");
            assert_eq!(*why, "not-in-closed-set");
        }
        other => panic!("未模拟的 API 应停在 Stop::Api，实为 {}", other.describe()),
    }
    assert!(
        !out.stop.needs_dynamic_review(),
        "没实现不等于需要动态复核 —— 这是两种补救"
    );
}

#[test]
fn the_two_import_slots_resolve_to_the_two_names_written_in_the_fixture() {
    // thunk 指向 IMAGE_IMPORT_BY_NAME 的**起点**（那 2 字节 hint 由读的一方跳过）。
    // 这条把生成脚本和 r6-pe 的约定钉在一起：任何一边"预先跳过 hint"，解析出的就是
    // "rtualAlloc" 这种不存在的 API，而脱壳链会在第二个槽位无声断掉 —— 撞过一次。
    let out = run(BIN, Budget::default());
    let want: Vec<String> = meta_value("api_names")
        .split(',')
        .map(|n| format!("kernel32.dll!{n}"))
        .collect();
    let got: Vec<String> = out.api_calls.keys().cloned().collect();
    assert_eq!(got, want, "仿真记下的 API 名必须等于导入表解析出的那两个");
    for (k, v) in &out.api_calls {
        assert_eq!(*v, 1, "{k} 在这份壳里只该被调用一次，实为 {v} 次");
    }
}

#[test]
fn an_invalid_out_pointer_fails_the_api_but_keeps_the_bytes_already_taken() {
    // 把 `push eax`（lpflOldProtect = 真实栈槽）换成 `push ecx`：解码循环结束时 ECX 正好是 0，
    // 于是 lpflOldProtect = NULL。真机上 VirtualProtect 对 NULL 返回 FALSE、**不改保护**、进程继续跑，
    // 所以仿真也必须继续跑，直到样本自己跳进那块没有执行权的池才被拒 —— 停在一条访存异常上
    // 会把"样本传了垃圾指针"记账成"我们不会模拟 VirtualProtect"，还会丢掉已经解出来的字节。
    //
    // 口径在 2026-11-26 变过一次：原来用的是 `push edi`（EDI = 池基址 + 9），靠"池只有 9 字节"
    // 让那个指针落在池外。`VirtualAlloc(9)` 现在按页提交（真机就是一整页），`池基址 + 9`
    // 落在池内、可写、完全合法 —— 那条构造于是悄悄什么也没测。NULL 不依赖池多大。
    let mut bytes = BIN.to_vec();
    let call = bytes
        .windows(6)
        .position(|w| w == [0xFF, 0x15, 0x04, 0x21, 0x40, 0x00])
        .expect("夹具里有 call dword ptr [00402104h]");
    // 调用前紧挨着的 6 个字节是 4 次 push：out-param(1) / 020h(2) / 0009h(2) / ebx(1)
    let out_param_push = call - 6;
    assert_eq!(
        bytes[out_param_push], 0x50,
        "out-param 那条 push 变了，这条测试要跟着改"
    );
    bytes[out_param_push] = 0x51; // push ecx
    // 夹具是 32 位且未声明 NX_COMPAT —— 按 DEP OptIn 语义，真机上它**可以在 RW 池里取指**，
    // 于是"跳进没有执行权的池"这条断言就不再成立（那条规则由 `dep_off_lets_a_pe32_...`
    // 单独钉住）。这里显式打开 NX_COMPAT，让本测试继续钉它真正要钉的事：
    // **VirtualProtect 返回 FALSE ⇒ 保护没变 ⇒ 跳进去必须被拒**。
    let e = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let dllch = e + 24 + 70;
    let v = u16::from_le_bytes(bytes[dllch..dllch + 2].try_into().unwrap());
    bytes[dllch..dllch + 2].copy_from_slice(&(v | 0x0100).to_le_bytes());
    let out = run(&bytes, Budget::default());
    assert!(
        out.triggers
            .iter()
            .any(|t| matches!(t, Trigger::ApiFailed { why, .. } if *why == "bad-out-pointer")),
        "失败的 API 必须留下具名触发器，实为 {:?}",
        out.triggers
    );
    assert!(
        !out.triggers
            .iter()
            .any(|t| matches!(t, Trigger::ProtectUpgraded { .. })),
        "VirtualProtect 已经 FALSE 了，再升执行权就是我们替样本编轨迹"
    );
    assert!(
        matches!(
            out.stop,
            Stop::Memory {
                fault: Fault::ExecDenied { .. },
                ..
            }
        ),
        "应停在\"跳进没有执行权的池\"，实为 {}",
        out.stop.describe()
    );
    let want = want_plain();
    assert!(
        out.dumps.iter().any(|d| d.bytes == want),
        "此前由样本自己写入的字节不该因为后面一步失败而被丢掉：{} 块",
        out.dumps.len()
    );
    assert!(
        out.dumps.iter().all(|d| !d.executed),
        "执行权没升上来，就不该有任何一块被标记成执行过"
    );
}

#[test]
fn rep_movsb_then_backward_rep_stosd_lands_where_the_manual_says() {
    // 这份夹具专门钉三条"写反了也照样能跑"的语义：
    // `rep movsb` 两个指针同向递增、`std` 之后 `rep stosd` 每写一个 dword **递减 4**、`cld` 复位。
    // DF 的极性今天真的写反过一次，症状是 ESI/EDI 一路走出镜像、停在池下面的未映射地址上；
    // 而"两个指针都动"错过时更隐蔽 —— 取回的块会变成"隔一个位置才是明文"的畸形数据。
    let out = run(REP, Budget::default());
    let want = hex_bytes(&meta_in(REP_META, "plain_hex"));
    assert_eq!(
        want.len() as u64,
        meta_in(REP_META, "pool_len").parse::<u64>().unwrap(),
        "期望池长度不对"
    );
    let Some(d) = out.dumps.iter().find(|x| x.bytes == want) else {
        let got: Vec<String> = out
            .dumps
            .iter()
            .map(|x| format!("{:02x?}", &x.bytes[..x.bytes.len().min(24)]))
            .collect();
        panic!(
            "没有一块 dump 等于 CPython 独立铺出的池；仿真给出 {} 块：{got:?}；停止原因：{}",
            out.dumps.len(),
            out.stop.describe()
        );
    };
    assert_eq!(
        d.sha256,
        meta_in(REP_META, "plain_sha256"),
        "池的 sha256 与独立铺出的不符"
    );
    assert!(d.executed, "跳进池执行过才算 OEP");
    assert!(!d.in_image, "池不是文件镜像");
    // 尾部那 16 个 0xCC 是"退着写"的证据（EDI 从 64 起递减 4 写四次 → 覆盖 52..67）：
    // 方向写反就不是这个落点，而字节错了 16 个位置也不会让仿真报错，只会让后面的 S2 复扫扫错东西。
    assert_eq!(
        &d.bytes[52..68],
        vec![0xCCu8; 16].as_slice(),
        "退着写的 16 字节不在期望位置"
    );
    assert_eq!(d.bytes[68..], vec![0u8; 4], "没被写过的尾部必须还是全零");
    assert!(
        out.steps > 0x40,
        "REP 的每次重复都要计入步数预算（一条指令不该只花一步），实为 {}",
        out.steps
    );
    assert!(
        matches!(
            out.stop,
            Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                ..
            }
        ),
        "明文执行到 ret 应自然回到哨兵，实为 {}",
        out.stop.describe()
    );
}

#[test]
fn an_oversized_rep_stops_before_copying_instead_of_copying_less_and_continuing() {
    // 夹具里那条 `rep movsb` 要求拷 0x40 字节。字节上限给 16 时，正确做法是**停下并说清是哪条上限**；
    // 错误做法是"少拷 16 字节然后接着跑" —— 交回的是一份被我们自己截短的产物，
    // 复扫看着完全正常，谁也想不到它比真机上的少。
    let small = Budget {
        max_rep_bytes: 16,
        ..Budget::default()
    };
    let out = run(REP, small);
    match &out.stop {
        Stop::Budget {
            kind, used, limit, ..
        } => {
            assert_eq!(*kind, "rep_bytes", "该停在 rep 的字节上限，实为 {kind}");
            assert_eq!(
                (*used, *limit),
                (0x40, 16),
                "报出来的数要能对上这次要求拷贝的字节数"
            );
        }
        other => panic!("超限 rep 必须停在预算上，实为 {}", other.describe()),
    }
    assert!(
        out.dumps.is_empty(),
        "还没动手就该停，交出半截池等于伪造产物"
    );
    assert!(out.stop.needs_dynamic_review());

    // 同一份夹具把计次改成 1 MiB。**口径在 2026-11-26 变了**：
    //
    // 原来这里断言"字节上限没超，所以步数上限先超"。那个结论建立在"rep 不看地址空间"上。
    // 现在 rep 的执行范围由地址空间决定：真机上 `VirtualAlloc(0x48)` 提交的是**一整页**，
    // 1 MiB 的 `rep movsb` 会在写到池块的第一页边界时缺页崩溃 —— 轮不到我们的步数预算。
    //
    // 所以这里断言的是那个**具名的缺页**：它必须被记成访存边界（样本的地址空间事实），
    // 而不是被记成我们的预算。
    //
    // 步数预算（`kind: "steps"`）这一格的覆盖本轮**没有**补回来：页对齐之后要构造
    // "地址空间够大 + 计数超步数"的夹具，得改 `tools/emu_fixtures.py` 重新生成 PE。
    // 这条例外登记在 `docs/L4-L5-L6与行为链-分层规格与当次读数-2026-11-26.md` §2.9。
    let mut bytes = REP.to_vec();
    let at = bytes
        .windows(7)
        .position(|w| w == [0xB9, 0x40, 0, 0, 0, 0xF3, 0xA4])
        .expect("夹具里有 mov ecx,40h 紧跟 rep movsb");
    bytes[at + 1..at + 5].copy_from_slice(&0x10_0000u32.to_le_bytes());
    let out = run(&bytes, Budget::default());
    match &out.stop {
        Stop::Memory {
            fault: Fault::Unmapped { .. },
            ..
        } => {}
        other => panic!(
            "1 MiB 的 rep movsb 应当撞在池块的页边界上（真机在此缺页），实为 {}",
            other.describe()
        ),
    }
    assert!(
        !out.stop.is_capability_gap(),
        "撞页边界是样本的地址空间事实，不该记成我们的能力缺口"
    );
}

#[test]
fn the_arithmetic_edge_cases_produce_the_results_an_independent_model_computes() {
    // 这条测的是**结果面**。解码对账只钉得住长度与助记符，钉不住"0 - 1 该等于多少"，
    // 而今天的三个真 bug 全在结果面：`dec ecx` 算成空转、DF 极性写反、
    // 减法下溢在 debug 构建里直接 panic（真实语料扫描撞上的那条）。
    let out = run(ARITH, Budget::default());
    assert!(
        matches!(
            out.stop,
            Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                ..
            }
        ),
        "一串边界运算不该在任何一条上停住，实为 {}",
        out.stop.describe()
    );
    let want = hex_bytes(&meta_in(ARITH_META, "plain_hex"));
    assert_eq!(want.len(), 4, "期望是池里那 4 个字节");
    // 这条同时钉住"池 dump 收在样本申请的长度上"：`VirtualAlloc(4)` 按页提交
    // （region 有 0x1000 字节），但 dump 必须只交这 4 个字节 —— 多交 4092 个零
    // 会让取回块的哈希再也对不上原件。长度判定见 `Mem::dump_candidates` 的池分支。
    let Some(d) = out.dumps.iter().find(|x| x.bytes == want) else {
        let got: Vec<String> = out
            .dumps
            .iter()
            .map(|x| format!("{:02x?}", x.bytes))
            .collect();
        panic!(
            "池里没有独立模型算出的那 4 个字节（小端 {}）；仿真给出 {} 块：{got:?}",
            meta_in(ARITH_META, "result_hex_le"),
            out.dumps.len()
        );
    };
    assert_eq!(
        d.sha256,
        meta_in(ARITH_META, "plain_sha256"),
        "结果的 sha256 与独立模型不符"
    );
    assert!(
        !d.executed,
        "这块只是被写入、没被跳进去执行 —— executed 必须如实为 false"
    );
    assert!(!d.in_image, "池不属于文件镜像");
    // 按 u32 读回来也要等于模型给的整数：这一条顺手把字节序钉住
    let u = u32::from_le_bytes(d.bytes[..4].try_into().unwrap());
    assert_eq!(
        u as u64,
        meta_in(ARITH_META, "result_u32").parse::<u64>().unwrap(),
        "小端读回的整数不等于独立模型的结果"
    );
}

/// 自读那份夹具：壳把 GetFileSize / ReadFile / SetFilePointer(Ex) 各调一遍，
/// 结果全落在 VirtualAlloc 的池里。期望池内容由 CPython 独立铺出。
const FR: &[u8] = include_bytes!("fixtures/fileread_x86.bin");
const FR_META: &str = include_str!("fixtures/fileread_x86.tsv");

#[test]
fn the_self_read_arms_return_what_the_file_actually_contains() {
    let out = run(FR, Budget::default());
    let want = hex_bytes(&meta_in(FR_META, "plain_hex"));
    assert_eq!(want.len(), 0x80, "池期望必须是 128 字节");
    let Some(d) = out.dumps.iter().find(|d| d.bytes.len() == want.len()) else {
        let got: Vec<usize> = out.dumps.iter().map(|d| d.bytes.len()).collect();
        panic!(
            "自读夹具没交出 128 字节的池；仿真给出 {} 块 {got:?}，停止原因：{}",
            out.dumps.len(),
            out.stop.describe()
        );
    };
    if d.bytes != want {
        let at = d.bytes.iter().zip(&want).position(|(g, w)| g != w).unwrap();
        panic!(
            "池在第 {at:#04x} 字节与独立期望不符：仿真 {:02x}，期望 {:02x}（这一步的语义见夹具头部反汇编）",
            d.bytes[at], want[at]
        );
    }
    assert_eq!(d.sha256, meta_in(FR_META, "plain_sha256"));
    let u32_at = |o: usize| u32::from_le_bytes(d.bytes[o..o + 4].try_into().unwrap()) as u64;
    let len = FR.len() as u64;

    // ②从头读的 16 字节，必须就是这份文件自己的头 16 字节
    assert_eq!(
        &d.bytes[0x00..0x10],
        &FR[..16],
        "ReadFile 该返回文件开头那些字节"
    );
    assert_eq!(u32_at(0x10), 16, "实读字数");
    assert_eq!(u32_at(0x18), len, "GetFileSize 低 32 位 = 文件长度");
    assert_eq!(u32_at(0x1C), 0, "GetFileSize 高 32 位写出参");
    // ⑥游标已在文件尾：读到 0 个字节是**成功**，且缓冲区一个字节都不许动
    assert_eq!(&d.bytes[0x20..0x30], &[0xAAu8; 16], "越尾的读不许碰缓冲区");
    assert_eq!(u32_at(0x30), 0, "越尾读到的字数必须是 0");
    assert_eq!(u32_at(0x34), 1, "读到 0 个字节仍是 TRUE");
    // ④倒退到文件头之前：失败码 + **不写出参**（那个槽还是预填的哨兵）
    assert_eq!(
        u32_at(0x38),
        0xFFFF_FFFF,
        "非法倒退必须返回 INVALID_SET_FILE_POINTER"
    );
    assert_eq!(u32_at(0x3C), 0x5555_5555, "失败时一个出参字节都不许写");
    // ⑤⑦两个相似原型的返回值类型不同：非 Ex 给新位置，Ex 给 BOOL
    assert_eq!(u32_at(0x40), len, "SetFilePointer 返回新位置的低 32 位");
    assert_eq!(u32_at(0x44), 0, "新位置的高 32 位");
    let newpos = u64::from_le_bytes(d.bytes[0x48..0x50].try_into().unwrap());
    assert_eq!(newpos, len - 8, "SetFilePointerEx 的 8 字节出参");
    assert_eq!(u32_at(0x50), 1, "SetFilePointerEx 返回 BOOL，不是新位置");
    // ⑧只剩 8 字节时要求 16：读到 8 个，越界那 8 个必须还是 0
    assert_eq!(u32_at(0x54), 8, "实读字数必须是还剩的字节数");
    assert_eq!(
        &d.bytes[0x58..0x60],
        &FR[FR.len() - 8..],
        "读回来的应是文件最后 8 字节"
    );
    assert_eq!(&d.bytes[0x60..0x68], &[0u8; 8], "不许填满请求的差额");
    assert_eq!(u32_at(0x68), 1, "读到 8 个也是 TRUE");

    // 调用次数也是断言的一部分：少一次就等于那一步压根没跑
    for (name, n) in [
        ("VirtualAlloc", 1),
        ("VirtualProtect", 1),
        ("GetFileSize", 1),
        ("ReadFile", 3),
        ("SetFilePointer", 2),
        ("SetFilePointerEx", 1),
    ] {
        let key = format!("kernel32.dll!{name}");
        assert_eq!(out.api_calls.get(&key).copied(), Some(n), "{name} 调用次数");
    }
    assert!(
        !out.triggers
            .iter()
            .any(|t| matches!(t, Trigger::IoRefused { .. })),
        "hFile = INVALID_HANDLE_VALUE 在真机上就是\"这份文件自己\"，不该被拒绝"
    );
    assert!(
        matches!(
            out.stop,
            Stop::Halted {
                halt: Halt::ReturnedToSentinel,
                ..
            }
        ),
        "停在哨兵才算这条链跑完，实为 {}",
        out.stop.describe()
    );
}

fn entropy_first(o: &r6_emu::emu::Outcome) -> Option<u16> {
    o.dumps.first().map(|d| d.entropy_permille)
}

// ===== 32 位 TEB 的段相对寻址（P0-4 量测发现）=====
// 量测 277 件真实恶意样本时，`memory_fault@low` 的 37 件全部倒在
// `push dword ptr fs:[0]` / `mov ecx, fs:[edx]`（edx=0）上 —— 故障地址精确是 0、12、32。
// 根因是 `addr_of` 只给 gs 加 TEB 基址，把 32 位的 fs 当成纯偏移，于是每一个装 SEH 链的
// 函数入口都踩空。这两份夹具把不变量钉住，且**成对**：光修"不报错"是不够的，
// 必须还能对 TEB 之外的偏移继续报未映射，否则就是靠把一切映射掉混过去。

const TEB: &[u8] = include_bytes!("fixtures/tebseg_x86.bin");
const TEB_OUT: &[u8] = include_bytes!("fixtures/tebseg_out_x86.bin");

#[test]
fn the_32_bit_teb_is_reachable_and_writable_through_the_fs_segment() {
    let o = run(TEB, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "fs:[0x30] / fs:[0] 必须解析到伪造的 TEB，且 fs:[0] 必须写得进（真机 TEB 是          PAGE_READWRITE，MSVC 每个带 __try 的函数入口都 `mov fs:[0], eax` 装 SEH 链），         实际停 {:?}",
        o.stop
    );
    // 跑完 = 两读一写都成功。退化的两种形态分别对应两句断言：
    //   * fs 当纯偏移  → Unmapped { va: 0 }            （上面那条会原样打印出来）
    //   * TEB 建成只读 → Denied { protect: Protect(1), need: "write" }
    assert_eq!(o.instructions_decoded, 4, "两条 mov 读 + 一条 mov 写 + 一条 ret");
}

#[test]
fn an_fs_relative_read_outside_the_teb_still_faults() {
    // 对照：偏移远在 TEB 之外。修好段基址不能让这一份也跑通 ——
    // 否则"能访问 fs"就变成了"fs 指向的地方全都能访问"，那是在编地址空间。
    let o = run(TEB_OUT, Budget::default());
    match o.stop {
        Stop::Memory {
            fault: Fault::Unmapped { .. },
            ..
        } => {}
        other => panic!("TEB 之外的 fs 相对读必须仍然报未映射，实际停 {other:?}"),
    }
}

// P0-4：32 位 STARTUPINFO 的栈边界。sizeof(STARTUPINFOA/W) 在 x86 都是 68、x64 都是 104，
// 只跟指针宽度有关，跟 A/W 的字符编码无关。按 W=104 写会把调用方 [ebp+4] 的返回地址
// 盖成 0，量测里表现为 `ret` 到 0 后 `Unmapped{va:0,len:1}`，伪装成"样本越界"。
const STARTUP: &[u8] = include_bytes!("fixtures/startupinfo_x86.bin");

#[test]
fn get_startup_info_w_does_not_overrun_a_32_bit_stack_slot() {
    let o = run(STARTUP, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "调用方留了 68 字节栈槽，GetStartupInfoW 不得写 104 字节盖掉返回地址，实际停 {:?}",
        o.stop
    );
    assert_eq!(o.instructions_decoded, 9, "push/mov/sub/lea/push/call/mov/pop/ret");
}

// P0-4：GetProcAddress 的 lpProcName 判据。Win32 规定 HIWORD(name)==0（p<0x10000）
// 才是序号；原实现判反了，x86 的字符串指针全被当成序号，名字读成空串。
const GETPROC: &[u8] = include_bytes!("fixtures/getprocaddr_x86.bin");

#[test]
fn get_proc_address_reads_a_32_bit_name_pointer_as_a_string() {
    // 这条夹具原本断言"停在具名的动态解析边界"。现在解析**成功**了：
    // 导入表外的名字会拿到一个稳定桩地址，样本继续执行 —— 那才是真机的形态
    // （`GetProcAddress` 失败返回 NULL，成功返回函数地址，两种都不会让进程停）。
    //
    // 判据从"停在哪"改成"名字有没有被正确读出来"：证据里的 name 必须是 `hello`，
    // 不是空串、也不是 `#<序号>` —— 那正是当年 HIWORD 判反时的症状。
    // 桩地址本身由下一条 `stub_addresses_are_stable_and_distinct` 钉。
    let o = run(GETPROC, Budget::default());
    assert!(
        !matches!(&o.stop, Stop::Api { why, .. } if *why == "dynamic-resolve-unknown"),
        "导入表外的名字不该再停在 API 边界，实际 {o:?}"
    );
    let named = o
        .triggers
        .iter()
        .any(|t| matches!(t, Trigger::DynamicResolve { name } if name == "hello"));
    assert!(
        named,
        "动态解析的名字必须读出来并留下证据，实际 triggers={:?}",
        o.triggers
    );
}

// P0-4：VB6 入口归"不可仿真"，不归 API 缺口。样本逻辑由 msvbvm60.dll 调度，
// 不在 PE 的本机指令里 —— 这与 .NET 的 IL 同类，补 closed-set 补不出来。
const VB6: &[u8] = include_bytes!("fixtures/vb6_entry_x86.bin");

#[test]
fn a_vb6_runtime_entry_is_not_an_api_gap() {
    let o = run(VB6, Budget::default());
    match &o.stop {
        Stop::NotEmulable { name, why, .. } => {
            assert_eq!(*name, "VB6/MSVBVM runtime", "实际 {o:?}");
            assert!(why.contains("入口在运行库"), "实际 {o:?}");
            assert!(o.stop.needs_dynamic_review(), "运行库入口应标需动态复核");
        }
        other => panic!("VB6 入口必须归 not_emulable，实际停 {other:?}"),
    }
}

// P0-4 / decode_gap：BT/BTS/BTR/BTC（20 件恶意样本停在这里）。
// 期望值由 CPython 按 Intel SDM 独立算：寄存器形式偏移按 32 取模，
// 内存形式**不取模**（偏移 65 -> 前进 2 个 dword、余 1 位）。
const BITTEST: &[u8] = include_bytes!("fixtures/bittest_x86.bin");
const BITTEST_META: &str = include_str!("fixtures/bittest_x86.tsv");

#[test]
fn bit_test_family_flags_and_results_match_an_independent_computation() {
    let o = run(BITTEST, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "bt/bts/btr/btc 系列必须跑完，实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(BITTEST_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(
        &got[..want.len()],
        &want[..],
        "位测试结果必须等于 CPython 独立算出的 {:02x?}，实际 {:02x?}",
        want,
        &got[..want.len()]
    );
}

// P0-4 / decode_gap：XGETBV（12 件恶意样本停在这里）。
// MSVC 的 `__isa_available` 先问 CPUID 有没有 AVX，再用 XGETBV 问 OS 有没有使能
// AVX 状态。我们这台机器声明 XCR0 = 0x3（x87+SSE，AVX 位不置），
// 于是判据 `(XCR0 & 6) == 6` 为假、走 SSE 分支。期望值由 CPython 按同一判据独立算。
const XGETBV: &[u8] = include_bytes!("fixtures/xgetbv_x86.bin");
const XGETBV_META: &str = include_str!("fixtures/xgetbv_x86.tsv");

#[test]
fn xgetbv_reports_a_machine_without_avx_enabled() {
    let o = run(XGETBV, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "xgetbv 必须能执行（MSVC 运行库启动时就会发它），实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(XGETBV_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(
        &got[..want.len()],
        &want[..],
        "XCR0=0x3 ⇒ __isa_available 必须走 SSE 分支；若这里变成 22220000，\
         说明有人把 XCR0 改成了宣称有 AVX —— 先解释这台机器怎么执行 VEX 指令"
    );
}

// P0-4 / decode_gap：IDIV（`F7 /7` 原本被当成"无定义子编码"直接拒绝）。
// 商向零取整、余数与被除数同号 —— 与 DIV 的差别不只是符号，余数符号也不同。
const IDIV: &[u8] = include_bytes!("fixtures/idiv_x86.bin");
const IDIV_META: &str = include_str!("fixtures/idiv_x86.tsv");

#[test]
fn idiv_uses_signed_semantics_not_the_unsigned_div_path() {
    let o = run(IDIV, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "idiv 必须跑完，实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(IDIV_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(
        &got[..want.len()],
        &want[..],
        "IDIV 结果必须是 q1,r1,q2,r2 = -3,-1,-3,+1（CPython 独立算）；\
         若走到无符号 DIV 路径，-7/2 会变成极大的正商"
    );
}

// P0-4 / decode_gap：SSE 位逻辑面（6 件恶意样本停在 `xorps xmm15,xmm15` 这类清零惯用法上）。
// 只做逐字节位运算 + MOVUPS 的 16 字节搬运：没有舍入、没有 MXCSR 标志、没有对齐要求。
// 期望字节由 CPython 用同一份 payload 独立算（andnps 取反的是**目的**操作数）。
const SSE: &[u8] = include_bytes!("fixtures/sse_logic_x86.bin");
const SSE_META: &str = include_str!("fixtures/sse_logic_x86.tsv");

#[test]
fn sse_bitwise_ops_match_an_independent_computation() {
    let o = run(SSE, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "xorps/andps/orps/andnps + movups 必须能跑完，实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(SSE_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(
        &got[..want.len()],
        &want[..],
        "三段 16 字节结果必须与 CPython 独立算的一致；\
         第三段若变成 (~src)&dst 说明 andnps 的取反对象写反了"
    );
}

// P0-4 / decode_gap：x87 **只**建模控制字（2 件样本停在 fnstcw）。
// fldcw 装什么，fnstcw 就必须读回什么 —— 这一对自洽是唯一的断言，
// 不代表"支持 x87"：ST(i)/状态字/tag word 一概没有。
const X87CW: &[u8] = include_bytes!("fixtures/x87cw_x86.bin");
const X87CW_META: &str = include_str!("fixtures/x87cw_x86.tsv");

#[test]
fn x87_control_word_survives_a_load_store_pair() {
    let o = run(X87CW, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "fldcw/fnstcw 必须跑完，实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(X87CW_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(
        &got[..want.len()],
        &want[..],
        "fldcw 装 027Fh 之后 fnstcw 必须读回 027Fh；\
         若读到复位值 037Fh，说明控制字根本没被保存"
    );
}

// P0-4 / decode_gap：SALC（未公开的 D6）。
const SALC: &[u8] = include_bytes!("fixtures/salc_x86.bin");
const SALC_META: &str = include_str!("fixtures/salc_x86.tsv");

#[test]
fn salc_materialises_the_carry_flag() {
    let o = run(SALC, Budget::default());
    assert!(
        matches!(o.stop, Stop::Halted { .. }),
        "salc 必须能执行（32 位下是真实指令），实际停 {:?}",
        o.stop
    );
    let want = hex_bytes(&meta_in(SALC_META, "plain_hex"));
    let got = o
        .dumps
        .iter()
        .find(|d| d.executed || !d.in_image)
        .map(|d| d.bytes.clone())
        .expect("必须有池块");
    assert_eq!(&got[..want.len()], &want[..], "CF=1 -> FFh，CF=0 -> 00h");
}
