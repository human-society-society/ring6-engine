//! L4 自己的单元对账：地址空间、权限、宽度、停机分类。
//!
//! 这一层写错了**不会报错**，只会让取回的字节变成"我们造的"而不是"样本解出来的"，
//! 而后者一旦进入 S2 复扫，就是一份看着完整、实际上不存在的证据。所以下面每条断言都
//! 按"如果这条规则写反了会看到什么"来写，而不是按"函数返回了什么"来写。

use crate::decode::{DecodeError, Width};
use crate::emu::{Halt, Stop};
use crate::mem::{layout, Budget, Fault, Mem, Protect, RegionKind, EXEC, READ, WRITE};

fn budget() -> Budget {
    Budget::default()
}

/// 32 位规范布局的一块地址空间（镜像区按装载后的样子给 RW：`.text` 的差分就是脱壳产物）。
fn mem32(image_size: u64) -> Mem {
    let ly = layout(false, 0x0040_0000, image_size, &budget()).expect("32 位规范布局");
    let mut m = Mem::new(ly, vec![0u8; image_size as usize]);
    m.set_protect(ly.image_base, image_size, Protect(READ | WRITE))
        .unwrap();
    m
}

#[test]
fn the_address_space_never_overlaps_itself() {
    // 撞保留区的声明基址必须退回规范基址。算出一张"栈压在镜像上"的图不会报错，
    // 但每一次解壳写都在污染镜像自己，而 dump 看起来仍然"有内容"。
    let hostile: [u64; 7] = [
        0,
        0x1234,
        0x00FF_F000,
        0x0100_0000,
        0x7ff0_0000,
        0x7fff_ffff,
        u64::MAX,
    ];
    for base in hostile {
        match layout(false, base, 0x2000, &budget()) {
            Ok(l) => {
                assert!(
                    l.image_base + l.image_size <= l.stack_base,
                    "镜像压到栈：{l:?}（声明 {base:#x}）"
                );
                assert!(
                    l.stack_base + l.stack_size <= l.pool_base,
                    "栈压到池：{l:?}（声明 {base:#x}）"
                );
                assert!(
                    l.pool_base < l.pool_end && l.pool_end <= l.peb,
                    "池与系统区重叠：{l:?}（声明 {base:#x}）"
                );
                assert!(
                    l.sp_init >= l.stack_base && l.sp_init < l.stack_base + l.stack_size,
                    "SP 初值不在栈内：{l:?}（声明 {base:#x}）"
                );
                assert_eq!(l.image_base % 0x1_0000, 0, "基址未对齐：{l:?}");
            }
            Err(f) => assert!(
                matches!(f, Fault::Budget { .. } | Fault::Unmapped { .. }),
                "布局失败也要说清是哪一类：{f:?}"
            ),
        }
    }
    // 声明值合理时**必须尊重**：加壳 stub 里到处是 `mov esi, 0x00402000` 这种硬编码自身地址的指令，
    // 换基址就等于改了它的程序。
    assert_eq!(
        layout(false, 0x0040_0000, 0x1000, &budget())
            .unwrap()
            .image_base,
        0x0040_0000
    );
    assert_eq!(
        layout(true, 0x0001_4000_0000, 0x1000, &budget())
            .unwrap()
            .image_base,
        0x0001_4000_0000
    );
    // 超预算的镜像不许布局：全盘扫描不能被一个假 SizeOfImage 拖死
    assert!(layout(false, 0x0040_0000, budget().max_image_bytes + 1, &budget()).is_err());
    assert!(layout(false, 0x0040_0000, 0, &budget()).is_err());
}

#[test]
fn changing_protection_cannot_make_taken_bytes_disappear() {
    // 就地解码 64 字节，然后把**中间一段**改成 RX。写日志按"区域基址 + 区内偏移"记，
    // 拆区一发生，旧基址就不存在了 —— 不重挂的话这段产物会从取回列表里凭空消失，
    // 而症状是"这个样本什么都没解出来"，看起来完全像是样本的错。
    let mut m = mem32(0x2000);
    let img = m.layout.image_base;
    m.write(img + 0x100, &[0xE9u8; 0x40], &budget())
        .expect("RW 镜像区可写");
    m.set_protect(img + 0x120, 0x40, Protect(READ | EXEC))
        .unwrap();
    assert_eq!(
        m.protect_of(img + 0x120),
        Some(Protect(READ | EXEC)),
        "本段权限没改对"
    );
    assert_eq!(
        m.protect_of(img + 0x100),
        Some(Protect(READ | WRITE)),
        "前段权限被连带改了"
    );
    let cands = m.dump_candidates(&budget());
    let hit = cands
        .iter()
        .find(|c| c.va == img + 0x120)
        .unwrap_or_else(|| {
            panic!(
                "拆出去的 RX 段没有被交回：{:?}",
                cands
                    .iter()
                    .map(|c| (c.va, c.bytes.len()))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(hit.bytes.len(), 0x20, "本段该交回落在它里面的那 32 字节");
    assert!(
        hit.bytes.iter().all(|b| *b == 0xE9),
        "交回的字节不是解码结果"
    );
    assert!(hit.in_image, "镜像里的产物要能被认成镜像里的");
}

#[test]
fn a_carved_pool_piece_keeps_its_history() {
    // 池里的"整块交回"判据是 written || executed。拆段时把本段这两个标志清成 false，
    // 就等于宣布"这段内存没被样本碰过" —— 而它恰恰是脱壳产物本身。
    let mut m = mem32(0x1000);
    let p = m.alloc(0x100, Protect(READ | WRITE), &budget()).unwrap();
    m.write(p + 0x10, b"decoded-code", &budget()).unwrap();
    m.set_protect(p + 0x40, 0x20, Protect(READ | EXEC)).unwrap();
    let c = m.dump_candidates(&budget());
    let got: Vec<(u64, usize)> = c.iter().map(|x| (x.va, x.bytes.len())).collect();
    assert!(c.iter().any(|x| x.va == p), "前段没了：{got:?}");
    assert!(
        c.iter().any(|x| x.va == p + 0x40),
        "本段丢了 written 历史：{got:?}"
    );
    assert!(c.iter().any(|x| x.va == p + 0x60), "后段也应交回：{got:?}");
    let first = c.iter().find(|x| x.va == p).unwrap();
    assert_eq!(
        &first.bytes[0x10..0x1C],
        b"decoded-code",
        "取回的字节错位了"
    );
    assert!(!first.in_image, "池不属于文件镜像");
}

#[test]
fn nearby_writes_coalesce_but_distant_ones_stay_separate() {
    // 合并容差 16 字节决定"一次解壳的几十个小片段会不会变成几十块 dump"。
    // 容差本身不是正确性，但必须钉住：哪天有人顺手把它改成 4096，
    // 取回列表就会把从没写过的区域也当成产物交出去。
    let mut m = mem32(0x2000);
    let img = m.layout.image_base;
    m.write(img + 0x100, b"aaaa", &budget()).unwrap();
    m.write(img + 0x108, b"bbbb", &budget()).unwrap();
    m.write(img + 0x400, b"cccc", &budget()).unwrap();
    // 镜像区要有执行权才会按写日志交回（池外区域走这条路），所以把两次写都圈进同一段 RX
    m.set_protect(img + 0x100, 0x304, Protect(READ | EXEC))
        .unwrap();
    let c = m.dump_candidates(&budget());
    assert_eq!(
        c.len(),
        2,
        "近处该合并、远处该分开：{:?}",
        c.iter().map(|x| (x.va, x.bytes.len())).collect::<Vec<_>>()
    );
    let near = c.iter().find(|x| x.va == img + 0x100).expect("近处那块");
    assert_eq!(
        near.bytes.len(),
        12,
        "相隔 8 字节的两次写该并成 0x100..0x10B 一块"
    );
    assert_eq!(&near.bytes[..4], b"aaaa");
    assert_eq!(&near.bytes[8..12], b"bbbb");
    let far = c.iter().find(|x| x.va == img + 0x400).expect("远处那块");
    assert_eq!(&far.bytes[..4], b"cccc");
}

#[test]
fn a_denied_access_is_an_error_not_a_shrug() {
    // "写只读节就当没事发生"是这一层最典型的宽容失效：仿真继续跑，最后交出一块真机上取不到的内存。
    let mut m = mem32(0x1000);
    let img = m.layout.image_base;
    m.set_protect(img, 0x1000, Protect(READ)).unwrap();
    assert!(
        matches!(m.write(img + 8, b"x", &budget()), Err(Fault::Denied { .. })),
        "写只读页必须报错"
    );
    assert!(
        matches!(m.fetch(img + 8, 4), Err(Fault::ExecDenied { .. })),
        "无执行权取指必须报错"
    );
    m.set_protect(img, 0x1000, Protect(READ | EXEC)).unwrap();
    assert!(
        matches!(m.read_n(img + 0x1000, 4), Err(Fault::Unmapped { .. })),
        "未映射地址必须报错"
    );
    // 池是 RW：可以写，但不能取指
    let p = m.alloc(0x40, Protect(READ | WRITE), &budget()).unwrap();
    assert!(
        matches!(m.fetch(p, 4), Err(Fault::ExecDenied { .. })),
        "RW 池不该取得到指令"
    );
    m.write(p, b"\x90\x90", &budget()).unwrap();
    // 横跨两个区域的一条写：真实 CPU 会在这里 #PF，我们也必须在这里停
    m.set_protect(p + 0x20, 0x20, Protect(READ | EXEC)).unwrap();
    assert!(
        matches!(
            m.write(p + 0x1C, b"12345678", &budget()),
            Err(Fault::Straddle { .. })
        ),
        "跨区写必须报错"
    );
}

#[test]
fn exec_upgrade_is_read_off_the_bits_not_the_api_name() {
    // RW→RX 是 §7.8.2 的脱壳信号；判据只能来自保护位，不能来自"样本调了 VirtualProtect"。
    assert!(Protect::upgrades_exec(
        Protect(READ | WRITE),
        Protect(READ | EXEC)
    ));
    assert!(Protect::upgrades_exec(
        Protect(READ | WRITE),
        Protect(READ | WRITE | EXEC)
    ));
    assert!(
        !Protect::upgrades_exec(Protect(READ | EXEC), Protect(READ | EXEC)),
        "同权不是升级"
    );
    assert!(
        !Protect::upgrades_exec(Protect(READ | EXEC), Protect(READ | WRITE | EXEC)),
        "执行权本来就有，只是补了写权限 —— 报成脱壳信号就是假阳性"
    );
    assert!(
        !Protect::upgrades_exec(Protect(READ | WRITE | EXEC), Protect(READ | WRITE)),
        "降权更不是"
    );
    assert!(
        !Protect::upgrades_exec(Protect(READ), Protect(WRITE)),
        "只加写权限不该被报成脱壳信号"
    );
    // tag() 用位组合判定。曾经写成 `match self.0 { READ => … }`：常量在模式位置是**绑定**，
    // 第一条臂会吞掉所有值，后面的臂全部不可达。这几行就是把那个坑填平的证据。
    assert_eq!(Protect(READ | WRITE).tag(), "RW-");
    assert_eq!(Protect(READ | EXEC).tag(), "R-X");
    assert_eq!(Protect(READ | WRITE | EXEC).tag(), "RWX");
    assert_eq!(Protect::none().tag(), "---");
}

#[test]
fn widths_wrap_and_sign_extend_at_the_bit_the_manual_says() {
    assert_eq!(Width::W8.wrap(0x1FF), 0xFF);
    assert_eq!(Width::W16.signed(0x8000), -32768);
    assert_eq!(Width::W16.signed(0x7FFF), 32767);
    assert_eq!(Width::W32.signed(0xFFFF_FFFF), -1);
    assert_eq!(Width::W64.signed(u64::MAX), -1);
    assert_eq!(Width::W32.top_bit(), 0x8000_0000);
    assert_eq!(Width::W8.bits(), 8);
    // MOVSX r32, r/m16：先按**源**宽度做符号解释，再让目的宽度包住它。
    // 拿目的宽度去解释源值就是把 0x8000 当成正数 —— 一个符号错了的跳转偏移，
    // 症状是"跳进 OEP"变成"跳进镜像外面"，停下来看着像样本越界。
    let src16 = Width::W16.wrap(0xFFFF_8000);
    assert_eq!(Width::W16.signed(src16), -32768);
    assert_eq!(
        Width::W32.wrap(Width::W16.signed(src16) as u64),
        0xFFFF_8000
    );
    assert_eq!(
        Width::W32.signed(src16),
        32768,
        "这就是错法的样子，别把它当期望"
    );
    assert_eq!(Width::W16.wrap(0xFFFF_FFFF), 0xFFFF);
}

#[test]
fn page_protection_values_come_from_the_sdk_not_from_memory_order() {
    // 数值逐个对齐本机 SDK `10.0.26100.0/um/winnt.h:14975-14982`。
    // 这张表曾经整体错一行（0x10 当成 EXECUTE_READWRITE、0x20 当成 EXECUTE）：
    // 夹具照样绿，因为取指只需要 EXEC 位；但任何一次"读那块被判成只执行的内存"
    // 都会被误报成越权。这类错只有把每个常量单独钉住才看得见。
    let cases: [(u64, (bool, bool, bool), &str); 8] = [
        (0x01, (false, false, false), "PAGE_NOACCESS"),
        (0x02, (true, false, false), "PAGE_READONLY"),
        (0x04, (true, true, false), "PAGE_READWRITE"),
        (0x08, (true, true, false), "PAGE_WRITECOPY"),
        (0x10, (false, false, true), "PAGE_EXECUTE"),
        (0x20, (true, false, true), "PAGE_EXECUTE_READ"),
        (0x40, (true, true, true), "PAGE_EXECUTE_READWRITE"),
        (0x80, (true, true, true), "PAGE_EXECUTE_WRITECOPY"),
    ];
    for (v, (r, w, x), name) in cases {
        let p = crate::emu::protect_from_win(v);
        assert_eq!(p.read(), r, "{name} 的读权限");
        assert_eq!(p.write(), w, "{name} 的写权限");
        assert_eq!(p.exec(), x, "{name} 的执行权限");
    }
    // PAGE_GUARD(0x100)/NOCACHE(0x200)/WRITECOMBINE(0x400) 对本层没有语义：掩掉，不解释成权限
    assert_eq!(
        crate::emu::protect_from_win(0x104),
        crate::emu::protect_from_win(0x04),
        "GUARD 位不该改变权限"
    );
}

#[test]
fn a_saved_page_protection_comes_back_as_the_same_protection() {
    // 壳的常规写法是"VirtualProtect(..., &old) … 回头再 VirtualProtect(old)"。
    // 所以 `PAGE_* → 我们的位图 → PAGE_*` 必须回到同一个权限；交回内部位图的话
    // R-X(1|4=5) 会被下一次读表当成兜底 RW —— 一次"还原原保护"被改成"抽掉执行权"，
    // 样本随后停在一条真机上不存在的访问违例上，而我们会把那件事当成样本的行为。
    use crate::emu::{protect_from_win, win_from_protect};
    for (bits, page) in [
        (0u8, 0x01u32),
        (READ, 0x02),
        (READ | WRITE, 0x04),
        (EXEC, 0x10),
        (READ | EXEC, 0x20),
        (READ | WRITE | EXEC, 0x40),
    ] {
        let p = Protect(bits);
        assert_eq!(
            win_from_protect(p),
            page,
            "位图 {bits:08b} 的 PAGE_* 编码写错"
        );
        assert_eq!(
            protect_from_win(page as u64),
            p,
            "PAGE_{page:#06x} 交出去再读回来不是同一个权限"
        );
    }
}

#[test]
fn the_synthetic_clock_is_derived_from_steps_and_fits_the_struct_layout() {
    // 引擎不读墙钟：时间由已执行步数导出，所以同一输入永远同一时刻（§7.9.1）。
    let f0 = crate::emu::synthetic_filetime(0);
    let f1 = crate::emu::synthetic_filetime(1);
    assert!(f1 > f0, "合成时钟必须单调");
    assert_eq!(f1 - f0, 1, "一步 = 一个 FILETIME 单位（100ns）");
    // SYSTEMTIME 是 8 个 WORD、共 16 字节（um/winnt.h）
    let st = crate::emu::systemtime_from_ft(f0);
    assert_eq!(st.len(), 16);
    let word = |i: usize| u16::from_le_bytes([st[i * 2], st[i * 2 + 1]]);
    assert_eq!(
        (word(0), word(1), word(2), word(3)),
        (2026, 1, 4, 1),
        "年月星期日写错"
    );
    // 默认预算下的最大偏移只有几十毫秒，因此天内字段可核对、而日期不会漂
    let late = crate::emu::systemtime_from_ft(crate::emu::synthetic_filetime(400_000));
    let lword = |i: usize| u16::from_le_bytes([late[i * 2], late[i * 2 + 1]]);
    assert_eq!(
        (lword(0), lword(1), lword(3)),
        (2026, 1, 1),
        "默认预算内日期必须还是 1 号"
    );
    assert_eq!(lword(7), 40, "40 万步 = 40ms");
    assert!(lword(4) == 0 && lword(5) == 0, "不该进位到分时");
}

#[test]
fn every_stop_kind_points_at_exactly_one_remediation() {
    // "没实现"与"需要 L5 真执行"是两种补救。合成一个"失败了"，报告就答不出
    // 该扩子集、该加预算，还是该转动态 —— 而 §7.1 的降级路径正是按这个分类走的。
    let steps = Stop::Budget {
        kind: "steps",
        used: 1,
        limit: 0,
        at: 0,
    };
    assert!(steps.needs_dynamic_review() && steps.is_capability_gap());
    let unknown_api = Stop::Api {
        at: 0,
        dll: "kernel32.dll".into(),
        name: "VirtualQuery".into(),
        why: "not-in-closed-set",
    };
    assert!(
        !unknown_api.needs_dynamic_review(),
        "没实现不等于需要动态复核"
    );
    assert!(unknown_api.is_capability_gap());
    let load = Stop::Api {
        at: 0,
        dll: "kernel32.dll".into(),
        name: "LoadLibraryA".into(),
        why: "module-load",
    };
    assert!(load.needs_dynamic_review(), "要真实模块内容才是 L5 的活");
    let trunc = Stop::Decode {
        at: 0,
        err: DecodeError::Truncated { need: 2, have: 1 },
    };
    assert!(!trunc.needs_dynamic_review() && trunc.is_capability_gap());
    let halt = Stop::Halted {
        halt: Halt::ReturnedToSentinel,
        at: 0,
    };
    assert!(
        !halt.needs_dynamic_review() && !halt.is_capability_gap(),
        "跑完了不是任何一种问题"
    );
    let oob = Stop::Memory {
        at: 0,
        fault: Fault::Unmapped { va: 0, len: 1 },
    };
    assert!(!oob.is_capability_gap(), "样本自己越界不是我们的能力问题");
    for s in [steps, unknown_api, load, trunc, halt, oob] {
        assert!(!s.describe().is_empty(), "账本与 CLI 只有这一行原因可用");
    }
}

#[test]
fn the_budget_counts_instructions_not_seconds() {
    // 墙钟会让"同一输入同一判决"失效，而重放/灰度对比/取证复算全靠这条（§7.9.1）。
    let b = budget();
    assert!(
        b.insn_window >= 15,
        "x86 最长指令 15 字节，窗口短了会把长指令误报成截断"
    );
    assert!(b.max_steps > 0 && b.max_dump_regions > 0 && b.max_rep_bytes > 0);
    assert!(
        b.max_dump_bytes <= b.max_image_bytes + b.max_pool_bytes,
        "交回的总量不该超过能存在的内存"
    );
    // REP 的两条上限都在动手之前判（见 `do_string`），所以谁先 binding 都行 —— 关键是**不许静默少做**。
    // 那条判据由 unpack_e2e.rs 的"超限 rep"用例钉住，这里只检查默认值本身是正数、没有 0 造成的除零。
    assert!(
        b.max_rep_bytes > 0 && b.max_steps > 0,
        "0 上限会让 rep 的除法变成陷阱"
    );
    let ly = layout(false, 0x0040_0000, 0x1000, &b).unwrap();
    assert_eq!(
        ly.stack_base + ly.stack_size,
        ly.pool_base,
        "布局应紧挨着排，不留空隙给样本猜"
    );
}

#[test]
fn region_kinds_are_kept_apart_because_dumps_are_judged_by_kind() {
    // in_image 决定这块是"文件镜像的差分"还是"池中新出现的东西"，两者在报告里是不同的话。
    let mut m = mem32(0x1000);
    let img = m.layout.image_base;
    assert_eq!(m.region_kind_of(img), Some(RegionKind::Image));
    assert_eq!(
        m.region_kind_of(m.layout.stack_base),
        Some(RegionKind::Stack)
    );
    let p = m.alloc(0x40, Protect(READ | WRITE), &budget()).unwrap();
    assert_eq!(m.region_kind_of(p), Some(RegionKind::Pool));
    assert!(
        m.region_in_image(img) && !m.region_in_image(p),
        "池不属于文件视图"
    );
    assert_eq!(
        m.region_kind_of(m.layout.peb),
        Some(RegionKind::Sys),
        "PEB/TEB 是我们伪造的系统区"
    );
    assert_eq!(
        m.region_kind_of(0xdead_0000),
        None,
        "没映射的地方不该有任何 kind"
    );
}

// ---- x64 解码回归：这些宽度/立即数 bug 都曾让真实 mingw 样本在入口后几步崩在"访存被拒" ----

use crate::decode::{decode, Alu, Mode, Op, Operand};

// Operand 没 derive PartialEq（含 MemRef），用模式匹配断言，避免仅为测试改生产类型。
fn assert_rn(op: Option<&Operand>, idx: u8, w: Width) {
    match op {
        Some(Operand::Rn { idx: i, w: ww }) => {
            assert_eq!(*i, idx, "寄存器索引不符");
            assert_eq!(*ww, w, "寄存器宽度不符");
        }
        other => panic!("期望 Rn{{idx={},w={:?}}}，实得 {:?}", idx, w, other),
    }
}

fn assert_imm(op: Option<&Operand>, v: i64, w: Width) {
    match op {
        Some(Operand::Imm { v: vv, w: ww }) => {
            assert_eq!(*vv, v, "立即数值不符");
            assert_eq!(*ww, w, "立即数宽度不符");
        }
        other => panic!("期望 Imm{{v={},w={:?}}}，实得 {:?}", v, w, other),
    }
}

#[test]
fn x64_mov_r64_rm64_decodes_as_full_width() {
    // 48 89 E5 = mov rbp,rsp。曾被解成 8 位高位字节传送：rbp 变成 rsp 高字节<<8，
    // 紧跟的 mov dword [rbp-4],0xFF 写到 0xFDFC（未映射），仿真第 4 步就停。
    let i = decode(&[0x48, 0x89, 0xE5], Mode::X64).expect("decode");
    assert_eq!(i.len, 3);
    assert_eq!(i.w, Width::W64);
    assert_eq!(i.op, Op::Mov);
    assert_rn(i.dst.as_ref(), 5, Width::W64); // rbp
    assert_rn(i.src.as_ref(), 4, Width::W64); // rsp
}

#[test]
fn x64_rex_w_alu_imm_is_sign_extended_imm32() {
    // 48 81 EC 90 00 00 00 = sub rsp,0x90，长度 7；当成 imm64 会吞掉下一条指令的字节。
    let i = decode(&[0x48, 0x81, 0xEC, 0x90, 0, 0, 0], Mode::X64).expect("decode");
    assert_eq!(i.len, 7);
    assert_eq!(i.w, Width::W64);
    assert_eq!(i.op, Op::Alu(Alu::Sub));
    assert_imm(i.src.as_ref(), 0x90, Width::W64);
    // 负数必须符号扩展：FF FF FF FF = -1，不是 0x00000000FFFFFFFF。
    let j = decode(&[0x48, 0x81, 0xEC, 0xFF, 0xFF, 0xFF, 0xFF], Mode::X64).expect("decode");
    assert_eq!(j.len, 7);
    assert_imm(j.src.as_ref(), -1, Width::W64);
}

#[test]
fn x64_alu_rm_reg_form_is_full_width() {
    // 48 29 C4 = sub rsp,rax（l=1，全宽）。曾因 bw=l<2 被解成 sub spl,al，
    // 只改 RSP 的第 8~15 位，整个栈帧错开，函数返回时 ret 从零槽取到 0。
    let i = decode(&[0x48, 0x29, 0xC4], Mode::X64).expect("decode");
    assert_eq!(i.len, 3);
    assert_eq!(i.w, Width::W64);
    assert_eq!(i.op, Op::Alu(Alu::Sub));
    assert_rn(i.dst.as_ref(), 4, Width::W64); // rsp
    assert_rn(i.src.as_ref(), 0, Width::W64); // rax
}

/// 合成模块基址的两条硬约束：装得进目标位宽、不落在我们自己的地址空间里。
///
/// 这条是补的 —— 原来的表全是 `0x77A0_0000_0000` 这一档，在 32 位样本上写进 EAX
/// 会被**静默截断成 0**，等于告诉样本"kernel32 没加载"。不报错、不停机，
/// 只是让样本走进失败分支：量测里 `eb8ed71f…` 就停在 `Unmapped { va: 0 }`。
#[test]
fn synth_module_bases_fit_the_width_and_miss_our_own_layout() {
    for x64 in [false, true] {
        let ly = layout(x64, if x64 { 0x1_4000_0000 } else { 0x0040_0000 }, 0x10_0000, &budget())
            .expect("规范布局");
        for i in 0..crate::emu::SYNTH_MODULES.len() {
            let b = crate::emu::synth_module_base(&ly, i);
            if !x64 {
                assert!(
                    b <= u32::MAX as u64,
                    "32 位样本拿到的模块基址必须能装进 EAX：{b:#x}"
                );
            }
            for (name, lo, hi) in [
                ("镜像", ly.image_base, ly.image_base + ly.image_size),
                ("栈", ly.stack_base, ly.stack_base + ly.stack_size),
                ("池", ly.pool_base, ly.pool_end),
                ("桩页", ly.stub_base, ly.stub_base + 0x1000),
                ("PEB", ly.peb, ly.peb + 0x1000),
                ("TEB", ly.teb, ly.teb + 0x3000),
            ] {
                assert!(
                    !(b >= lo && b < hi),
                    "{name} 区 [{lo:#x},{hi:#x}) 与合成模块基址 {b:#x} 重叠 —— \
                     样本读那个基址会读到我们的数据，而不是它以为的模块"
                );
            }
            // 反查必须回到同一个名字：`GetProcAddress` 靠它把 hMod 还原成模块名。
            assert_eq!(
                crate::emu::synth_module_name(&ly, b),
                Some(crate::emu::SYNTH_MODULES[i]),
                "基址 {b:#x} 反查不回原名"
            );
        }
    }
}
