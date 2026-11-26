// 本文件由离线生成器产出（量尺统计 → 决策轴 + 分数上限），禁止手改；生成器不随源码分发。
// 结构层分数上限 240 < FusePolicy::prompt_min(300)：单独只到 V1(Record)。
// 结构层 K=40，最低计分证据 2.0 bit；同层只取最强轴、不求和多轴。
pub const AXES: &[Axis] = &[
    Axis { name: "elf.stripped_sections", fmt: "elf", members: &["w_elf_no_shdr", "w_elf_no_shstr"], mutable: true, llr: 6.39, weight: 240 },
    Axis { name: "elf.exec_stack", fmt: "elf", members: &["w_elf_exec_stack"], mutable: true, llr: 4.71, weight: 188 },
    Axis { name: "elf.overlap_load", fmt: "elf", members: &["w_elf_overlap_load"], mutable: true, llr: 4.34, weight: 174 },
    Axis { name: "elf.bss_inflate", fmt: "elf", members: &["w_elf_bss_inflate"], mutable: true, llr: 3.16, weight: 126 },
    Axis { name: "elf.shdr_beyond_eof", fmt: "elf", members: &["w_elf_shdr_beyond_eof"], mutable: true, llr: 1.59, weight: 0 },
    Axis { name: "text.long_b64", fmt: "text", members: &["w_text_b64_ge_256", "w_text_b64_ge_1024"], mutable: false, llr: 3.06, weight: 122 },
    Axis { name: "text.high_entropy", fmt: "text", members: &["w_text_high_entropy"], mutable: false, llr: 0.996, weight: 0 },
];
