//! 结构层的度量：熵、PE 校验和、壳名提示、Rich 头。
//!
//! 这些都只是"事实 + 便宜的统计量"，不做恶意判定；打分与阈值在 §7.7。

/// MSVC 链接器留下的 Rich 头位置与解出来的条目数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rich {
    /// `DanS` 标记的文件偏移（异或后的形态）
    pub dans_off: usize,
    /// 明文 `Rich` 标记的文件偏移
    pub rich_off: usize,
    /// 异或 key（紧挨在 `Rich` 之前的 4 字节）
    pub key: u32,
    /// (编译单元 id, 版本, 计数) 三元组的条数
    pub entries: usize,
}

/// 找 Rich 头。
///
/// **不要按"文档说的 key 就存在 `Rich` 前 4 字节"来写** —— 本机真实系统二进制否掉了它：
/// kernel32.dll 的 `Rich` 在 0xe0，它前面那个 dword 是 `0x54f34ddc`，拿它当 key 去解 0x80 处
/// 得到的是 `EanS` 而不是 `DanS`。真实布局是
///
/// ```text
/// DanS^key │ 0^key 0^key 0^key │ (id_ver^key, count^key) × n │ Rich
/// ```
///
/// 也就是 `Rich` 前那个 dword 是**最后一条的 count**（这里 count=1，所以看着像 key±1），
/// 而 key 本身藏在 **DanS 之后那三个填充 dword** 里（0^key == key）。所以 key 从填充取。
///
/// 三个约束必须同时成立才算找到：`DanS` 异或对得上、填充三连相等、条目长度对得上 8 的倍数。
/// 只看 `Rich` 四字节会把非 MSVC 二进制误判成 MSVC 链接的，而"是不是 MSVC 链接的"
/// 正是这个特征唯一的信息量所在。
pub fn rich(data: &[u8], e_lfanew: usize) -> Option<Rich> {
    let hi = e_lfanew.min(data.len());
    if hi < 0x60 {
        return None;
    }
    // Rich 头紧贴 PE 头之前：从后往前找第一个明文 `Rich`
    let rich_off = (0x40..hi)
        .rev()
        .find(|&i| i + 4 <= hi && data[i..i + 4] == *b"Rich")?;
    let dans = u32::from_le_bytes(*b"DanS");
    let rd = |off: usize| -> Option<u32> {
        data.get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    // q = DanS 之后的第一个填充 dword；整段按 4 字节对齐排布
    let mut q = rich_off.saturating_sub(12);
    q -= q % 4;
    while q >= 0x48 {
        if let (Some(k), Some(w), Some(p1), Some(p2)) =
            (rd(q), rd(q.wrapping_sub(4)), rd(q + 4), rd(q + 8))
        {
            if k != 0 && (w ^ k) == dans && p1 == k && p2 == k {
                let body = rich_off.checked_sub(q + 12)?;
                // 两种收尾都接受：条目直接接 `Rich`，或末尾多放一个明文 key dword
                let entries = if body % 8 == 0 {
                    body / 8
                } else if body >= 12 && (body - 4) % 8 == 0 && rd(rich_off - 4) == Some(k) {
                    (body - 4) / 8
                } else {
                    q -= 4;
                    continue;
                };
                if entries >= 1 {
                    return Some(Rich {
                        dans_off: q - 4,
                        rich_off,
                        key: k,
                        entries,
                    });
                }
            }
        }
        q -= 4;
    }
    None
}

/// 解出第 `i` 条 (compid, version, count)。调用方须保证 `i < entries`。
/// 条目从 `DanS` 之后**跳过三个填充 dword**开始。
/// `comp_id` 的高字节是链接器 major、低字节是 minor 的一部分，语义细节我们不依赖 ——
/// 只依赖"解出来必须是合理值"这一条来证明 key 找对了。
pub fn rich_entry(data: &[u8], r: &Rich, i: usize) -> Option<(u16, u16, u32)> {
    let off = r.dans_off + 16 + i * 8;
    let raw = data.get(off..off + 8)?;
    let x = |k: usize| u32::from_le_bytes([raw[k], raw[k + 1], raw[k + 2], raw[k + 3]]) ^ r.key;
    let comp_version = x(0);
    let count = x(4);
    Some((
        (comp_version & 0xFFFF) as u16,
        (comp_version >> 16) as u16,
        count,
    ))
}

/// Shannon 熵（bit/byte）。空输入返回 0。
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut hist = [0u32; 256];
    for b in data {
        hist[*b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut acc = 0.0f64;
    for c in hist {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        acc -= p * p.log2();
    }
    acc
}

/// 规范 PE 镜像校验和（16 位带进位求和 + 文件长度）。`None` 表示长度不足以计算。
/// 注意：计算时把 CheckSum 字段本身当 0，所以调用方要传入完整文件字节，函数内部负责跳过。
pub fn checksum(data: &[u8]) -> Option<u32> {
    let len = data.len();
    if len < 0x40 + 0x50 {
        return None;
    }
    let r = crate::reader::Reader::new(data);
    let nt = r.u32(0x3c)? as usize;
    let opt = nt + 4 + 20;
    let checksum_off = opt + 64;
    if checksum_off + 4 > len {
        return None;
    }
    // 按 16 位字求和，跳过 CheckSum 字段
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < len {
        if i == checksum_off {
            i += 4;
            continue;
        }
        let w = u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        sum += w;
        i += 2;
    }
    if i < len {
        sum += data[i] as u64; // 尾字节按文档要求左移补齐
    }
    while sum >> 16 != 0 {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    Some(((sum as u32) & 0xffff).wrapping_add(len as u32))
}

/// 加壳器/保护器的节名前缀特征。**可被改名绕过（mutable）**，因此只作弱信号；
/// 短小易撞的记号一律走精确匹配 —— 实测 `.bootdat`（Windows 自身的启动关键数据节）
/// 会被 `".bo"` 前缀吃掉，`le` 之类两字母前缀同样不安全。
const PACKER_SECTION_PREFIXES: &[&str] = &[
    "upx0",
    "upx1",
    "upx2",
    "upx!",
    ".upx",
    "aspack",
    ".adata",
    "pec1",
    "pec2",
    "pecompact",
    "nsp0",
    "nsp1",
    "nsp2",
    "themida",
    ".vmp0",
    ".vmp1",
    ".vmp2",
    "mpress",
    ".mpress",
    "enigma1",
    "enigma2",
    "y0da",
    "petls",
    "pklstb",
    "svkp",
    "neolite",
    ".dtest",
    "rldata",
    "pencode",
    "kkrunchy",
    "shrink",
    "secmain",
    "peite",
    "wtiny",
    "mpeiu",
    "nsaomcir",
];

/// 只在完全同名时才算特征
const PACKER_SECTION_EXACT: &[&str] = &["mew", "twt", ".bb", "le", "yC", "007", "dt00", "boot!"];

pub fn looks_like_packer_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PACKER_SECTION_PREFIXES.iter().any(|h| lower.starts_with(h))
        || PACKER_SECTION_EXACT.contains(&lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds_and_shape() {
        assert_eq!(shannon(&[]), 0.0);
        assert!(shannon(&[7u8; 4096]) < 0.01);
        let mut v = Vec::with_capacity(65536);
        for i in 0..65536u32 {
            v.push((i & 0xff) as u8);
        }
        assert!((shannon(&v) - 8.0).abs() < 1e-6, "满分布应为 8.0");
    }

    #[test]
    fn checksum_is_stable_and_skips_its_own_field() {
        let mut v = super::tests_help::clean_pe();
        let sum_a = checksum(&v).expect("可计算");
        // 写回一个错误值不应改变计算结果（因为计算时把该字段当 0）
        let nt = u32::from_le_bytes([v[0x3c], v[0x3d], v[0x3e], v[0x3f]]) as usize;
        let off = nt + 4 + 20 + 64;
        v[off..off + 4].copy_from_slice(&0xdeadbeefu32.to_le_bytes());
        assert_eq!(checksum(&v), Some(sum_a));
    }

    #[test]
    fn packer_names_detected_but_case_insensitive() {
        assert!(looks_like_packer_name("UPX0"));
        assert!(looks_like_packer_name(".vmp1"));
        assert!(looks_like_packer_name("aspack"));
        assert!(!looks_like_packer_name(".text"));
        assert!(!looks_like_packer_name(".rdata"));
        assert!(!looks_like_packer_name(".textbss"));
    }

    /// 造一段真实的 Rich 布局：`DanS^key │ key key key │ (id^key, count^key)×n │ Rich`。
    /// 注意 `Rich` 前面那个 dword 是**最后一条的 count**（这里给 1），不是明文 key ——
    /// 这正是本机真实系统二进制的形态，也是"文档说 key 紧挨 Rich"那种写法会踩的坑。
    fn rich_fixture(entries: &[(u32, u32)], key: u32, e_lfanew: usize, tail_key: bool) -> Vec<u8> {
        let mut v = vec![0u8; e_lfanew + 0x200];
        v[0..2].copy_from_slice(b"MZ");
        v[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        let xor = |x: u32| x ^ key;
        let mut at = 0x80usize;
        v[at..at + 4].copy_from_slice(&xor(u32::from_le_bytes(*b"DanS")).to_le_bytes());
        for _ in 0..3 {
            at += 4;
            v[at..at + 4].copy_from_slice(&key.to_le_bytes()); // 0 ^ key
        }
        for (idv, cnt) in entries {
            at += 4;
            v[at..at + 4].copy_from_slice(&xor(*idv).to_le_bytes());
            at += 4;
            v[at..at + 4].copy_from_slice(&xor(*cnt).to_le_bytes());
        }
        at += 4;
        if tail_key {
            v[at..at + 4].copy_from_slice(&key.to_le_bytes());
            at += 4;
        }
        v[at..at + 4].copy_from_slice(b"Rich");
        v
    }

    #[test]
    fn rich_header_key_comes_from_padding_not_from_before_rich() {
        // 真实形态：count=1 收尾，`Rich` 前面是 0x…ddc 而不是 key 0x…ddd
        let key = 0x54f3_4ddd;
        let v = rich_fixture(&[(0x0101_8179, 4), (0x0102_8179, 1)], key, 0x200, false);
        let r = rich(&v, 0x200).expect("这种形态必须认出来");
        assert_eq!(r.dans_off, 0x80);
        assert_eq!(r.key, key);
        assert_eq!(r.entries, 2);
        // 明文 key 确实**不在** Rich 前面：把这条钉住，防止有人退回"教科书写法"
        let before_rich = u32::from_le_bytes([
            v[r.rich_off - 4],
            v[r.rich_off - 3],
            v[r.rich_off - 2],
            v[r.rich_off - 1],
        ]);
        assert_ne!(
            before_rich, key,
            "夹具没复现真实形态：Rich 前应该是一个非零 count"
        );
        // 条目解得出来且值合理，这是"key 取对了"的正面证据
        assert_eq!(rich_entry(&v, &r, 0), Some((0x8179, 0x0101, 4)));
        assert_eq!(rich_entry(&v, &r, 1), Some((0x8179, 0x0102, 1)));
    }

    #[test]
    fn rich_header_also_accepts_the_trailing_plaintext_key_shape() {
        let key = 0xa453_1774;
        let v = rich_fixture(&[(0x0101_8179, 3)], key, 0x200, true);
        let r = rich(&v, 0x200).expect("末尾放明文 key 的形态也要接受");
        assert_eq!(r.key, key);
        assert_eq!(r.entries, 1);
    }

    #[test]
    fn rich_marker_alone_is_not_enough() {
        // 只把 `Rich` 四个字节放进去（没有 DanS/填充关系）不得判成"有 Rich 头"：
        // 误检会把非 MSVC 链接的二进制算成 MSVC 的，而那正是这个特征的全部信息量。
        let mut v = vec![0u8; 0x600];
        v[0..2].copy_from_slice(b"MZ");
        v[0x3c..0x40].copy_from_slice(&0x400u32.to_le_bytes());
        v[0x300..0x304].copy_from_slice(b"Rich");
        assert_eq!(rich(&v, 0x400), None, "只有裸 Rich 标记就应为 None");

        // 有 DanS 但填充三连被破坏（key 不一致）→ 也必须是 None
        let key = 0x1234_5678;
        let mut v2 = rich_fixture(&[(0x0101_8179, 2)], key, 0x200, false);
        let r0 = rich(&v2, 0x200).expect("夹具本身应可检出");
        let p = r0.dans_off + 8;
        v2[p] ^= 0xFF;
        assert_eq!(
            rich(&v2, 0x200),
            None,
            "填充三连等被破坏后仍检出，说明约束太松"
        );
    }
}

/// 测试夹具（供本 crate 的单元测试使用）
#[cfg(test)]
mod tests_help {
    pub fn clean_pe() -> Vec<u8> {
        let mut v = super::super::tests::synthetic_pe(true, 1, 0x800);
        let table = 0x80 + 4 + 20 + 240;
        super::super::tests::add_section(
            &mut v,
            table,
            0,
            b".text\0\0\0",
            0x1000,
            0x100,
            0x200,
            0x100,
            crate::section_flags::CNT_CODE
                | crate::section_flags::MEM_EXECUTE
                | crate::section_flags::MEM_READ,
        );
        v
    }
}
