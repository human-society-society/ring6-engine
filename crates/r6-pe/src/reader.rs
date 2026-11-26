//! 唯一的字节读取入口：全部方法返回 `Option`，**任何来自镜像的偏移/长度都不参与越界索引**。
//! 这是"零 panic"的结构保证，也是 fuzz 门禁能过的前提。

#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline]
    pub fn at(&self, pos: usize) -> Reader<'a> {
        Reader {
            data: self.data,
            pos,
        }
    }

    #[inline]
    pub fn slice(&self, start: usize, len: usize) -> Option<&'a [u8]> {
        // checked_add + get：绝不做算术越界索引
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        Some(&self.data[start..end])
    }

    /// 从 `at` 读小端整数。
    #[inline]
    pub fn u16(&self, at: usize) -> Option<u16> {
        let b = self.slice(at, 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn u32(&self, at: usize) -> Option<u32> {
        let b = self.slice(at, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn u64(&self, at: usize) -> Option<u64> {
        let b = self.slice(at, 8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_le_bytes(a))
    }

    #[inline]
    pub fn u32_at(&mut self, at: usize) -> Option<u32> {
        let v = self.u32(at);
        if v.is_some() {
            self.pos = at + 4;
        }
        v
    }

    /// 读取固定长度内以 NUL 截断的 ASCII 名（段名、DLL 名等）。
    /// 窗口**按剩余字节裁剪**：镜像末尾被截断时仍给出可用部分，这比整条判失败更有用；
    /// 只有 `start` 本身越界才返回 `None`。
    pub fn cstr(&self, start: usize, max: usize) -> Option<&'a [u8]> {
        if start >= self.data.len() {
            return None;
        }
        let window = self.slice(start, max.min(self.data.len() - start))?;
        let end = window.iter().position(|b| *b == 0).unwrap_or(window.len());
        Some(&window[..end])
    }

    /// 校验窗口内是否为 `sig`（长度不符即 false，不 panic）。
    pub fn starts_with(&self, at: usize, sig: &[u8]) -> bool {
        matches!(self.slice(at, sig.len()), Some(b) if b == sig)
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_range_reads_return_none() {
        let d = [0x01u8, 0x02, 0x03];
        let r = Reader::new(&d);
        assert_eq!(r.u16(0), Some(0x0201));
        assert_eq!(r.u16(3), None);
        assert_eq!(r.u32(0), None);
        assert_eq!(r.u64(0), None);
        assert_eq!(r.slice(2, 2), None);
        // 经典溢出构造：start + len 绕回
        assert_eq!(r.slice(usize::MAX, 2), None);
        assert_eq!(r.slice(1, usize::MAX), None);
    }

    #[test]
    fn cstr_truncates_at_nul_and_clamps_near_eof() {
        let d = *b".text\0\0\0junk";
        let r = Reader::new(&d);
        assert_eq!(r.cstr(0, 8), Some(&b".text"[..]));
        assert_eq!(r.cstr(8, 8), Some(&b"junk"[..]));
        // 尾部被裁：窗口按剩余长度收窄，而不是整体失败
        assert_eq!(r.cstr(9, 8), Some(&b"unk"[..]));
        assert_eq!(r.cstr(13, 8), None);
        assert_eq!(r.cstr(usize::MAX, 8), None);
    }

    #[test]
    fn starts_with_is_bounds_safe() {
        let d = *b"MZZ";
        let r = Reader::new(&d);
        assert!(r.starts_with(0, b"MZ"));
        assert!(!r.starts_with(2, b"MZM"));
        assert!(!r.starts_with(usize::MAX, b"MZ"));
    }
}
