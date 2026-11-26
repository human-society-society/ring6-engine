//! LZMA / LZMA2 解码器。
//!
//! 状态：**未实现**。7z 与 xz 都依赖它，先把接口留出来，避免这两个容器
//! "看起来支持了其实没解"。
//!
//! 实现要点（留给下一轮）：
//! - 范围解码器（range coder）：`code/range` 双 32 位，11 位概率精度，`kNumMoveBits=5`
//! - 概率模型：`IsMatch / IsRep / IsRepG0..2 / IsRep0Long / PosSlot / SpecPos /
//!   Align / LenCoder / RepLenCoder / Literal`
//! - 字典窗口（回引用）与 `lc/lp/pb` 三个上下文参数
//! - LZMA2 是它的分块外壳：控制字节决定"未压缩块 / LZMA 块 / 换字典 / 结束"

use crate::ArchiveError;

/// LZMA 解码的入口（未实现）。
pub fn decode(_input: &[u8], _out_size: usize, _limit: usize) -> Result<Vec<u8>, ArchiveError> {
    Err(ArchiveError::UnsupportedMethod(
        "LZMA/LZMA2 解码器尚未实现".into(),
    ))
}
