//! 最小 DER 读取（X.680 / X.690 的子集），只为解出 Authenticode 的签名者身份。
//!
//! 为什么不引 x509/OpenSSL 绑定（报告 §13.1）：只需要"主题/签发者的可打印名 + 序列号"，
//! 而完整的 X.509 链校验是一整套信任模型。**这里刻意不做链校验、不做有效期判断、不做签名验证** ——
//! 那是 Windows 自己（WinVerifyTrust）的事；本层的用途只有一个：给 S7 白名单提供
//! `signer_prefix` 要比对的那串名字，以及把"这个文件带签名结构"这件事如实说出来。
//!
//! 因此这里有一条必须写下来的安全边界：**解析出的名字不可信**。
//! 任何会因"看到 CN=Microsoft Corporation 就放行"的逻辑，都是在给伪造证书开门 ——
//! S7 的 `signer_prefix` 规则只能作为**多个条件之一**（`AllowList::allows` 已要求声明的条件全部成立），
//! 且真实产品里必须叠加 WinVerifyTrust 的结果。
//!
//! 输入完全敌意可达（恶意 PE 里可以塞任意字节），所以：长度全部 checked、深度有上限、
//! 越界即 `None`/`Err`，绝不 panic、绝不"截断着往下读"。

use crate::reader::Reader;

/// DER 嵌套深度上限。证书结构本来就浅，超限一定是敌意输入。
pub const MAX_DEPTH: usize = 24;
/// 单个可打印名的长度上限（真实值远小于此）。
pub const MAX_STRING_LEN: usize = 1024;
/// 最多读多少个 RDN（超出的忽略并记账）。
pub const MAX_RDNS: usize = 32;

pub const T_INTEGER: u8 = 0x02;
pub const T_BITSTRING: u8 = 0x03;
pub const T_OID: u8 = 0x06;
pub const T_UTF8: u8 = 0x0C;
pub const T_IA5: u8 = 0x16;
pub const T_PRINTABLE: u8 = 0x13;
pub const T_T61: u8 = 0x14;
pub const T_BMP: u8 = 0x1E;
pub const T_SEQUENCE: u8 = 0x30;
pub const T_SET: u8 = 0x31;

/// 一个 TLV：标签 + 内容切片 + 紧随其后的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u8,
    pub start: usize,
    pub len: usize,
}

/// 读一个 TLV 头。返回 (tlv, 内容起始偏移)。任何越界都是 `None`。
pub fn read_tlv(r: &Reader<'_>, at: usize) -> Option<(Tlv, usize)> {
    let tag = *r.bytes().get(at)?;
    let mut pos = at + 1;
    // 多项标签（high-tag-number form）：本层用不到，遇到就拒绝，避免误把标签当长度
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *r.bytes().get(pos)?;
    pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            // 0 = 不定长编码（DER 禁止）；>4 在这里必然超过我们能表示的范围
            return None;
        }
        let mut acc: usize = 0;
        for _ in 0..n {
            let b = *r.bytes().get(pos)?;
            pos += 1;
            acc = acc.checked_shl(8)?.checked_add(b as usize)?;
        }
        acc
    };
    let end = pos.checked_add(len)?;
    if end > r.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            start: pos,
            len,
        },
        end,
    ))
}

/// 遍历一个构造类型的内容，依次给出子 TLV。
pub fn children<'a>(r: &'a Reader<'a>, parent: Tlv) -> impl Iterator<Item = (Tlv, usize)> + 'a {
    DerIter {
        r,
        pos: parent.start,
        end: parent.start + parent.len,
        done: false,
    }
}

struct DerIter<'a> {
    r: &'a Reader<'a>,
    pos: usize,
    end: usize,
    done: bool,
}

impl<'a> Iterator for DerIter<'a> {
    type Item = (Tlv, usize);
    fn next(&mut self) -> Option<(Tlv, usize)> {
        if self.done || self.pos >= self.end {
            self.done = true;
            return None;
        }
        let (tlv, next) = read_tlv(self.r, self.pos)?;
        self.pos = next;
        Some((tlv, next))
    }
}

/// 属性类型 OID 的可读名。
///
/// **词表跟的是 Windows/.NET 的显示惯例，不是 OpenSSL 的**：`2.5.4.8` 在 .NET 里是 `S`
/// （OpenSSL 写 `ST`）。S7 规则文本要被运维从证书详情里直接抄出来，所以对齐本机上看得到
/// 的那串；`tools/signer_oracle.ps1` 就是钉住这件事的外部 oracle。
pub fn attr_kind(oid: &[u8]) -> &'static str {
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const C: &[u8] = &[0x55, 0x04, 0x06];
    const L: &[u8] = &[0x55, 0x04, 0x07];
    const S: &[u8] = &[0x55, 0x04, 0x08];
    const OU: &[u8] = &[0x55, 0x04, 0x0B];
    const O: &[u8] = &[0x55, 0x04, 0x0A];
    const DC: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x03];
    const SERIAL: &[u8] = &[0x55, 0x04, 0x05];
    match oid {
        CN => "CN",
        C => "C",
        L => "L",
        S => "S",
        OU => "OU",
        O => "O",
        DC => "DC",
        SERIAL => "serialNumber",
        _ => "?",
    }
}

/// 把 DER 字符串值转成 UTF-8 文本。BMPString 是 UTF-16BE，其余按原始字节尽力解码。
pub fn text_of(r: &Reader<'_>, tlv: Tlv) -> Option<String> {
    if tlv.len > MAX_STRING_LEN {
        return None;
    }
    let raw = r.slice(tlv.start, tlv.len)?;
    match tlv.tag {
        T_BMP => {
            if raw.len() % 2 != 0 {
                return None;
            }
            let mut units: Vec<u16> = Vec::with_capacity(raw.len() / 2);
            for pair in raw.chunks(2) {
                units.push(u16::from_be_bytes([pair[0], pair[1]]));
            }
            String::from_utf16(&units).ok()
        }
        T_UTF8 | T_PRINTABLE | T_IA5 | T_T61 => String::from_utf8_lossy(raw).into_owned().into(),
        _ => None,
    }
}

/// 一个 RDN（`SET` 里的若干 `AttributeTypeAndValue`）渲染成 `CN=…` 形态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn {
    pub key: String,
    pub value: String,
}

impl std::fmt::Display for Rdn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}={}", self.key, self.value)
    }
}

/// 解 `RDNSequence`（证书里的 issuer / subject 都是它）。
///
/// 结构不符就返回已取到的部分并如实停止 —— 不做"猜名字"的补救。
pub fn read_name(r: &Reader<'_>, seq: Tlv) -> Vec<Rdn> {
    let mut out = Vec::new();
    for (rdn, _) in children(r, seq) {
        if out.len() >= MAX_RDNS {
            break;
        }
        if rdn.tag != T_SET {
            continue;
        }
        for (atv, _) in children(r, rdn) {
            if atv.tag != T_SEQUENCE {
                continue;
            }
            let mut items = children(r, atv);
            let Some((oid, _)) = items.next() else {
                continue;
            };
            let Some((val, _)) = items.next() else {
                continue;
            };
            if oid.tag != T_OID {
                continue;
            }
            let Some(oid_bytes) = r.slice(oid.start, oid.len) else {
                continue;
            };
            let Some(text) = text_of(r, val) else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            out.push(Rdn {
                key: attr_kind(oid_bytes).to_string(),
                value: text,
            });
        }
    }
    out
}

/// 名字渲染成单行：`CN=Microsoft Windows, O=Microsoft Corporation, C=US`。
///
/// **顺序是反的**：DER 里 RDNSequence 通常按 `C → O → OU → CN` 存，而 Windows/.NET 与 OpenSSL
/// 的 oneline 显示都是 `CN` 在前。S7 的 `signer_prefix` 是按前缀比对的，所以这里必须跟
/// 现实里那串能被抄进规则文本的显示形态一致 —— 否则规则永远匹配不上，还以为是签名问题。
pub fn render_name(name: &[Rdn]) -> String {
    name.iter()
        .rev()
        .map(|r| r.to_string())
        .collect::<Vec<String>>()
        .join(", ")
}

/// 取 `SEQUENCE` 的第 n 个子元素。
pub fn nth(r: &Reader<'_>, seq: Tlv, n: usize) -> Option<Tlv> {
    children(r, seq).nth(n).map(|(t, _)| t)
}

/// Authenticode 签名者身份（可伪造的字符串，用途见 `Tables::signer_names`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerNames {
    pub subject: String,
    pub issuer: String,
}

/// 判断一个 SEQUENCE 是不是 Certificate：它的第一个子元素是 tbsCertificate，
/// 而 tbs 的第一个成员要么是 `[0] version`，要么是 `INTEGER serialNumber`。
/// `SEQUENCE OF Certificate` 的第一个子元素则是 SEQUENCE —— 两者因此可区分，不需要猜。
fn looks_like_certificate(r: &Reader<'_>, tlv: Tlv) -> bool {
    if tlv.tag != T_SEQUENCE {
        return false;
    }
    let Some(tbs) = nth(r, tlv, 0) else {
        return false;
    };
    if tbs.tag != T_SEQUENCE {
        return false;
    }
    matches!(nth(r, tbs, 0), Some(first) if first.tag == T_INTEGER || first.tag == 0xA0)
}

/// 解 PKCS#7 ContentInfo → SignedData → certificates，并按 signerInfos 点名的那张证书取身份。
///
/// 任何一步结构不符就返回 `None`：这里做的是"认出可识别的签名结构"，不是"尽力拼个名字"。
///
/// 返回的**不止一个身份**：驱动/系统组件常被交叉签名，外层 PKCS#7 的签名者是 OEM（如 `CN=Lenovo`），
/// 而 `msCounterSign` 里嵌的那层 Authenticode 才是 Windows 自己显示的 `CN=Microsoft Windows
/// Hardware Compatibility Publisher`。WinVerifyTrust 报的是后者。只给一个名字的话，运维照
/// Windows 详情抄出来的规则就永远匹配不上 —— 所以这里把两层都交出去，由 S7 自己决定比哪一层。
pub fn signer_identities(blob: &[u8]) -> Vec<SignerNames> {
    let mut out = Vec::new();
    let r = Reader::new(blob);
    let Some((content_info, _)) = read_tlv(&r, 0) else {
        return out;
    };
    collect_signers(&r, content_info, 0, &mut out);
    out
}

/// 兼容入口：只要第一个身份（外层签名者）。
pub fn signer_from_pkcs7(blob: &[u8]) -> Option<SignerNames> {
    signer_identities(blob).into_iter().next()
}

/// Authenticode 的交叉证书属性 `SpcCrossCertificate3` = 1.3.6.1.4.1.311.2.4.1，
/// 里面是一整份内嵌 PKCS#7（WHQL 发布方证书 + 微软根交叉链）。
///
/// **刻意不跟进 pkcs#9 counterSignature（1.2.840.113549.1.9.6）**：那一层是时间戳机构的签名，
/// 把它当"签名身份"交出去，S7 就会拿 DigiCert 的时间戳响应者去比对发布方规则 ——
/// 对账第一遍那 6 个 WHQL 驱动正是错在这里。
const OID_SPC_CROSS_CERTIFICATE_V3: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

/// 属性容器里内嵌的那些 ContentInfo。
///
/// `authenticatedAttributes` 是 `[0]`、`unauthenticatedAttributes` 是 `[1]` ——
/// 真实样本里交叉证书落在后者，所以两个容器都扫：谁在哪一侧不该由解析器猜。
fn nested_authenticode_content_infos<'a>(
    r: &Reader<'a>,
    signer_info: Tlv,
) -> impl Iterator<Item = Tlv> + 'a {
    let mut found: Vec<Tlv> = Vec::new();
    for container in children(r, signer_info).map(|(t, _)| t) {
        if container.tag != 0xA0 && container.tag != 0xA1 {
            continue;
        }
        for attr in children(r, container).map(|(t, _)| t) {
            if attr.tag != T_SEQUENCE {
                continue;
            }
            let Some(oid) = nth(r, attr, 0) else { continue };
            let Some(oid_bytes) = r.slice(oid.start, oid.len) else {
                continue;
            };
            if oid_bytes != OID_SPC_CROSS_CERTIFICATE_V3 {
                continue;
            }
            // 属性形态是 SEQUENCE { OID, SET OF ANY }
            let Some(values) = nth(r, attr, 1) else {
                continue;
            };
            for v in children(r, values).map(|(t, _)| t) {
                if v.tag == T_SEQUENCE {
                    found.push(v);
                }
            }
        }
    }
    found.into_iter()
}

/// 一层 ContentInfo → 签名身份，并顺着交叉证书属性往里再收一层。
fn collect_signers(r: &Reader<'_>, content_info: Tlv, depth: u8, out: &mut Vec<SignerNames>) {
    if depth > 2 || out.len() >= 4 || content_info.tag != T_SEQUENCE {
        return;
    }
    // ContentInfo = { contentType OID, [0] EXPLICIT content }
    let Some(explicit) = nth(r, content_info, 1) else {
        return;
    };
    if explicit.tag != 0xA0 {
        return;
    }
    let Some(signed_data) = read_tlv(r, explicit.start).map(|(t, _)| t) else {
        return;
    };
    if signed_data.tag != T_SEQUENCE {
        return;
    }
    let Some(names) = signed_data_signer(r, signed_data) else {
        return;
    };
    out.push(names);
    // 嵌套层：signerInfos 第一条里的交叉证书
    let Some(si) = last_set_child(r, signed_data)
        .and_then(|s| children(r, s).map(|(t, _)| t).find(|t| t.tag == T_SEQUENCE))
    else {
        return;
    };
    for nested_ci in nested_authenticode_content_infos(r, si) {
        collect_signers(r, nested_ci, depth + 1, out);
    }
}

/// 从 SignedData 里挑出 signerInfos 点名的那张证书。
fn signed_data_signer(r: &Reader<'_>, signed_data: Tlv) -> Option<SignerNames> {
    // SignedData 的 certificates [0]；没有它就谈不上签名者
    let certs = children(r, signed_data)
        .map(|(t, _)| t)
        .find(|t| t.tag == 0xA0)?;
    let mut pool: Vec<CertInPool> = Vec::new();
    let first = read_tlv(r, certs.start)?.0;
    // 两种真实形态都要吃下：[0] 直接摊平一串 Certificate（Windows 签的工具常用），
    // 以及 [0] 里套一个 SEQUENCE OF。
    let container = if looks_like_certificate(r, first) {
        certs
    } else {
        let inner = nth(r, first, 0)?;
        if !looks_like_certificate(r, inner) {
            return None;
        }
        first
    };
    for (cert, _) in children(r, container) {
        if !looks_like_certificate(r, cert) {
            continue;
        }
        let Some(tbs) = nth(r, cert, 0) else { continue };
        if let Some((names, serial)) = certificate_names_from_tbs(r, tbs) {
            pool.push(CertInPool { names, serial });
            if pool.len() >= 8 {
                break;
            }
        }
    }
    if pool.is_empty() {
        return None;
    }
    // 签名者 = signerInfos 点名的那张证书（按 issuer+serial 匹配）。
    // 拿"池里第一张"或"最叶子那张"都错过真实数据：WHQL 驱动池里摊了 CA、时间戳机构证书与 OEM 证书，
    // 三种挑法都会把签名者读成别人。
    if let Some((want_issuer, want_serial)) = signer_info_target(r, signed_data) {
        for c in &pool {
            if c.serial == want_serial && c.names.issuer == want_issuer {
                return Some(c.names.clone());
            }
        }
        for c in &pool {
            if c.serial == want_serial {
                return Some(c.names.clone());
            }
        }
        // 点名了但池里没有对应证书（签名结构与证书池被裁剪得不一致）：不猜
        return None;
    }
    // signerInfos 不可解析 → 无法知道谁是签名者。
    // 退回"池里第一张"或"最叶子那张"都被实测证伪过（会读到根证书或时间戳机构），
    // 所以这里选择如实返回 None：把猜出来的名字交给 S7 比误报更危险。
    None
}

/// SignedData 的最后一个 SET 子元素（digestAlgorithms 在前，signerInfos 在最后）。
fn last_set_child(r: &Reader<'_>, signed_data: Tlv) -> Option<Tlv> {
    children(r, signed_data)
        .map(|(t, _)| t)
        .filter(|t| t.tag == T_SET)
        .last()
}

/// 池里的一张证书：名字 + 序列号（原始 DER 内容字节，比对用）。
#[derive(Debug, Clone)]
struct CertInPool {
    names: SignerNames,
    serial: Vec<u8>,
}

/// 解 `signerInfos` 第一条里的 `issuerAndSerialNumber`：(签发者名, 序列号字节)。
fn signer_info_target(r: &Reader<'_>, signed_data: Tlv) -> Option<(String, Vec<u8>)> {
    // SignedData 里有两个 SET：digestAlgorithms 在前，signerInfos 在最后
    let signer_infos = children(r, signed_data)
        .map(|(t, _)| t)
        .filter(|t| t.tag == T_SET)
        .last()?;
    let first_info = children(r, signer_infos)
        .map(|(t, _)| t)
        .find(|t| t.tag == T_SEQUENCE)?;
    // SignerInfo = { version INTEGER, issuerAndSerialNumber SEQUENCE{issuer, serial}, ... }
    let iasn = nth(r, first_info, 1)?;
    if iasn.tag != T_SEQUENCE {
        return None;
    }
    let issuer = nth(r, iasn, 0)?;
    let serial = nth(r, iasn, 1)?;
    if issuer.tag != T_SEQUENCE || serial.tag != T_INTEGER {
        return None;
    }
    let name = render_name(&read_name(r, issuer));
    let serial_bytes = r.slice(serial.start, serial.len)?.to_vec();
    Some((name, serial_bytes))
}

fn certificate_names_from_tbs(r: &Reader<'_>, tbs: Tlv) -> Option<(SignerNames, Vec<u8>)> {
    let members: Vec<Tlv> = children(r, tbs).map(|(t, _)| t).collect();
    // version [0] 是 OPTIONAL：缺省时后面所有位置都前移一格
    let base = usize::from(members.first().is_some_and(|t| t.tag == 0xA0));
    // base 之后依次：serial INTEGER, sigalg SEQUENCE, issuer SEQUENCE, validity SEQUENCE, subject SEQUENCE
    let serial = *members.get(base)?;
    let issuer = *members.get(base + 2)?;
    let subject = *members.get(base + 4)?;
    if issuer.tag != T_SEQUENCE || subject.tag != T_SEQUENCE || serial.tag != T_INTEGER {
        return None;
    }
    let subject_name = render_name(&read_name(r, subject));
    let issuer_name = render_name(&read_name(r, issuer));
    if subject_name.is_empty() {
        return None;
    }
    Some((
        SignerNames {
            subject: subject_name,
            issuer: issuer_name,
        },
        r.slice(serial.start, serial.len)?.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ———— 测试用的 DER 写出器：只够造证书，不进产品路径 ————
    fn enc_len(mut n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else {
            let mut bytes = Vec::new();
            while n > 0 {
                bytes.insert(0, (n & 0xff) as u8);
                n >>= 8;
            }
            let mut out = vec![0x80 | bytes.len() as u8];
            out.extend(bytes);
            out
        }
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend(enc_len(content.len()));
        v.extend_from_slice(content);
        v
    }

    fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(T_SEQUENCE, &concat(parts))
    }
    fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(T_SET, &concat(parts))
    }
    fn oid(v: &[u8]) -> Vec<u8> {
        tlv(T_OID, v)
    }
    fn printable(s: &str) -> Vec<u8> {
        tlv(T_PRINTABLE, s.as_bytes())
    }
    fn integer(b: &[u8]) -> Vec<u8> {
        tlv(T_INTEGER, b)
    }
    const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
    const O_OID: &[u8] = &[0x55, 0x04, 0x0A];
    const C_OID: &[u8] = &[0x55, 0x04, 0x06];

    fn rdn_cn(value: &str) -> Vec<u8> {
        set(&[seq(&[oid(CN_OID), printable(value)])])
    }

    fn name(parts: &[Vec<u8>]) -> Vec<u8> {
        seq(parts)
    }

    /// 造一张最小可识别证书。`with_version` 控制 tbs 是否带 `[0] version`。
    fn certificate(subject: &str, issuer: &str, with_version: bool) -> Vec<u8> {
        let sig_alg = seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b])]);
        let mut tbs_parts: Vec<Vec<u8>> = Vec::new();
        if with_version {
            tbs_parts.push(tlv(0xA0, &integer(&[0x02])));
        }
        tbs_parts.extend([
            integer(&[0x01, 0x23]),
            sig_alg.clone(),
            name(&[rdn_cn(issuer)]),
            seq(&[integer(&[0x00]), integer(&[0xff])]),
            name(&[
                tlv(T_SET, &concat(&[seq(&[oid(C_OID), printable("US")])])),
                tlv(
                    T_SET,
                    &concat(&[seq(&[oid(O_OID), printable("Example Ltd")])]),
                ),
                rdn_cn(subject),
            ]),
        ]);
        let tbs = seq(&tbs_parts);
        seq(&[tbs, sig_alg, tlv(T_BITSTRING, b"sig")])
    }

    fn pkcs7(cert: &[u8], wrap_sequence_of: bool, issuer_cn: &str) -> Vec<u8> {
        let certset = if wrap_sequence_of {
            seq(&[cert.to_vec()])
        } else {
            cert.to_vec()
        };
        let signed_data = seq(&[
            integer(&[0x01]),
            set(&[seq(&[oid(&[
                0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ])])]),
            seq(&[oid(&[
                0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04,
            ])]),
            tlv(0xA0, &certset),
            // 没有 signerInfos 就不猜签名者（产品语义），所以测试必须点名这张证书
            set(&[signer_info(issuer_cn, &[0x01, 0x23])]),
        ]);
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]),
            tlv(0xA0, &signed_data),
        ])
    }

    #[test]
    fn subject_and_issue_are_rendered_cn_first() {
        // DER 里是 C → O → CN，显示必须反成 CN → O → C（与 Windows/.NET 一致）
        let cert = certificate("Example Signer", "Example CA", true);
        let blob = pkcs7(&cert, true, "Example CA");
        let got = signer_from_pkcs7(&blob).expect("应能认出签名者");
        assert_eq!(got.subject, "CN=Example Signer, O=Example Ltd, C=US");
        assert_eq!(got.issuer, "CN=Example CA");
    }

    #[test]
    fn both_certificate_set_shapes_are_handled() {
        let cert = certificate("S", "I", false);
        // [0] 里直接就是 Certificate（没有 SEQUENCE OF 外壳）
        let direct = signer_from_pkcs7(&pkcs7(&cert, false, "I")).expect("直放证书也应识别");
        assert_eq!(direct.subject, "CN=S, O=Example Ltd, C=US");
        let wrapped = signer_from_pkcs7(&pkcs7(&cert, true, "I")).expect("SEQUENCE OF 也要识别");
        assert_eq!(wrapped.subject, "CN=S, O=Example Ltd, C=US");
    }

    /// 主题与签发者都只用 CN，好让"CA 的主题 == 叶证书的签发者"这两个字符串真能相等。
    fn simple_cert(subject: &str, issuer: &str, serial: u8) -> Vec<u8> {
        let sig_alg = seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b])]);
        let tbs = seq(&[
            tlv(0xA0, &integer(&[0x02])),
            integer(&[serial]),
            sig_alg.clone(),
            name(&[rdn_cn(issuer)]),
            seq(&[integer(&[0x00]), integer(&[0xff])]),
            name(&[rdn_cn(subject)]),
        ]);
        seq(&[tbs, sig_alg, tlv(T_BITSTRING, b"sig")])
    }

    /// 一条 signerInfo：version + issuerAndSerialNumber（点名某张证书）+ digestAlg
    fn signer_info(issuer_cn: &str, serial: &[u8]) -> Vec<u8> {
        seq(&[
            integer(&[0x01]),
            seq(&[name(&[rdn_cn(issuer_cn)]), integer(serial)]),
            seq(&[oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])]),
        ])
    }

    fn signed_data_with_pool(pool_content: Vec<u8>, infos: Vec<Vec<u8>>) -> Vec<u8> {
        let signed_data = seq(&[
            integer(&[0x01]),
            set(&[]),
            seq(&[oid(&[
                0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04,
            ])]),
            tlv(0xA0, &pool_content),
            set(&infos),
        ]);
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]),
            tlv(0xA0, &signed_data),
        ])
    }

    #[test]
    fn signer_is_named_by_signerinfos_not_by_pool_order() {
        // WHQL 驱动的真实形态：证书池里先摊 CA/交叉证书，再摊签名者。
        // 取"第一张"会解出 CA，取"最叶子那张"会解出时间戳机构 —— 两种都在实测里错过。
        let ca = simple_cert("WHQL CA", "Root", 0x11);
        let leaf = simple_cert("Device Leaf", "WHQL CA", 0x22);
        let mut pool = Vec::new();
        pool.extend_from_slice(&ca);
        pool.extend_from_slice(&leaf);
        let got = signer_from_pkcs7(&signed_data_with_pool(
            pool.clone(),
            vec![signer_info("WHQL CA", &[0x22])],
        ))
        .expect("signerInfos 点名的证书必须被挑出来");
        assert_eq!(got.subject, "CN=Device Leaf");
        assert_eq!(got.issuer, "CN=WHQL CA");

        // 池顺序反过来结果必须一致：点名靠 issuer+serial，不靠位置
        let mut flipped = Vec::new();
        flipped.extend_from_slice(&leaf);
        flipped.extend_from_slice(&ca);
        assert_eq!(
            signer_from_pkcs7(&signed_data_with_pool(
                flipped,
                vec![signer_info("WHQL CA", &[0x22])]
            ))
            .unwrap()
            .subject,
            "CN=Device Leaf"
        );

        // signerInfos 为空 → 不知道签名者，必须是 None，而不是"挑一张看起来像的"
        assert_eq!(
            signer_from_pkcs7(&signed_data_with_pool(pool.clone(), vec![])),
            None,
            "没有 signerInfos 时不许猜签名者"
        );
        // 点名了池里没有的序列号 → 同样不许猜
        assert_eq!(
            signer_from_pkcs7(&signed_data_with_pool(
                pool,
                vec![signer_info("WHQL CA", &[0x77])]
            )),
            None
        );
    }

    #[test]
    fn version_absent_shifts_the_positional_fields() {
        // base 逻辑写反时，issuer/subject 会整体错一格 —— 这两条测试就是钉住它的
        let with_v = certificate("SubjectV", "IssuerV", true);
        let no_v = certificate("SubjectN", "IssuerN", false);
        assert_eq!(
            signer_from_pkcs7(&pkcs7(&with_v, true, "IssuerV"))
                .unwrap()
                .subject,
            "CN=SubjectV, O=Example Ltd, C=US"
        );
        assert_eq!(
            signer_from_pkcs7(&pkcs7(&no_v, true, "IssuerN"))
                .unwrap()
                .subject,
            "CN=SubjectN, O=Example Ltd, C=US"
        );
    }

    #[test]
    fn malformed_structures_return_none_instead_of_guessing() {
        let cert = certificate("S", "I", true);
        let good = pkcs7(&cert, true, "I");
        assert!(signer_from_pkcs7(&good).is_some());
        for cut in 0..good.len().min(60) {
            // 截断只能得到 None 或 panic 之外的结果；这里要求不 panic
            let _ = signer_from_pkcs7(&good[..cut]);
        }
        // 顶层不是 SEQUENCE
        assert!(signer_from_pkcs7(&tlv(T_SET, b"xx")).is_none());
        // 空输入
        assert!(signer_from_pkcs7(&[]).is_none());
        // 全零：不可能被读成某个真实名字
        assert!(signer_from_pkcs7(&[0u8; 64]).is_none());
    }

    #[test]
    fn long_form_lengths_and_deep_nesting_are_bounded() {
        // 构造一个长度字段撒谎的外壳：内容不足声明长度 → 必须拒绝而不是越界
        let lying = {
            let mut v = vec![T_SEQUENCE];
            v.extend(enc_len(4000));
            v.extend_from_slice(b"short");
            v
        };
        assert!(signer_from_pkcs7(&lying).is_none());
        // 自身声明超界的嵌套
        let mut blob = Vec::new();
        for _ in 0..MAX_DEPTH + 40 {
            blob.push(T_SEQUENCE);
            blob.push(0x01);
        }
        assert!(signer_from_pkcs7(&blob).is_none());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut state = 0xDEAD_BEEF_CAFE_1234u64;
        for round in 0..4000 {
            let n = 1 + (round % 40);
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                v.push((state >> 33) as u8);
            }
            let _ = signer_from_pkcs7(&v);
        }
    }
}
