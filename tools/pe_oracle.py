#!/usr/bin/env python3
"""pe_oracle.py —— 独立实现的 PE 解析器，用作 Ring6 r6-pe 的交叉验证 oracle。

故意不复用任何 Rust 代码，也不使用第三方库（pefile 不装），这样两边同时犯同一个错的概率很低。
用法：
    python tools/pe_oracle.py <文件...>
输出：每个文件一段 JSON（单行），字段与 r6-pe 的对应物一一可对。
"""
import hashlib
import json
import math
import struct
import sys


def u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def u64(b, o):
    return struct.unpack_from('<Q', b, o)[0]


def cstr(b, o, limit=512):
    if o >= len(b):
        return None
    end = b.find(b'\0', o, min(len(b), o + limit))
    if end < 0:
        end = min(len(b), o + limit)
    return b[o:end]


def parse(data):
    out = {'ok': False, 'err': None}
    try:
        if len(data) < 0x40 or data[:2] != b'MZ':
            out['err'] = 'not mz'
            return out
        nt = u32(data, 0x3c)
        if data[nt:nt + 4] != b'PE\0\0':
            out['err'] = 'no pe sig'
            return out
        coff = nt + 4
        machine = u16(data, coff)
        nsec = u16(data, coff + 2)
        ts = u32(data, coff + 4)
        sizeopt = u16(data, coff + 16)
        chars = u16(data, coff + 18)
        opt = coff + 20
        magic = u16(data, opt)
        plus = (magic == 0x20b)
        ep = u32(data, opt + 16)
        if plus:
            imgbase = u64(data, opt + 24)
            align_sec = u32(data, opt + 32)
            align_file = u32(data, opt + 36)
            sizeofimg = u32(data, opt + 56)
            sizeofhdr = u32(data, opt + 60)
            cks = u32(data, opt + 64)
            subsys = u16(data, opt + 68)
            dllchars = u16(data, opt + 70)
            nrva = u32(data, opt + 108)
            dirs_off = opt + 112
        else:
            imgbase = u32(data, opt + 28)
            align_sec = u32(data, opt + 32)
            align_file = u32(data, opt + 36)
            sizeofimg = u32(data, opt + 56)
            sizeofhdr = u32(data, opt + 60)
            cks = u32(data, opt + 64)
            subsys = u16(data, opt + 68)
            dllchars = u16(data, opt + 70)
            nrva = u32(data, opt + 92)
            dirs_off = opt + 96
        table = opt + sizeopt
        sections = []
        for i in range(nsec):
            o = table + i * 40
            name = cstr(data, o, 8) or b''
            vsz = u32(data, o + 8)
            va = u32(data, o + 12)
            rsz = u32(data, o + 16)
            rptr = u32(data, o + 20)
            # Characteristics 在项内偏移 36；o+24 是 PointerToRelocations（恒 0）。
            # 这里曾与 Rust 侧犯同一个错（同一个"按顺序排"的心智模型），于是双实现对账
            # 对它完全不设防 —— 抓到它的是真实数据（每个节的属性都是 0 太荒谬）
            # 和 SDK 头文件，不是对账本身。
            schars = u32(data, o + 36)
            sections.append({'name': name.decode('latin1'), 'va': va, 'vsz': vsz,
                             'raw': rptr, 'rsz': rsz, 'chars': schars})
        dirs = []
        for i in range(min(nrva, 16)):
            dirs.append((u32(data, dirs_off + i * 8), u32(data, dirs_off + i * 8 + 4)))
        while len(dirs) < 16:
            dirs.append((0, 0))

        def to_off(rva):
            if rva < sizeofhdr and rva < len(data):
                return rva
            for s in sections:
                span = max(s['vsz'], s['rsz'])
                if s['va'] <= rva < s['va'] + span and span > 0:
                    o = s['raw'] + (rva - s['va'])
                    return o if o < len(data) else None
            return None

        # 导入表
        imports = []
        d = dirs[1]
        if d[0]:
            off = to_off(d[0])
            while off is not None and off + 20 <= len(data):
                ilt, _ts, _fc, name_rva, iat = (u32(data, off), u32(data, off + 4),
                                                u32(data, off + 8), u32(data, off + 12),
                                                u32(data, off + 16))
                if ilt == 0 and name_rva == 0 and iat == 0:
                    break
                noff = to_off(name_rva)
                if noff is None:
                    break
                imports.append({'dll': (cstr(data, noff, 260) or b'').decode('latin1'),
                                'funcs': read_thunks(data, to_off(ilt or iat), iat, plus)})
                off += 20
                if len(imports) > 4096:
                    break

        # 导出表
        exports = None
        d = dirs[0]
        if d[0]:
            off = to_off(d[0])
            if off is not None and off + 40 <= len(data):
                name = (cstr(data, to_off(u32(data, off + 12)) or 0, 260) or b'').decode('latin1')
                base = u32(data, off + 16)
                nf = u32(data, off + 20)
                nn = u32(data, off + 24)
                afunc = to_off(u32(data, off + 28))
                aname = to_off(u32(data, off + 32))
                aord = to_off(u32(data, off + 36))
                names = []
                fwd = 0
                if None not in (afunc, aname, aord):
                    for i in range(min(nn, 65536)):
                        nrva = u32(data, aname + i * 4)
                        no = to_off(nrva)
                        if no is not None:
                            names.append((cstr(data, no, 512) or b'').decode('latin1'))
                        idx = u16(data, aord + i * 2)
                        frva = u32(data, afunc + idx * 4)
                        if d[0] <= frva < d[0] + d[1]:
                            fwd += 1
                exports = {'name': name, 'base': base, 'num_functions': nf,
                           'num_names': nn, 'forwarded': fwd, 'names': names}

        # 调试目录（RSDS）
        pdb = None
        d = dirs[6]
        if d[0]:
            off = to_off(d[0])
            for i in range(max(1, min(d[1] // 28, 64))):
                if off is None or off + 28 > len(data):
                    break
                typ = u32(data, off + 12)
                sz = u32(data, off + 16)
                rva = u32(data, off + 20)
                ptr = u32(data, off + 24)
                pos = to_off(rva)
                if pos is None and ptr:
                    pos = ptr
                if pos is not None and data[pos:pos + 4] == b'RSDS':
                    p = cstr(data, pos + 24, 1024)
                    if p:
                        pdb = p.decode('latin1')
                        break
                if typ == 2 and pdb:
                    break
                off += 28

        # TLS
        tls_callbacks = 0
        d = dirs[9]
        if d[0]:
            off = to_off(d[0])
            if off is not None:
                fmt = '<Q' if plus else '<I'
                cb_va = struct.unpack_from(fmt, data, off + (24 if plus else 12))[0]
                cb = to_off(cb_va - imgbase) if cb_va else None
                while cb is not None and tls_callbacks < 64:
                    v = struct.unpack_from(fmt, data, cb)[0]
                    if v == 0:
                        break
                    tls_callbacks += 1
                    cb += 8 if plus else 4

        # 加载配置里的 GuardFlags
        guard_flags = 0
        lc_size = 0
        d = dirs[10]
        if d[0]:
            off = to_off(d[0])
            if off is not None:
                lc_size = u32(data, off)
                goff = 144 if plus else 88
                if lc_size >= goff + 4 and off + goff + 4 <= len(data):
                    guard_flags = u32(data, off + goff)

        # 证书（目录 4 是文件偏移）
        cert = False
        d = dirs[4]
        if d[0]:
            o = d[0]
            if o + 8 <= len(data):
                ln = u32(data, o)
                ctype = u16(data, o + 6)
                cert = (ln >= 8 and o + ln <= len(data) and ctype == 2)

        clr = None
        d = dirs[14]
        if d[0]:
            off = to_off(d[0])
            if off is not None:
                meta = to_off(u32(data, off + 8))
                clr = {'cb': u32(data, off), 'flags': u32(data, off + 16),
                       'bsjb': bool(meta is not None and data[meta:meta + 4] == b'BSJB')}

        # 可选头的版本字段：PE32 与 PE32+ 在偏移 40..52 上布局相同（magic 与 ImageBase
        # 宽度的差异都在 40 之前）。vec2 的 8 列 opt.*_version 直接取这里，不再填 0 ——
        # 填 0 的那段时间里，训练侧有真值（EMBER 实测 major_subsystem_version 4/5/6 为主），
        # 服务侧恒 0，是典型的"分数偏低且不报错"。
        ver = {
            'major_image_version': u16(data, opt + 44),
            'minor_image_version': u16(data, opt + 46),
            'major_linker_version': data[opt + 2],
            'minor_linker_version': data[opt + 3],
            'major_operating_system_version': u16(data, opt + 40),
            'minor_operating_system_version': u16(data, opt + 42),
            'major_subsystem_version': u16(data, opt + 48),
            'minor_subsystem_version': u16(data, opt + 50),
        }

        # 节熵（shannon，比特/字节）：在**原始字节**上算、越界即按可读部分截断。
        # 之前 sections 里没有这个键，下游 `s.get("entropy", 0)` 于是恒取 0 ——
        # 三列 section.entropy.* 就这样静默死掉了（见 vec1_oracle 的对账注释）。
        def shannon(b):
            if not b:
                return 0.0
            hist = [0] * 256
            for x in b:
                hist[x] += 1
            ln = len(b)
            acc = 0.0
            for c in hist:
                if c:
                    p = c / ln
                    acc -= p * math.log2(p)
            return acc

        for s in sections:
            st = min(s['raw'], len(data))
            en = min(s['raw'] + s['rsz'], len(data))
            s['entropy'] = shannon(data[st:en]) if en > st else 0.0

        # 校验和（跳过 CheckSum 字段本身）
        ck_cks_off = opt + 64
        total = 0
        i = 0
        n = len(data)
        while i + 1 < n:
            if i == ck_cks_off:
                i += 4
                continue
            total += u16(data, i)
            i += 2
        if i < n:
            total += data[i]
        while total >> 16:
            total = (total >> 16) + (total & 0xFFFF)
        computed = ((total & 0xFFFF) + n) & 0xFFFFFFFF

        out.update({
            'ok': True, 'machine': machine, 'sections': sections, 'timestamp': ts,
            'characteristics': chars, 'dll_characteristics': dllchars, 'pe32plus': plus,
            'entry_point_rva': ep, 'image_base': imgbase, 'size_of_image': sizeofimg,
            'size_of_headers': sizeofhdr, 'section_alignment': align_sec,
            'file_alignment': align_file, 'checksum_declared': cks, 'checksum_computed': computed,
            'subsystem': subsys, 'imports': imports, 'exports': exports, 'pdb': pdb,
            'tls_callbacks': tls_callbacks, 'guard_flags': guard_flags, 'loadcfg_size': lc_size,
            'cert_signed': cert, 'clr': clr,
            'dirs': [{'rva': a, 'size': b} for a, b in dirs],
            'number_of_rva_and_sizes': nrva,
            'file_len': n,
        })
        out.update(ver)
        return out
    except Exception as e:  # noqa: BLE001
        out['err'] = f'{type(e).__name__}: {e}'
        return out


def read_thunks(data, off, iat_rva, plus):
    funcs = []
    if off is None:
        return funcs
    fmt = '<Q' if plus else '<I'
    width = 8 if plus else 4
    flag = 1 << 63 if plus else 1 << 31
    while off + width <= len(data) and len(funcs) < 8192:
        v = struct.unpack_from(fmt, data, off)[0]
        if v == 0:
            break
        if v & flag:
            funcs.append('#%d' % (v & 0xFFFF))
        else:
            # 名字需要 RVA→偏移，复用调用方注入的映射函数
            no = globals()['TOOFF'](v & 0x7FFFFFFF)
            if no is None or no + 2 > len(data):
                break
            nm = cstr(data, no + 2, 512)
            if not nm:
                break
            funcs.append(nm.decode('latin1'))
        off += width
    return funcs


def kv_lines(o):
    """扁平 k=v 输出：让 Rust 侧不需要 JSON 解析库就能逐字段对账。"""
    out = [f'ok={1 if o.get("ok") else 0}']
    if not o.get('ok'):
        out.append(f"err={o.get('err')}")
        return out
    scalars = ('machine', 'pe32plus', 'image_base', 'entry_point_rva', 'size_of_image',
               'size_of_headers', 'section_alignment', 'file_alignment',
               'checksum_declared', 'checksum_computed', 'subsystem', 'timestamp',
               'characteristics', 'dll_characteristics', 'tls_callbacks', 'guard_flags',
               'loadcfg_size', 'cert_signed', 'file_len')
    for k in scalars:
        v = o.get(k)
        out.append(f'{k}={1 if v is True else (0 if v is False else v)}')
    for i, s in enumerate(o['sections']):
        out.append(f"sec.{i}.name={s['name']}")
        for k in ('va', 'vsz', 'raw', 'rsz', 'chars'):
            out.append(f"sec.{i}.{k}={s[k]}")
    out.append(f'sec_count={len(o["sections"])}')
    for i, d in enumerate(o['dirs']):
        out.append(f'dir.{i}.rva={d["rva"]}')
        out.append(f'dir.{i}.size={d["size"]}')
    out.append(f'imp_count={len(o["imports"])}')
    for i, im in enumerate(o['imports']):
        out.append(f'imp.{i}.dll={im["dll"]}')
        out.append(f'imp.{i}.nfuncs={len(im["funcs"])}')
        out.append('imp.{0}.funcs={1}'.format(i, ','.join(im['funcs'])))
    e = o.get('exports')
    if e:
        out.append(f'exports.name={e["name"]}')
        out.append(f'exports.base={e["base"]}')
        out.append(f'exports.num_functions={e["num_functions"]}')
        out.append(f'exports.num_names={e["num_names"]}')
        out.append(f'exports.forwarded={e["forwarded"]}')
        out.append('exports.names=' + ','.join(e['names'][:512]))
    else:
        out.append('exports=none')
    out.append(f'pdb={o["pdb"] if o["pdb"] else ""}')
    c = o.get('clr')
    out.append(f'clr={0 if c is None else (1 if c["bsjb"] else 2)}')
    return out


def norm_dll(d):
    """规范化导入 DLL 名：小写 → 剥前导路径 → 去尾部 .dll。

    这份文档化口径就是口径本身：Rust 侧按它实现，Python 侧按它实现，两边对不上就是有一边错。
    """
    base = d.replace('\\', '/').split('/')[-1].lower()
    return base[:-4] if base.endswith('.dll') else base


def read_delay(data, off, to_off, plus_width):
    """解析 IMAGE_DELAYLOAD_DESCRIPTOR 链（32 字节/项），返回 [{'dll','funcs'}]。

    口径与 Rust 侧一致：**延迟导入算导入**。把 API 挪到延迟表不该改变导入特征，
    否则"全部走 delay load"就成了免费的锚点逃逸。
    """
    out = []
    if off is None:
        return out
    while off + 32 <= len(data):
        attrs, name_rva, _hmod, iat, intl = (
            u32(data, off), u32(data, off + 4), u32(data, off + 8),
            u32(data, off + 12), u32(data, off + 16))
        # 终止符只看 name：与 Rust 侧同口径。名字取不出来还往下走，读到的就是代码字节。
        if name_rva == 0:
            break
        # grAttrs bit0（RvaBased）=1 → 描述符其余字段是 RVA（规范：链接器必须置 1）；
        # =0 → 与 Rust 侧约定按原始文件偏移读。这个方向一度写反，于是本机
        # SysWOW64\kernel32.dll（attrs=1）被按偏移解析，DLL 名读成 `\x10ß\x05`
        # 这样的代码字节 —— 名字进 impash，键就整体漂移，"规则命不中"看起来
        # 像"没见过这个家族"，而实际是我把键算错了。
        map_ = to_off if (attrs & 1) == 1 else (lambda r: r if r < len(data) else None)
        noff = map_(name_rva)
        if noff is None:
            break
        dll = (cstr(data, noff, 260) or b"").decode("latin1")
        funcs = []
        tbl = map_(intl or iat)
        # 延迟表的 thunk 与常规导入表同样按镜像位宽取（PE32+ 是 8 字节）。
        # 这一度被写成固定 4 字节，于是 dll-only 对得上、dllunc 对不上 ——
        # 两边"看起来都在解析延迟导入"，实际读的是不同的数组。
        width, flag = (8, 1 << 63) if plus_width else (4, 1 << 31)
        fmt = '<Q' if plus_width else '<I'
        if tbl is not None:
            while tbl + width <= len(data) and len(funcs) < 4096:
                v = struct.unpack_from(fmt, data, tbl)[0]
                if v == 0:
                    break
                if v & flag:
                    funcs.append("#%d" % (v & 0xFFFF))
                else:
                    # thunk 里的名字永远是 RVA（IMAGE_THUNK_DATA 的定义就是这么写的），
                    # 不受 grAttrs 影响：那一位只管描述符自己的四个字段。
                    nn = to_off(v & 0x7FFFFFFF)
                    if nn is None or nn + 2 > len(data):
                        break
                    nm = cstr(data, nn + 2, 512)
                    if not nm:
                        break
                    funcs.append(nm.decode("latin1"))
                tbl += width
        out.append({"dll": dll, "funcs": funcs})
        off += 32
        if len(out) > 512:
            break
    return out


def impash(data, o, to_off):
    """导入哈希（dll-only 与 dll\\func 两级）。MD5 在此仅作标识符。

    无导入时返回两个空串（而不是"空字符串的 MD5"）：让所有无导入 PE 撞在同一个锚点上，
    等于写出一条会误伤一片的规则。
    """
    dlls = set()
    pairs = set()
    imps = list(o['imports'])
    dirs = o.get('dirs') or []
    if len(dirs) > 13 and dirs[13]['rva']:
        imps += read_delay(data, to_off(dirs[13]['rva']), to_off, bool(o.get('pe32plus')))
    for im in imps:
        d = norm_dll(im['dll'])
        if not d:
            continue
        dlls.add(d)
        for f in im['funcs']:
            name = f.lower() if f.startswith('#') else f.lower()
            if name:
                pairs.add(d + '\\' + name)
    dll_s = '.'.join(sorted(dlls))
    full_s = ','.join(sorted(pairs))
    h = lambda s: hashlib.md5(s.encode('latin1', 'replace')).hexdigest() if s else ''
    return h(dll_s), h(full_s)


def rich_header(data):
    """MSVC 链接器 Rich 头的独立实现。返回 (dans_off, key, 条目数) 或 None。

    key **不是**"`Rich` 前面那个 dword"。本机真实系统二进制否掉了这个常见说法：
    kernel32.dll 的 `Rich` 在 0xe0，它前面那个 dword 是 0x54f34ddc，拿它当 key 去解 0x80
    得到的是 `EanS` 而不是 `DanS`。真实布局是
        DanS^key | 0^key 0^key 0^key | (id_ver^key, count^key) x n | 'Rich'
    所以 key 从 **DanS 之后的三个填充 dword** 取（0^key 就是 key 本身），
    而 `Rich` 前那个 dword 是最后一条的 count。
    三个约束必须同时成立才算找到：DanS 异或对得上、填充三连等、条目长度是 8 的倍数 ——
    只搜 `Rich` 四字节会把非 MSVC 二进制误判成 MSVC 链接的，而那正是这个特征的唯一信息量。
    """
    hi = min(u32(data, 0x3c), len(data))
    if hi < 0x60:
        return None
    r = data.rfind(b'Rich', 0x40, hi)
    if r < 0:
        return None
    dans = struct.unpack('<I', b'DanS')[0]
    q = r - 12
    q -= q % 4
    while q >= 0x48:
        k = u32(data, q)
        if k and (u32(data, q - 4) ^ k) == dans \
           and u32(data, q + 4) == k and u32(data, q + 8) == k:
            body = r - (q + 12)
            if body % 8 == 0:
                n = body // 8
            elif body >= 12 and (body - 4) % 8 == 0 and u32(data, r - 4) == k:
                n = (body - 4) // 8
            else:
                n = 0
            if n >= 1:
                return (q - 4, k, n)
        q -= 4
    return None


def features(data, o, to_off):
    """L3 特征向量（v1）的独立实现，与 r6-ml 的 FEATURES 逐项对账。

    口径两边各写一份、共用同一张"名字 + 归一化分母"表：跨实现给出同一个整数，
    才允许"这个特征算对了"进入结论。对账范围只包含**文件事实**；
    `overlay_permille` / `packer_name_hint` 不在这里 ——
    前者的边界规则（证书目录不算 overlay、+16 字节余量）与后者的词表都是 r6-pe
    单方定义的东西，拿它跟自己对账等于自证。

    **`rich_header_present` 以前也被排除，理由是"XOR 结构识别是启发层自己的约定"——
    这条理由是错的**：Rich 头是 Microsoft 链接器写进文件里的格式事实，不是我们的约定。
    而被排除的这段时间里，Rust 侧那个特征恰好因为对应信号从不发射而恒为 0：
    没进对账的特征就是会这样静默坏掉。现在它参与对账。
    """
    BINARY = 1000
    S_EXEC, S_WRITE = 0x20000000, 0x80000000
    DC_ASLR, DC_NX, DC_CF = 0x0040, 0x0100, 0x4000

    def norm(raw, scale):
        return min(1000, (int(raw) * 1000) // int(scale)) if scale else 0

    secs = o['sections']
    n = len(data)
    exec_n = sum(1 for s in secs if s['chars'] & S_EXEC)
    write_n = sum(1 for s in secs if s['chars'] & S_WRITE)
    rwx_n = sum(1 for s in secs if (s['chars'] & S_EXEC) and (s['chars'] & S_WRITE))

    def shannon(b):
        if not b:
            return 0.0
        hist = {}
        for x in b:
            hist[x] = hist.get(x, 0) + 1
        ln = len(b)
        acc = 0.0
        for c in hist.values():
            p = c / ln
            acc -= p * math.log2(p)
        return acc

    ents = []
    for s in secs:
        st, ln = s['raw'], s['rsz']
        en = st + ln
        if st > n or en > n or en <= st:
            continue
        # 量化到 1‰，half-up 取整（与 Rust 的 f64::round 对非负数一致）
        ents.append(int(math.floor(shannon(data[st:en]) * 125.0 + 0.5)))
    ent_max = min(1000, max(ents)) if ents else 0
    ent_mean = min(1000, sum(ents) // len(ents)) if ents else 0

    imps = list(o['imports'])
    dirs = o.get('dirs') or []
    delay = []
    if len(dirs) > 13 and dirs[13]['rva']:
        delay = read_delay(data, to_off(dirs[13]['rva']), to_off, bool(o.get('pe32plus')))
    api_total = sum(len(i['funcs']) for i in imps) + sum(len(i['funcs']) for i in delay)
    exp_names = len(o['exports']['names']) if o.get('exports') else 0

    # 异常目录：Begin@0 / End@4 / Info@8，unwind 头 version=低 3 位、flags=高 5 位
    entries = coverage = 0
    if o.get('machine') == 0x8664 and len(dirs) > 3 and dirs[3]['rva']:
        off = to_off(dirs[3]['rva'])
        code = sum(s['vsz'] for s in secs if s['chars'] & S_EXEC and s['vsz'])
        spans = []
        if off is not None:
            # 条目数**只按目录声明的大小数** —— 不是"一路走到全零条目或文件尾"。
            # 2026-10-22 被一件 2026 年的活体样本抓到（MB `RemusStealer`，sha256 47279333…）：
            # `.pdata` 声明 19968 字节 = 1664 条，而表尾后面紧跟的字节不是全零，旧写法因此数到
            # 1676 条 ⇒ 特征 `exception_entries` 两侧对不上（rust 归一 406 / python 归一 409）。
            # 判定用的是**第三个读者**：`pefile` 给的也是 1664 —— 错的是本仪器，不是被测侧。
            # 声明之外的字节不是这张表的条目：加载器按 `size/12` 走，我们也按 `size/12` 走。
            declared = dirs[3]['size'] // 12
            i = off
            for _ in range(declared):
                if i + 12 > n:
                    break   # 盘上读不到就是读不到（Rust 侧同一处会置 `truncated` 并停下来）
                b, e, u = struct.unpack_from('<3I', data, i)
                if e > b:
                    spans.append((b, e))
                entries += 1
                i += 12
        spans.sort()
        cur = None
        covered = 0
        for (a, z) in spans:
            if cur and a <= cur[1]:
                cur = (cur[0], max(cur[1], z))
            else:
                if cur:
                    covered += _inter(cur, secs)
                cur = (a, z)
        if cur:
            covered += _inter(cur, secs)
        coverage = min(1000, (covered * 1000) // code) if code else 0

    dc = o.get('dll_characteristics') or 0
    is_dll = bool((o.get('characteristics') or 0) & 0x2000)
    relocs = bool(dirs[5]['rva'] and dirs[5]['size']) if len(dirs) > 5 else False
    f = {
        'file_bytes': norm(n, 4_000_000),
        'sections': norm(len(secs), 16),
        'exec_sections': norm(exec_n, 8),
        'writable_sections': norm(write_n, 8),
        'rwx_sections': norm(rwx_n, 4),
        'entropy_max': ent_max,
        'entropy_mean': ent_mean,
        'import_dlls': norm(len(imps), 64),
        'import_apis': norm(api_total, 1024),
        'delay_dlls': norm(len(delay), 16),
        'export_names': norm(exp_names, 256),
        'tls_callbacks': BINARY if o.get('tls_callbacks') else 0,
        # 只有 DLL 才谈得上 RELOC：exe 缺基址重定位是正常形态
        'has_relocs': BINARY if (relocs or not is_dll) else 0,
        'aslr': BINARY if dc & DC_ASLR else 0,
        'nx': BINARY if dc & DC_NX else 0,
        'guard_cf': BINARY if dc & DC_CF else 0,
        'dotnet': BINARY if o.get('clr') is not None else 0,
        'exception_entries': norm(entries, 4096),
        'exception_coverage': coverage,
        'timestamp_zero': BINARY if o.get('timestamp') == 0 else 0,
        'pdb_path_present': BINARY if o.get('pdb') else 0,
        'rich_header_present': BINARY if rich_header(data) else 0,
    }
    return f


def _inter(span, secs):
    """区间与可执行节交集的总长（与 Rust 侧 union_over/overlap_len 同口径）。"""
    total = 0
    for s in secs:
        if not (s['chars'] & 0x20000000) or not s['vsz']:
            continue
        lo = max(span[0], s['va'])
        hi = min(span[1], s['va'] + max(s['vsz'], s['rsz']))
        if hi > lo:
            total += hi - lo
    return total


def main(argv):
    args = [a for a in argv[1:] if a not in ('--kv', '--impash', '--features')]
    as_kv = '--kv' in argv[1:]
    as_impash = '--impash' in argv[1:]
    as_features = '--features' in argv[1:]
    for path in args:
        with open(path, 'rb') as fh:
            data = fh.read()
        # read_thunks 需要 RVA→偏移映射，解析前先注入
        globals()['TOOFF'] = make_mapper(data)
        globals()['SECS'] = []
        o = parse(data)
        o['__path__'] = path
        if as_impash:
            d, f = impash(data, o, globals()['TOOFF'])
            print(f'{path}\t{d}\t{f}')
        elif as_features:
            f = features(data, o, globals()['TOOFF'])
            print(f'{path}\t' + '\t'.join(
                '%s=%s' % (k, f[k]) for k in sorted(f)))
        elif as_kv:
            print(f'PATH={path}')
            for line in kv_lines(o):
                print(line)
            print('END=')
        else:
            print(json.dumps(o, ensure_ascii=False, separators=(',', ':')))
    return 0


def make_mapper(data):
    if len(data) < 0x40 or data[:2] != b'MZ':
        return lambda rva: None
    nt = u32(data, 0x3c)
    if data[nt:nt + 4] != b'PE\0\0':
        return lambda rva: None
    coff = nt + 4
    nsec = u16(data, coff + 2)
    sizeopt = u16(data, coff + 16)
    opt = coff + 20
    magic = u16(data, opt)
    plus = magic == 0x20b
    sizeofhdr = u32(data, opt + 60)
    table = opt + sizeopt
    secs = []
    for i in range(nsec):
        o = table + i * 40
        secs.append((u32(data, o + 8), u32(data, o + 12), u32(data, o + 16), u32(data, o + 20)))

    def to_off(rva):
        if rva < sizeofhdr and rva < len(data):
            return rva
        for vsz, va, rsz, rptr in secs:
            span = max(vsz, rsz)
            if span and va <= rva < va + span:
                o = rptr + (rva - va)
                return o if o < len(data) else None
        return None
    return to_off


if __name__ == '__main__':
    sys.exit(main(sys.argv))
