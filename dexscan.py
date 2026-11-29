#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minimal DEX parser: list classes / methods / find string refs."""
import struct
import sys


def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def uleb(b, o):
    r = 0
    s = 0
    while True:
        x = b[o]
        o += 1
        r |= (x & 0x7f) << s
        if not (x & 0x80):
            break
        s += 7
    return r, o


def sleb(b, o):
    r = 0
    s = 0
    while True:
        x = b[o]
        o += 1
        r |= (x & 0x7f) << s
        s += 7
        if not (x & 0x80):
            if x & 0x40:
                r -= (1 << s)
            break
    return r, o


class Dex:
    def __init__(self, path):
        self.path = path
        self.b = open(path, 'rb').read()
        b = self.b
        self.strs_n = u32(b, 0x38)
        self.strs_off = u32(b, 0x3c)
        self.types_n = u32(b, 0x40)
        self.types_off = u32(b, 0x44)
        self.protos_n = u32(b, 0x48)
        self.protos_off = u32(b, 0x4c)
        self.fields_n = u32(b, 0x50)
        self.fields_off = u32(b, 0x54)
        self.meths_n = u32(b, 0x58)
        self.meths_off = u32(b, 0x5c)
        self.classes_n = u32(b, 0x60)
        self.classes_off = u32(b, 0x64)
        self._strs = None
        self._types = None

    @property
    def strs(self):
        if self._strs is None:
            b = self.b
            out = []
            for i in range(self.strs_n):
                off = u32(b, self.strs_off + i * 4)
                n, o = uleb(b, off)
                out.append(b[o:o + n].decode('utf-8', 'replace'))
            self._strs = out
        return self._strs

    @property
    def types(self):
        if self._types is None:
            self._types = [self.strs[u32(self.b, self.types_off + i * 4)]
                           for i in range(self.types_n)]
        return self._types

    def type_str(self, idx):
        if idx < len(self.types):
            return self.types[idx]
        return '?'

    def proto_str(self, idx):
        b = self.b
        base = self.protos_off + idx * 12
        shorty = b[u32(b, base) + 0] if False else None
        ret = self.type_str(u32(b, base + 4))
        params_off = u32(b, base + 8)
        ps = []
        if params_off:
            n = u32(b, params_off)
            for i in range(n):
                ps.append(self.type_str(u16(b, params_off + 4 + i * 2)))
        return '({}){}'.format(''.join(ps), ret)

    def method_name(self, idx):
        b = self.b
        base = self.meths_off + idx * 8
        cls_idx = u16(b, base)
        name_idx = u32(b, base + 4)
        name = self.strs[name_idx] if name_idx < len(self.strs) else '?'
        return self.type_str(cls_idx), name

    def method_full(self, idx):
        b = self.b
        base = self.meths_off + idx * 8
        cls_idx = u16(b, base)
        proto_idx = u16(b, base + 2)
        name_idx = u32(b, base + 4)
        name = self.strs[name_idx] if name_idx < len(self.strs) else '?'
        return '{}{}->{}{}'.format(self.type_str(cls_idx), '', name, self.proto_str(proto_idx)) \
            if False else '{}->{}{}'.format(self.type_str(cls_idx), name, self.proto_str(proto_idx))

    def iter_classes(self):
        b = self.b
        for i in range(self.classes_n):
            base = self.classes_off + i * 32
            class_idx = u32(b, base)
            yield {
                'idx': i,
                'name': self.type_str(class_idx),
                'class_data_off': u32(b, base + 24),
                'class_def_off': base,
            }

    def class_methods(self, class_data_off):
        """Return list of (method_idx, access_flags, code_off)."""
        b = self.b
        if class_data_off == 0:
            return []
        o = class_data_off
        sf, o = uleb(b, o)
        inf, o = uleb(b, o)
        dm, o = uleb(b, o)
        vm, o = uleb(b, o)
        out = []
        for _ in range(sf):
            _, o = uleb(b, o)
            _, o = uleb(b, o)
        for _ in range(inf):
            _, o = uleb(b, o)
            _, o = uleb(b, o)
        midx = 0
        for _ in range(dm):
            d, o = uleb(b, o)
            af, o = uleb(b, o)
            co, o = uleb(b, o)
            midx += d
            out.append((midx, af, co))
        midx = 0
        for _ in range(vm):
            d, o = uleb(b, o)
            af, o = uleb(b, o)
            co, o = uleb(b, o)
            midx += d
            out.append((midx, af, co))
        return out


def main():
    if len(sys.argv) < 3:
        print('usage: dexscan.py <dex> <cmd> [arg]')
        print('  cmd: sum | strings <regex> | classnames <substr> | class <exact> | strref <exact-string>')
        return
    d = Dex(sys.argv[1])
    cmd = sys.argv[2]
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    if cmd == 'sum':
        print('file:', d.path)
        print('strings:', d.strs_n, 'types:', d.types_n,
              'methods:', d.meths_n, 'classes:', d.classes_n)

    elif cmd == 'strings':
        import re
        r = re.compile(sys.argv[3], re.I)
        hits = [s for s in d.strs if r.search(s)]
        print('matches:', len(hits))
        for s in hits[:300]:
            print('  ', s)

    elif cmd == 'classnames':
        kw = sys.argv[3].lower()
        hits = [c['name'] for c in d.iter_classes() if kw in c['name'].lower()]
        print('matches:', len(hits))
        for h in hits[:300]:
            print('  ', h)

    elif cmd == 'class':
        target = sys.argv[3]
        for c in d.iter_classes():
            if c['name'] == target:
                ms = d.class_methods(c['class_data_off'])
                print('class:', target, 'methods:', len(ms))
                for midx, af, co in ms:
                    print('  {:#010x} {}'.format(co, d.method_full(midx)))
                return
        print('class not found:', target)

    elif cmd == 'strref':
        # exact string -> find which methods' code reference it
        target = sys.argv[3]
        if target not in d.strs:
            print('string not found')
            return
        sidx = d.strs.index(target)
        print('string idx:', sidx, repr(target))
        # 先建立 class -> methods map，再逐方法扫 code 中的 const-string 指令
        found = []
        for c in d.iter_classes():
            for midx, af, co in d.class_methods(c['class_data_off']):
                if co == 0:
                    continue
                try:
                    if scan_method_for_string(d, co, sidx):
                        found.append(d.method_full(midx))
                except Exception:
                    pass
        print('referenced by', len(found), 'methods:')
        for f in found:
            print('  ', f)


def read_u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def read_u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def scan_method_for_string(d, code_off, sidx):
    """Brute-ish scan: look for const-string/const-string-jumbo operands == sidx."""
    b = d.b
    insns_size = read_u32(b, code_off + 12)
    start = code_off + 16
    end = start + insns_size * 2
    o = start
    while o + 2 <= end:
        u = read_u16(b, o)
        op = u & 0xff
        if op in (0x1a, 0x1b):  # const-string / jumbo
            if op == 0x1a:
                reg = (u >> 8) & 0xff
                if o + 4 <= end:
                    v = read_u16(b, o + 2)
                    if v == sidx:
                        return True
                o += 4
                continue
            else:
                if o + 6 <= end:
                    v = read_u32(b, o + 2)
                    if v == sidx:
                        return True
                o += 6
                continue
        # 粗略步进（不做完整指令解码，但对 const-string 扫描足够）
        o += 2
    return False


if __name__ == '__main__':
    main()
