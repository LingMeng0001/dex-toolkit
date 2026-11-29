#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump a method's Dalvik bytecode (basic decoding)."""
import sys
import os
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexscan import Dex


def read_u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def read_u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def read_s16(b, o):
    return struct.unpack_from('<h', b, o)[0]


def read_s32(b, o):
    return struct.unpack_from('<i', b, o)[0]


# 指令宽度表（单位：16-bit code units），-1 表示需要特殊处理
WIDTH = {
    0x00: 1, 0x01: 1, 0x02: 2, 0x03: 3, 0x04: 1, 0x05: 2, 0x06: 3, 0x07: 1,
    0x08: 2, 0x09: 3, 0x0a: 1, 0x0b: 1, 0x0c: 1, 0x0d: 1, 0x0e: 1, 0x0f: 1,
    0x10: 1, 0x11: 1, 0x12: 1, 0x13: 2, 0x14: 3, 0x15: 2, 0x16: 2, 0x17: 3,
    0x18: 5, 0x19: 2, 0x1a: 2, 0x1b: 3, 0x1c: 2, 0x1d: 1, 0x1e: 1, 0x1f: 2,
    0x20: 2, 0x21: 1, 0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x27: 1,
    0x28: 1, 0x29: 2, 0x2a: 3, 0x2b: 3, 0x2c: 3, 0x2d: 2, 0x2e: 2, 0x2f: 2,
    0x30: 2, 0x31: 2, 0x32: 2, 0x33: 2, 0x34: 2, 0x35: 2, 0x36: 2, 0x37: 2,
    0x38: 2, 0x39: 2, 0x3a: 2, 0x3b: 2, 0x3c: 2, 0x3d: 2, 0x3e: 2, 0x3f: 2,
    0x40: 2, 0x41: 2, 0x42: 2, 0x43: 2, 0x44: 2, 0x45: 2, 0x46: 2, 0x47: 2,
    0x48: 2, 0x49: 2, 0x4a: 2, 0x4b: 2, 0x4c: 2, 0x4d: 2, 0x4e: 2, 0x4f: 2,
    0x50: 2, 0x51: 2, 0x52: 2, 0x53: 2, 0x54: 2, 0x55: 2, 0x56: 2, 0x57: 2,
    0x58: 2, 0x59: 2, 0x5a: 2, 0x5b: 2, 0x5c: 2, 0x5d: 2, 0x5e: 2, 0x5f: 2,
    0x60: 2, 0x61: 2, 0x62: 2, 0x63: 2, 0x64: 2, 0x65: 2, 0x66: 2, 0x67: 2,
    0x68: 2, 0x69: 2, 0x6a: 2, 0x6b: 2, 0x6c: 2, 0x6d: 2, 0x6e: 3, 0x6f: 3,
    0x70: 3, 0x71: 3, 0x72: 3, 0x73: 1, 0x74: 3, 0x75: 3, 0x76: 3, 0x77: 3,
    0x78: 2, 0x79: 2, 0x7a: 2, 0x7b: 2, 0x7c: 2, 0x7d: 2, 0x7e: 2, 0x7f: 2,
    0x80: 2, 0x81: 2, 0x82: 2, 0x83: 2, 0x84: 2, 0x85: 2, 0x86: 2, 0x87: 2,
    0x88: 2, 0x89: 2, 0x8a: 2, 0x8b: 2, 0x8c: 2, 0x8d: 2, 0x8e: 2, 0x8f: 2,
    0x90: 2, 0x91: 2, 0x92: 2, 0x93: 2, 0x94: 2, 0x95: 2, 0x96: 2, 0x97: 2,
    0x98: 2, 0x99: 2, 0x9a: 2, 0x9b: 2, 0x9c: 2, 0x9d: 2, 0x9e: 2, 0x9f: 2,
    0xa0: 2, 0xa1: 2, 0xa2: 2, 0xa3: 2, 0xa4: 2, 0xa5: 2, 0xa6: 2, 0xa7: 2,
    0xa8: 2, 0xa9: 2, 0xaa: 2, 0xab: 2, 0xac: 2, 0xad: 2, 0xae: 2, 0xaf: 2,
    0xb0: 2, 0xb1: 1, 0xb2: 1, 0xb3: 1, 0xb4: 1, 0xb5: 1, 0xb6: 1, 0xb7: 1,
    0xb8: 1, 0xb9: 1, 0xba: 2, 0xbb: 1, 0xbc: 1, 0xbd: 1, 0xbe: 1, 0xbf: 2,
    0xc0: 1, 0xc1: 1, 0xc2: 1, 0xc3: 1, 0xc4: 1, 0xc5: 1, 0xc6: 2, 0xc7: 2,
    0xc8: 2, 0xc9: 2, 0xca: 2, 0xcb: 2, 0xcc: 2, 0xcd: 2, 0xce: 2, 0xcf: 2,
    0xd0: 2, 0xd1: 2, 0xd2: 2, 0xd3: 2, 0xd4: 2, 0xd5: 2, 0xd6: 2, 0xd7: 2,
    0xd8: 2, 0xd9: 2, 0xda: 2, 0xdb: 2, 0xdc: 2, 0xdd: 2, 0xde: 2, 0xdf: 2,
    0xe0: 2, 0xe1: 2, 0xe2: 2, 0xe3: 2, 0xe4: 2, 0xe5: 2, 0xe6: 2, 0xe7: 2,
    0xe8: 2, 0xe9: 2, 0xea: 2, 0xeb: 2, 0xec: 2, 0xed: 2, 0xee: 2, 0xef: 2,
    0xf0: 2, 0xf1: 2, 0xf2: 2, 0xf3: 2, 0xf4: 2, 0xf5: 2, 0xf6: 2, 0xf7: 2,
    0xf8: 2, 0xf9: 2, 0xfa: 2, 0xfb: 2, 0xfc: 2, 0xfd: 2, 0xfe: 2, 0xff: 2,
}


def dump(d, class_name, method_name):
    for c in d.iter_classes():
        if c['name'] != class_name:
            continue
        for midx, af, co in d.class_methods(c['class_data_off']):
            full = d.method_full(midx)
            if method_name not in full:
                continue
            print('=== ' + full)
            print('    code_off=0x%x regs=%d' % (co, read_u16(d.b, co)))
            if co == 0:
                print('    (no code)')
                continue
            b = d.b
            regs = read_u16(b, co)
            ins = read_u16(b, co + 2)
            outs = read_u16(b, co + 4)
            tries = read_u16(b, co + 6)
            insns_size = read_u32(b, co + 12)
            print('    regs=%d ins=%d outs=%d tries=%d insns=%d'
                  % (regs, ins, outs, tries, insns_size))
            start = co + 16
            o = start
            end = start + insns_size * 2
            idx = 0
            while o < end:
                u = read_u16(b, o)
                op = u & 0xff
                w = WIDTH.get(op, 2)
                if op == 0x00 and (u & 0xff00) != 0:
                    # 0x00xx = payload pseudo-instruction
                    ident = (u >> 8) & 0xff
                    if ident == 0x01:  # packed-switch payload
                        size = read_u16(b, o + 2)
                        w = 4 + size * 2
                    elif ident == 0x02:  # sparse-switch payload
                        size = read_u16(b, o + 2)
                        w = 2 + size * 4
                    elif ident == 0x03:  # fill-array-data payload
                        elem_w = read_u16(b, o + 2)
                        size = read_u32(b, o + 4)
                        w = 4 + (elem_w * size + 1) // 2
                        w = 2 + w
                    else:
                        w = 1
                raw = ' '.join('%04x' % read_u16(b, o + i * 2) for i in range(min(w, 8)))
                note = ''
                if op == 0x1a:
                    si = read_u16(b, o + 2)
                    if si < len(d.strs):
                        note = '  // const-string "%s"' % d.strs[si].replace('\n', '\\n')[:120]
                elif op == 0x1b:
                    si = read_u32(b, o + 2)
                    if si < len(d.strs):
                        note = '  // const-string/jumbo "%s"' % d.strs[si].replace('\n', '\\n')[:120]
                elif op in (0x6e, 0x6f, 0x70, 0x71, 0x72):
                    mi = read_u16(b, o + 2)
                    if mi < d.meths_n:
                        note = '  // invoke %s' % d.method_full(mi)
                elif op in (0x1c, 0x22, 0x20):
                    ti = read_u16(b, o + 2)
                    note = '  // type %s' % d.type_str(ti)
                elif op in (0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a,
                            0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63,
                            0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d):
                    fi = read_u16(b, o + 2)
                    if fi < d.fields_n:
                        fb = d.fields_off + fi * 8
                        cidx = read_u16(b, fb)
                        nidx = read_u32(b, fb + 4)
                        tname = d.type_str(read_u16(b, fb + 2))
                        fname = d.strs[nidx] if nidx < len(d.strs) else '?'
                        note = '  // field %s->%s:%s' % (d.type_str(cidx), fname, tname)
                elif op == 0x12:
                    note = '  // const/4 v%d, #%d' % ((u >> 8) & 0xf, read_s16(b, o) >> 12)
                elif op == 0x13:
                    note = '  // const/16 v%d, #%d' % ((u >> 8) & 0xff, read_s16(b, o + 2))
                elif op == 0x14:
                    note = '  // const v%d, #%d' % ((u >> 8) & 0xff, read_s32(b, o + 2))
                elif op == 0x15:
                    note = '  // const/high16 v%d, #%d' % ((u >> 8) & 0xff, read_s16(b, o + 2) << 16)
                print('    %04x: %-20s%s' % (o - start, raw, note))
                o += w * 2
                idx += 1


if __name__ == '__main__':
    dex = Dex(sys.argv[1])
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    dump(dex, sys.argv[2], sys.argv[3])