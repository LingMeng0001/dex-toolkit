#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Diff two DEX files: strings & classes."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexscan import Dex


def main():
    a = Dex(sys.argv[1])
    b = Dex(sys.argv[2])
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    sa = set(a.strs)
    sb = set(b.strs)

    only_b = sorted(sb - sa)
    only_a = sorted(sa - sb)

    print('=== orig strings:', len(sa), ' mod strings:', len(sb))
    print('=== MOD-ONLY strings:', len(only_b))
    for s in only_b:
        print('  +', s.replace('\n', '\\n')[:200])

    print()
    print('=== ORIG-ONLY strings:', len(only_a))
    for s in only_a[:80]:
        print('  -', s.replace('\n', '\\n')[:200])

    ca = set(c['name'] for c in a.iter_classes())
    cb = set(c['name'] for c in b.iter_classes())
    print()
    print('=== orig classes:', len(ca), ' mod classes:', len(cb))
    print('=== MOD-ONLY classes:', len(cb - ca))
    for c in sorted(cb - ca):
        print('  +', c)
    print('=== ORIG-ONLY classes:', len(ca - cb))
    for c in sorted(ca - cb)[:50]:
        print('  -', c)


if __name__ == '__main__':
    main()