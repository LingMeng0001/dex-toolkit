#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scan all DEX for methods matching a name pattern."""
import sys
import os
import re
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexscan import Dex

APK = sys.argv[1] if len(sys.argv) > 1 else ''
OUT = '/tmp/all_dex'


def main():
    pattern = sys.argv[1]
    pat = re.compile(pattern, re.I)
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    os.makedirs(OUT, exist_ok=True)
    z = zipfile.ZipFile(APK)
    dexs = sorted([n for n in z.namelist() if n.endswith('.dex')],
                  key=lambda s: int(''.join(c for c in s if c.isdigit()) or 0))

    total = 0
    for name in dexs:
        path = os.path.join(OUT, name)
        if not os.path.exists(path):
            with open(path, 'wb') as f:
                f.write(z.read(name))
        try:
            d = Dex(path)
        except Exception:
            continue
        hits = []
        for i in range(d.meths_n):
            c, n = d.method_name(i)
            if pat.search(n):
                hits.append((c, n, i))
        if hits:
            print('=== %s (%d hits)' % (name, len(hits)))
            total += len(hits)
            shown = set()
            for c, n, i in hits:
                key = (c, n)
                if key in shown:
                    continue
                shown.add(key)
                print('   %s->%s' % (c, n))
    print('TOTAL', total)


if __name__ == '__main__':
    main()