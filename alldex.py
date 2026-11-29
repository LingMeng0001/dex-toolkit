#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Search all DEX files in an APK for a class definition / string."""
import sys
import os
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexscan import Dex

APK = sys.argv[1] if len(sys.argv) > 1 else ''
OUT = sys.argv[2] if len(sys.argv) > 2 else '/tmp/all_dex'


def main():
    mode = sys.argv[1]           # 'class' | 'strref' | 'strings'
    target = sys.argv[2]
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    os.makedirs(OUT, exist_ok=True)
    z = zipfile.ZipFile(APK)
    dexs = [n for n in z.namelist() if n.endswith('.dex')]
    # 自然排序
    dexs.sort(key=lambda s: int(''.join(c for c in s if c.isdigit()) or 0))
    print('total dex:', len(dexs))

    for name in dexs:
        path = os.path.join(OUT, name)
        if not os.path.exists(path):
            with open(path, 'wb') as f:
                f.write(z.read(name))
        try:
            d = Dex(path)
        except Exception as e:
            print('skip', name, e)
            continue

        if mode == 'class':
            for c in d.iter_classes():
                if c['name'] == target:
                    print('FOUND class in', name, '->', target)
                    ms = d.class_methods(c['class_data_off'])
                    print('  methods:', len(ms))
                    for midx, af, co in ms:
                        print('   {:#010x} {}'.format(co, d.method_full(midx)))
        elif mode == 'strings':
            hits = [s for s in d.strs if target.lower() in s.lower()]
            if hits:
                print('--- ', name, 'hits:', len(hits))
                for s in hits[:40]:
                    print('   ', s)
        elif mode == 'strref':
            if target in d.strs:
                print('string found in', name)

    print('done')


if __name__ == '__main__':
    main()