#!/usr/bin/env python3
"""Item 881 (plan row 681): is there a store behind each RAM label?  Uses scripts/trace/ram_writers.py on every function.
   S1 the store address follows from the registers; S2 the rest are written when the routine runs; S3 no label sits outside the address range"""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import ram_writers as RW

if __name__ == '__main__':
    t = open(os.path.join(R, 'disassembly/analysis/stores_behind_labels_trace.txt')).read() 
    rows, ok = [], True
    for l in t.splitlines():
        if m := re.match(r'  0xFFFF([0-9A-F]{4}) (\S+)(.*)', l): rows.append((int(m[1], 16), 'run' in m[3], []))
        elif rows and (m := re.match(r'([0-9A-F]{6}): .*; in 0x([0-9A-F]{6})', l)): rows[-1][2].append((int(m[2], 16), int(m[1], 16)))
    rd, wr, run = RW.collect(workers=5)
    for tag, want, src in (('S1', False, wr), ('S2', True, run)):
        q = [r for r in rows if r[1] == want]; bad = [f'{a:04X}' for a, _, st in q if not st or not set(st) <= set(src.get(a, ()))]
        print('PASS ' if q and not bad else 'FAIL ', f'{tag}  {len(q)} labels, {sum(len(r[2]) for r in q)} stores, {len(bad)} not confirmed', bad[:5]); ok &= bool(q) and not bad
    both = sum(r[0] in run for r in rows); print(f'      {both} of {len(rows)} cells were also seen being written while running')
    L = json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']; far = [r['address'] for r in L if int(r['address'], 16) > 0xFFFFFFFF]
    print('FAIL ' if far else 'PASS ', f'S3  {len(far)} labels outside the address range', far[:3]); ok &= not far
    print(f'\n{len(rows)} labels.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
