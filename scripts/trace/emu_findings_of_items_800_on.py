#!/usr/bin/env python3
"""Item 891 (plan row 691): which findings of items 800 to 888 belong on the one-page result?  Checks each line of that section.
   P1 each line names items that exist and that hold the number or address the line quotes; P2 the numbers that sit in the ROM are read again"""
import os, re, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [os.path.join(H, '..')]
import desc_types as D
import json
HEAD = '## From the label work (items 800 to 888)'
# line word -> (item, what that item must say)
MUST = [('Late boost', 835, '100 had wastegate duty'), ('350', 833, '350.0 in all 32'), ('steady warm pedal', 834, 'only the decel adder moves the plate'), ('Another unit', 844, 'only frame 0x501'),
        ('0x0D63C4', 819, '0x0D63C4'), ('0xFFFF3204', 842, '0xFFFF3204'), ('0xFFFF9FBE', 813, '0xFFFF9FBE'), ('34 trouble codes', 850, 'Off in the tune, on in stock (34)'), ('5800', 801, '5800 rpm'),
        ('15 percent', 802, '15 percent'), ('which-byte-says-why.md', 885, '42 addresses'), ('checks-switched-off.md', 888, '105 comparisons'), ('flat-tables.md', 886, '228 tables')]

if __name__ == '__main__':
    t = open(os.path.join(R, 'docs/findings-for-the-tune.md')).read(); sec = t[t.index(HEAD):].split('\n## ')[0]
    it = {int(x.split('.')[0]): x for x in re.split(r'\n## (?=\d+\. )', open(os.path.join(R, 'docs/corrections.md')).read())[1:]}
    bad = [(w, i) for w, i, say in MUST if not any(w in l and str(i) in l for l in sec.splitlines()) or say not in it.get(i, '')]
    print('FAIL ' if bad else 'PASS ', f'P1  {len(MUST)} statements, {len(bad)} not backed by their item', bad[:5])
    rom = {n: open(os.path.join(R, 'rom', f), 'rb').read() for n, f in (('stock', 'ae5l600l.bin'), ('19c', 'AE5L600L 20g rev 20.19c.bin'), ('19e', 'AE5L600L 20g rev 20.19e.bin'))}
    lim = {n: D.read_table(r, 0x0AF29C) for n, r in rom.items()}; f = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]
    flat = lambda v: [x for q in v for x in flat(q)] if isinstance(v, list) else [v]
    got = {n: sorted({round(x, 1) for x in flat(v['values'])}) for n, v in lim.items()}; b2 = 350.0 not in got['19c'] or got['stock'] != [500.0]
    print('FAIL ' if b2 else 'PASS ', 'P2  Requested Torque Limit A holds', got)
    used = [os.path.exists(os.path.join(R, 'docs', p)) for p in ('which-byte-says-why.md', 'checks-switched-off.md', 'flat-tables.md')]; print('PASS ' if all(used) else 'FAIL ', 'P3  the three pages exist')
    ok = not (bad or b2) and all(used); print(f'\n{len(MUST)} statements.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
