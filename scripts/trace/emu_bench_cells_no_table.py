#!/usr/bin/env python3
"""Item 899 (plan row 698): do the RAM cells labelled 'no writer' have one that works through a pointer?
   W1 no routine writes them, neither read from the registers nor in runs of every routine on random states; W2 wherever the ROM holds the address of
   such a cell as a 4-byte number, an instruction loads it directly: no table of addresses reaches the cell"""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import ram_writers as RW
C = RW.C

if __name__ == '__main__':
    L = json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']
    cell = {int(r['address'], 16) & 0xFFFF: r['name'] for r in L if r['kind'] == 'ram' and re.search(r'[Nn]o writer', r['comment'])}
    _, wr, run = RW.collect(seeds=12, workers=6); b1 = [(f'{c:04X}', [hex(p) for _, p in sorted(wr.get(c, set()) | run.get(c, set()))][:4]) for c in cell if c in wr or c in run]
    print('FAIL ' if b1 or not cell else 'PASS ', f'W1  {len(cell)} cells, {len(b1)} written by a routine', b1)
    lit = {(p & ~3) + 4 + C[p + 1] * 4 for f in RW.FUN for p in range(int(f['entry'], 16), int(f['end'], 16), 2) if C[p] >> 4 == 0xD}
    at = [(c, p) for p in range(0, len(C) - 3, 4) if C[p] == C[p + 1] == 0xFF and (c := C[p + 2] << 8 | C[p + 3]) in cell]; b2 = [(f'{c:04X}', hex(p)) for c, p in at if p not in lit]
    print('FAIL ' if b2 else 'PASS ', f'W2  the ROM holds these addresses {len(at)} times, {len(b2)} times in a table', b2)
    for c, n in sorted(cell.items()): print(f'  0xFFFF{c:04X} {n}')
    ok = bool(cell) and not (b1 or b2); print(f'\n{len(cell)} cells.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
