#!/usr/bin/env python3
"""Item 898 (plan row 699): RAM cells 'without a reader' that are read through a pointer.
   Q1 every reader a label names with 'through a pointer' reads the cell, same width, in a new run with more states; Q2 each reading instruction is a
   load; Q3 no cell still called 'No direct reader found' has such a reader"""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.join(H, '..')]
import cell_readers as Q
from sh2e_disasm import decode

if __name__ == '__main__':
    L = [r for r in json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'ram' and r['address'].startswith('0xFFFF')]
    told = {int(r['address'], 16) & 0xFFFF: (r, [int(x, 16) for x in re.findall(r'0x(\w{6})', m[1])]) for r in L if (m := re.search(r'Read by ([^.]*) through a pointer\.', r['comment']))}
    none = {int(r['address'], 16) & 0xFFFF: r for r in L if 'No direct reader found' in r['comment']}; g = Q.readers(list(told) + list(none), seeds=16)
    b1, b2, n = [], [], 0
    for c, (r, fs) in told.items():
        who, _ = Q.sure(c, r['comment'], g.get(c, ())); have = {Q.owner(pc) for pc in who}; n += len(fs); b1 += [(f'{c:04X}', hex(f)) for f in fs if f not in have]
        b2 += [hex(pc) for pc in who if not re.match(r'f?mov\S* @', decode(Q.C[pc] << 8 | Q.C[pc + 1], pc)[0])]
    print('FAIL ' if b1 or not told else 'PASS ', f'Q1  {len(told)} cells with {n} named readers, {len(b1)} not seen reading', b1[:5])
    print('FAIL ' if b2 else 'PASS ', f'Q2  {len(b2)} reading instructions that are no load', b2[:5])
    b3 = [f'{c:04X}' for c, r in none.items() if Q.sure(c, r['comment'], g.get(c, ()))[0]]
    print('FAIL ' if b3 else 'PASS ', f'Q3  {len(none)} cells still without a reader, {len(b3)} that have one', b3[:5])
    ok = bool(told) and not (b1 or b2 or b3); print(f'\n{len(told)} cells.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
