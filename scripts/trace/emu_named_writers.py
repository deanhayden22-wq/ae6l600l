#!/usr/bin/env python3
"""Item 896 (plan row 696): do the routines a RAM label names as its writers write the cell?  The list with one store each is in the trace.
   W1 each store lies inside the routine and is a store instruction (or the call of a store helper); W2 how the address gets there: from the
   registers, or from a table of addresses in the ROM that holds the cell; W3 every 'Written by' of every RAM label names a routine or a store
   that exists"""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.join(H, '..')]
import ram_writers as RW
from sh2e_disasm import decode
C = RW.C

if __name__ == '__main__':
    fn = {int(f['entry'], 16): int(f['end'], 16) for f in RW.FUN}; t = open(os.path.join(R, 'disassembly/analysis/named_writers_trace.txt')).read()
    rows = [(int(a, 16), int(f, 16), how, int(pc, 16), tab) for a, f, how, pc, tab in re.findall(r'^  0xFFFF(\w{4}) \S+ 0x(\w{6}) (seen|bytes) 0x(\w{6}) (\S+)$', t, re.M)]
    op = lambda pc: decode(C[pc] << 8 | C[pc + 1], pc)[0]; store = lambda s: re.match(r'f?mov\S* \S+,@', s) or s.startswith('jsr')
    b1 = [(f'{a:04X}', hex(pc)) for a, f, h, pc, _ in rows if not (f in fn and f <= pc < fn[f] and store(op(pc)))]
    print('FAIL ' if b1 or not rows else 'PASS ', f'W1  {len(rows)} named writers, {len(b1)} without a store inside the routine', b1[:5])
    tb = [(a, int(x, 16)) for a, *_, x in rows if x != '-']; b2 = [f'{a:04X}' for a, p in tb if int.from_bytes(C[p:p + 4], 'big') != 0xFFFF0000 | a]
    print('FAIL ' if b2 else 'PASS ', f'W2  {len(tb)} of them have the cell as an address in the ROM, {len(b2)} not there', b2[:5])
    L = json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']; n = 0; b3 = []; ins = sorted(fn.items())
    for r in L:
        m = r['kind'] == 'ram' and re.search(r'Written by ((?:0x[0-9A-F]{6}(?:, | and )?)+)', r['comment'])
        for x in re.findall(r'0x([0-9A-F]{6})', m[1]) if m else ():
            n += 1; p = int(x, 16)
            if p not in fn and not any(a <= p < b for a, b in ins): b3.append((r['address'], x))
    print('FAIL ' if b3 else 'PASS ', f'W3  {n} writers named in RAM labels, {len(b3)} no routine or store', b3[:5])
    ok = bool(rows) and not (b1 or b2 or b3); print(f'\n{len(rows)} writers.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
