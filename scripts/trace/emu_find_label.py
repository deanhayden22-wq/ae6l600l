#!/usr/bin/env python3
"""Item 892 (plan row 692): does scripts/find_label.py find what it should?
   F1 every label is found by its own address; F2 by the words of its own name; F3 known questions give the known address;
   F4 the log lines carry the width of the stores and no other"""
import json, os, random, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, os.path.join(H, '..'))
import find_label as F
ASK = [('fuel pump duty', 'FFFF8354'), ('misfires cylinder 1', 'FFFF9FBE'), ('wastegate duty limit', 'FFFF5CC4'), ('coolant_temp', 'FFFF6350'), ('thermostat', 'FFFFA8B4')]

if __name__ == '__main__':
    L = F.labels(); bad = [r['address'] for r in L if F.address(r['address']) != int(r['address'], 16)]
    print('FAIL ' if bad else 'PASS ', f'F1  {len(L)} labels, {len(bad)} not read back from their address', bad[:4])
    q = random.Random(1).sample(L, 400); b2 = [r['address'] for r in q if r not in F.search(r['name'].split('_'), (), L)]
    print('FAIL ' if b2 else 'PASS ', f'F2  {len(q)} taken at random, {len(b2)} not found by the words of their name', b2[:4])
    b3 = [(w, a) for w, a in ASK if a and a not in [r['address'][2:] for r in F.search(w.split(), ('ram',), L)]]
    print('FAIL ' if b3 else 'PASS ', f'F3  {sum(a is not None for _, a in ASK)} questions, {len(b3)} without the right cell', b3)
    fo = json.load(open(F.FORM)); W = {'f32': 4, 'long': 4, '4 bytes': 4, 'u16': 2, '2 bytes': 2, 'u16 pair': 2, 'u8': 1, 'u8 pair': 1}; n = 0; b4 = []
    for r in L:
        if r['kind'] != 'ram' or r['address'][2:][4:] not in fo or int(r['address'], 16) >> 16 != 0xFFFF: continue
        t = '\n'.join(F.log_lines(r, fo)); f = fo[r['address'][-4:]][0]; n += 1
        l = t.split('\n'); w = None if l[0].endswith('left out') else 4 if 'isfloat = 1' in l else 2 if 'databits = 16' in l else 1
        if w != W.get(f) or w and f'paramid = 0xFF{r["address"][-4:]}' not in t: b4.append(r['address'])
    print('FAIL ' if b4 else 'PASS ', f'F4  {n} RAM cells, {len(b4)} with another width in the log lines', b4[:4])
    ok = not (bad or b2 or b3 or b4); print(f'\n{len(L)} labels.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
