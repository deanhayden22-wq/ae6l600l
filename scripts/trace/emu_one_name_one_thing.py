#!/usr/bin/env python3
"""Item 893 (plan row 693): does each name stand for one address?
   N1 no name is carried by two addresses; N2 each new name of the trace sits on its address;
   N3 no comment still names one of these addresses by its old name"""
import collections, json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..')

if __name__ == '__main__':
    L = json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']; c = collections.Counter(r['name'] for r in L); two = [n for n, k in c.items() if k > 1]
    print('FAIL ' if two else 'PASS ', f'N1  {len(L)} labels, {len(two)} names used twice', two[:5])
    rows = re.findall(r'^  (0x\w+): (\w+) -> (\w+)$', open(os.path.join(R, 'disassembly/analysis/one_name_one_thing_trace.txt')).read(), re.M); at = {r['address']: r['name'] for r in L}
    b2 = [a for a, o, n in rows if at.get(a) != n]; print('FAIL ' if b2 or not rows else 'PASS ', f'N2  {len(rows)} new names, {len(b2)} not on their address', b2[:5])
    b3 = [(r['address'], o) for a, o, n in rows for r in L if re.search(rf'0x0*{a[2:].lstrip("0")}`? `?{o}\b', r['comment'])]
    print('FAIL ' if b3 else 'PASS ', f'N3  {len(b3)} comments with an old name beside its address', b3[:5])
    ok = not (two or b2 or b3) and bool(rows); print(f'\n{len(rows)} new names.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
