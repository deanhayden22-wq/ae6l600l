#!/usr/bin/env python3
"""Item 887 (plan row 687): do label comments still quote retired names?
   O1 no comment quotes one; O2 each pair of the trace: the old name is on the retire list at an address that carries the new name today;
   O3 the comment now holds the new name and not the old one"""
import os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, os.path.join(H, '..', 'mapping'))
import old_name as O

if __name__ == '__main__':
    raw, L, now, old, sure = O.load(); q = O.quoted(L, sure); by = {}
    for r in L['records']: by.setdefault(r['address'].upper(), []).append(r)
    rows = [(m[1].upper(), re.findall(r'(\w+) -> (\w+)', m[2])) for m in re.finditer(r'^  (0x\w+) \w+: (.+)$', open(os.path.join(R, 'disassembly/analysis/old_names_in_comments_trace.txt')).read(), re.M)]
    print('FAIL ' if q else 'PASS ', f'O1  {len(L["records"])} labels, {len(q)} comments quote a retired name')
    b2 = [p for _, ps in rows for p in ps if not any(now[a] == p[1] for a in old.get(p[0], ()))]
    print('FAIL ' if b2 or not rows else 'PASS ', f'O2  {sum(len(p) for _, p in rows)} old names in {len(rows)} comments, {len(b2)} not backed by the retire list', b2[:4])
    b3 = [(a, o) for a, ps in rows for o, n in ps if not any(re.search(rf'\b{n}\b', r['comment']) and not re.search(rf'\b{o}\b', r['comment']) for r in by[a])]
    print('FAIL ' if b3 else 'PASS ', f'O3  {len(b3)} comments without the new name', b3[:4])
    ok = not (q or b2 or b3) and bool(rows); print(f'\n{len(rows)} comments.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
