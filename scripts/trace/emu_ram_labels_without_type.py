#!/usr/bin/env python3
"""Item 894 (plan row 694): do the RAM labels say how the ECU stores the cell?
   Y1 every label whose form is known opens with a type word (left out: anti-theft code, cells copied as four bytes, unclear ones);
   Y2 the type given in the trace is the form on file (item 889) and the label opens with it"""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import ram_forms as F

if __name__ == '__main__':
    fo = F.load(); L = {r['address']: r for r in json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'ram' and r['address'][:6] == '0xFFFF' and len(r['address']) == 10}
    no = [a for a, r in L.items() if fo.get(int(a[6:], 16), ['?'])[0] in ('u8', 'u16', 'u8 pair', 'u16 pair', 'f32') and not F.told(r['comment']) and not re.search('anti-theft|access-lock', r['comment'])]
    print('FAIL ' if no else 'PASS ', f'Y1  {len(L)} RAM labels, {len(no)} with a known form and no type word', no[:5])
    rows = re.findall(r'^  (0xFFFF[0-9A-F]{4}): (u8 pair|u16 pair|u8|u16|f32) \((seen|bytes)\)', open(os.path.join(R, 'disassembly/analysis/ram_labels_without_type_trace.txt')).read(), re.M)
    b2 = [a for a, f, h in rows if fo.get(int(a[6:], 16)) != [f, h] or not L[a]['comment'].startswith(f + ': ')]
    print('FAIL ' if b2 or not rows else 'PASS ', f'Y2  {len(rows)} types added, {len(b2)} not the form on file', b2[:5])
    ok = not (no or b2) and bool(rows); print(f'\n{len(rows)} labels.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
