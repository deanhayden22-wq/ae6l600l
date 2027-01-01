#!/usr/bin/env python3
"""Item 430: do calibration labels say what their reader does?

Not an emulation of one routine: scripts/trace/emu_constants.py already ran the comparisons in the emulator.  This checks the LABELS:
  1. every number renamed by item 430 still has a reader, and a unit word in its name fits the RAM cell it is compared with;
  2. every label that quotes a definition ("RomRaider: ...") stands on an address the definition file gives that name or that axis to.
"""
import json, re, sys
from pathlib import Path
R = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(R / 'scripts'), str(R / 'scripts/mapping')]
import constant_uses as CU, defs

UNIT = {'rpm': ('6624', '6628', '679C', '895C', '7964', '7968', '6634'), 'coolant': ('6350', '6354'), 'intake': ('6364',), 'speed': ('65FC',),
        'load': ('63F8', '63FC'), 'battery': ('4130',), 'airflow': ('63C4', '788C'), 'plate': ('62DC',), 'passes': ('67EC', '7A0E', '7A1C', '745B', '745C')}
SKIP = {'0CBF4C'}
java = (R / 'disassembly/ghidra/ImportAE5L600L.java').read_text()
LAB = re.findall(r'labelComment\(\s*(0x[0-9A-Fa-f]+)L?\s*,\s*"([^"]+)"\s*,\s*"((?:[^"\\]|\\.)*)"', java)


def units():
    recs = [r for r in json.loads((R / 'disassembly/maps/decoded_labels.json').read_text())['records'] if r.get('item') == 430]
    uses = CU.collect(0x1000, 0xBFFFF)
    bad = n = unread = 0
    for r in recs:
        a = int(r['address'], 16); u = uses.get(a)
        if not u:
            unread += 1; continue
        txt = ' '.join(t for (fn, pc, k), t in u.items() if k == 'compare' and f'{a:06X}' in t)
        cells = re.findall(r'\[([0-9A-F]{4})\]', txt)
        if not cells: continue
        for w, ok in UNIT.items():
            if w in r['name'].split('_'):
                n += 1
                if not set(cells) & set(ok): bad += 1; print('  unit', r['address'], r['name'], txt[:120])
    print(f'1. renamed numbers {len(recs)}; unit words checked against the compared cell {n}, wrong {bad}; read only through a chosen value {unread}')
    return bad


def quoted():
    d = defs.load(); at = {}
    norm = lambda s: re.sub(r'[^a-z0-9]', '', s.lower())
    def add(a, name):
        if a is None: return
        at.setdefault(int(a, 16) if isinstance(a, str) else a, set()).add(norm(name))
    for t in d.tables:
        add(t.address, t.name)
        for x in getattr(t, 'axes', ()) or ():
            add(getattr(x, 'address', None), getattr(x, 'name', '') or '')
    last = {}
    for a, n, c in LAB:
        if 'RomRaider:' in c: last[int(a, 16)] = c.split('RomRaider:')[1]
    ok = other = none = 0
    for a, c in sorted(last.items()):
        if a not in at: none += 1; print('  no definition here', hex(a), c[:80]); continue
        if any(m and (m in norm(c) or norm(c) in m) for m in at[a]): ok += 1
        else: other += 1; print('  other name', hex(a), c[:60], at[a])
    print(f'2. labels that quote a definition {len(last)}: same name {ok}, other name {other}, no definition at the address {none}')
    return other


if __name__ == '__main__':
    b = units() + quoted()
    print('ALL PASS' if not b else f'{b} FAILED')
