#!/usr/bin/env python3
"""Plan row 1826, item 1775: two-byte cells that act only when followed for 5 s, or only in a start.

Found by:  python3 scripts/trace/every_flag_byte.py 5 --size 2 --ms 5000 --skip <the 23 cells known from item 1125> cruise 'full pedal' idle 'closed pedal' start:20 start:-10    (about 30 minutes)
A cell held at 30000 is a counter that has run out, at 0 one that never moves, so a counter that needs minutes is seen too.
Here each of the 13 found is held again and the size of the change is measured.        slow_counters.py      (1 to 2 minutes)"""
import json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_idle_whole_program as I, whole_car as W
from every_flag_byte import STATES
T = {'full pedal': ((0x90B6, 30000), (0x9770, 30000), (0x8D3A, 30000)), 'cruise': ((0x9770, 30000), (0x8D3A, 30000)), 'idle': ((0x7A1C, 0),), 'closed pedal': ((0x7A1C, 0),),
     'start': ((0x67F0, 30000), (0x6804, 0), (0x736A, 0), (0x736A, 30000), (0x736E, 0), (0x736E, 30000), (0x73A0, 30000), (0x7404, 0), (0x7A1C, 0), (0x7A1C, 30000), (0x7FD8, 0), (0x8AF6, 0), (0x8AF6, 30000), (0x8CC8, 30000), (0x8D3A, 30000), (0x9770, 30000))}


def one(j):
    s, a, v = j; c = I.Idle('20.19e', 900., start=20.) if s == 'start' else W.Car('20.19e', STATES[s], force={0x6354: 90.}); rows = []; n = [0]
    if s != 'start': c.drive(6000)
    t0 = c.t; e = c.e
    def each(cc, *_):
        n[0] += 1
        if n[0] % 50 == 0: rows.append((cc.f(0x7E90), cc.f(0x8CE0), cc.f(0x7D94)))
    if a: e.c.flen[a] = 2; e.c.fval[a] = v; e.put(a, 2, v)
    c.run(5000, each) if s == 'start' else c.drive(5000, each)
    return j, rows, sorted({x[1] for x in c.said(t0)}) if hasattr(c, 'said') else []


if __name__ == '__main__':
    L = {r['address'][6:]: r['name'] for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}
    J = [(s, 0, 0) for s in T] + [(s, a, v) for s, q in T.items() for a, v in q]
    with get_context('fork').Pool(5) as p: R = {r[0]: r[1:] for r in p.map(one, J, 1)}
    acts = 0; drive = set()
    for s in T:
        b, code = R[s, 0, 0]; e = b[-1]; print(f'{s}, untouched after 5 s: timing {e[0]:.1f} plate {e[1]:.1f} pulse {e[2]:.0f} us; codes {code}')
        for (ss, a, v), (r, cd) in R.items():
            if ss != s or not a: continue
            d = [max((y[i] - x[i] for x, y in zip(b, r)), key=abs) for i in range(3)]; f = any(abs(x) > m for x, m in zip(d, (.05, .05, 3))); acts += f
            if f and s != 'start': drive.add(a)
            print(f'  {a:04X}={v:<5} {L.get(f"{a:04X}", "-")[:26]:26} largest change: timing {d[0]:+5.1f} plate {d[1]:+5.1f} pulse {d[2]:+6.0f} | codes {sorted(set(cd) - set(code))}')
    ok = (acts == len(J) - len(T) - 2, drive == {0x9770, 0x8D3A, 0x7A1C, 0x90B6})
    print('C1', 'PASS' if ok[0] else 'FAIL', f'{acts} of {len(J) - len(T)} trials act again; [7A1C] not in a start'); print('C2', 'PASS' if ok[1] else 'FAIL', f'while driving or at idle only {sorted("%04X" % a for a in drive)}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
