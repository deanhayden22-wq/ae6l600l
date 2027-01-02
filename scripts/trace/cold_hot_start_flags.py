#!/usr/bin/env python3
"""Plan row 1722, item 1750: one-byte cells that act only in a start at -10 C or at 100 C.

Found by:  python3 scripts/trace/every_flag_byte.py 5 start:-10 start:100 --skip <the 237 cells known from items 1118, 1126>   (about 15 minutes)
Here each of the 27 is held again (5 s, small engine model): codes, throttle motor, engine speed, and the largest change of timing, plate and pulse.
   cold_hot_start_flags.py     (about a minute)"""
import json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_idle_whole_program as I
COLD = {0x647C: 0, 0x67FC: 1, 0x67FD: 1, 0x67FE: 1, 0x69E6: 0, 0x7368: 0, 0x7A0C: 1, 0x7FA4: 0, 0x7FA5: 0, 0x7FA7: 0, 0x7FAC: 1, 0x7FF4: 1, 0x7FF5: 1, 0x8910: 1, 0x8911: 1, 0x891E: 1, 0x891F: 1, 0x8AF8: 0,
        0x8CAE: 1, 0x90BB: 1, 0x90C1: 1}
HOT = {0x6259: 0, 0x7368: 0, 0x7FA4: 0, 0x7FA5: 0, 0x7FA7: 0, 0x7FAC: 1, 0x844E: 0, 0x8910: 1, 0x8911: 1, 0x891D: 1, 0x891E: 1, 0x891F: 1, 0x8AE0: 1, 0x8AF8: 0, 0x8CAE: 1, 0x8E0A: 0, 0x8E0B: 1}


def one(j):
    t, a, v = j; c = I.Idle('20.19e', 900., start=float(t)); t0 = c.t; rows = []; own = []; off = [0]
    def each(cc, _):
        own.append(cc.b(a) if a else 0); off[0] += cc.b(0x973A)
        if len(own) % 50 == 0: rows.append((cc.f(0x7E90), cc.f(0x8CE0), cc.f(0x7D94), cc.true, cc.f(0x7FBC)))
    if a: c.e.c.flen[a] = 1; c.e.c.fval[a] = v; c.e.put(a, 1, v)
    c.run(5000, each); return j, rows, sorted({x[1] for x in c.said(t0)}), off[0]


if __name__ == '__main__':
    L = {r['address'][6:]: r['name'] for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}
    J = [(t, 0, 0) for t in (-10, 100)] + [(-10, a, v) for a, v in COLD.items()] + [(100, a, v) for a, v in HOT.items()]
    with get_context('fork').Pool(5) as p: R = {r[0]: r[1:] for r in p.map(one, J, 1)}
    faults = []; acts = 0
    for t in (-10, 100):
        b, code, off = R[t, 0, 0]; e = b[-1]; print(f'start at {t} C, untouched after 5 s: timing {e[0]:.1f} plate {e[1]:.1f} pulse {e[2]:.0f} us rpm {e[3]:.0f} cold retard {e[4]:.1f}; codes {code}')
        for (tt, a, v), (r, cd, o) in R.items():
            if tt != t or not a: continue
            d = [max((y[i] - x[i] for x, y in zip(b, r)), key=abs) for i in range(4)]; new = sorted(set(cd) - set(code)); acts += any(abs(x) > m for x, m in zip(d, (.05, .05, 3, 3)))
            if new or o > off: faults.append(a)
            print(f'  {a:04X}={v} {L.get(f"{a:04X}", "-")[:32]:32} largest change: timing {d[0]:+5.1f} plate {d[1]:+5.1f} pulse {d[2]:+6.0f} rpm {d[3]:+5.0f} | at 5 s rpm {r[-1][3]:.0f} | codes {new} motor off {o - off} ms')
    ok = (acts == len(J) - 2, set(faults) == {0x8CAE})
    print('C1', 'PASS' if ok[0] else 'FAIL', f'{acts} of {len(J) - 2} trials act again'); print('C2', 'PASS' if ok[1] else 'FAIL', f'only [8CAE] sets a code or switches the throttle motor off: {[hex(a) for a in faults]}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
