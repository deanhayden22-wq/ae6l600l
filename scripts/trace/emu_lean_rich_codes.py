#!/usr/bin/env python3
"""Corrections item 328: how long and when P0171 (lean) and P0172 (rich) are judged, and what is kept over key-off.

  I1  code and settings equal in stock, 20.19c and 20.19e
  L1  lean / rich: how long outside the limit
  G1  when it is judged: learning on, or the second way (warm, steady, enough load, or idle)
  F1  low fuel tank: how much longer
  K1  what is kept at the first fail, and what is not overwritten
  S1  "similar conditions": rpm, load and coolant windows, and the pass mark set in them
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:4s} {"PASS" if good else "FAIL"}  {text}')


r8 = lambda e, a: T.b2f(e.read(A(a), 4)) if hasattr(T, 'b2f') else __import__('struct').unpack('>f', e.read(A(a), 4).to_bytes(4, 'big'))[0]
B, W, L = (lambda a: (a, 1)), (lambda a: (a, 2)), (lambda a: (a, 4))
report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0x71A32, 0x724C8), (0x97B50, 0x97BB0), (0xC5098, 0xC50B4), (0xC4784, 0xC478C), (0xAB558, 0xAB594))) and all(b[0x9A78F] == b[0x9A790] == 1 for b in BINS.values()), 'equal in all three bins; both codes on')
BASE = {B(0x7C9F): 0, L(0x63CC): 20.0, L(0x97B4): 1.0, L(0x6350): 90.0, L(0x63FC): 0.0, L(0x63F8): 0.6, B(0x6254): 0, L(0x6624): 2000.0, B(0x7884): 1, B(0x7883): 1, L(0x69F0): 0.0, L(0x7D68): 0.0, L(0x637C): 40.0, B(0xAF73): 100, L(0x6364): 25.0, B(0xAE0B): 1}


def new(ch=()):
    e = mk(C); e.out = []
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C):
        e.stub(s, r0=0)
    e.stub(0x584BE, r0=1); e.stub(0x582D2, r0=1); e.stub(0x582AC, r0=0)
    e.stub(0x9ED90, fn=lambda m: m.out.append(('set', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: m.out.append(('clear', m.R[4])))
    call(e, 0x71A32); put(e, BASE); put(e, dict(ch))
    return e


def put(e, d):
    for (a, s), v in d.items():
        e.write(A(a), s, F(v) if isinstance(v, float) else v)


def run(e, n=300, what='set'):
    for i in range(1, n + 1):
        e.out.clear(); call(e, 0x71ABA)
        x = [r for k, r in e.out if k == what]
        if x:
            return i, x
    return None


l, h = run(new({L(0x97B4): 1.5})), run(new({L(0x97B4): 0.5}))
report('L1', l[1] == [31] and h[1] == [32] and 180 < l[0] < 210, f'correction 1.5 -> P0171 at pass {l[0]} = {l[0] * .256:.0f} s; 0.5 -> P0172 at pass {h[0]} = {h[0] * .256:.0f} s; 1.3 -> {run(new({L(0x97B4): 1.2}))}')
LEAN = {L(0x97B4): 1.5}
SEC = {**LEAN, B(0x7884): 0}
g = {'learning on': run(new(LEAN)), 'learning off, warm steady load 0.6': run(new(SEC)), 'same, load 0.20': run(new({**SEC, L(0x63F8): 0.20})), 'same, load 0.20 and [6254] on for 10 s (idle)': run(new({**SEC, L(0x63F8): 0.20, B(0x6254): 1, B(0x97C8): 100})),
     'same, 65 C': run(new({**SEC, L(0x6350): 65.0})), 'same, load moving 0.03 per step': run(new({**SEC, L(0x63FC): 0.03})), 'not closed loop [7883] 0': run(new({**SEC, B(0x7883): 0}))}
report('G1', [bool(v) for v in g.values()] == [True, True, False, True, False, False, False], f'{ {k: v and v[0] for k, v in g.items()} }')
f = run(new({**LEAN, L(0x637C): 9.0}), 300)
e = new({**LEAN, L(0x637C): 9.0, B(0x97B8): 254}); f2 = run(e, 100)
report('F1', f is None and f2, f'tank 9.0 litres: nothing in 300 passes; needs 255 steps = {255 * 39 * .256 / 60:.0f} min')
STORED = {W(0x399E + 2 * C[0x9A834 + 20 * 31 + 2]): C[0x9A834 + 20 * 31 + 3] << 8}
e = new({**LEAN, **STORED}); a = [r8(e, x) for x in (0x2544, 0x254C, 0x2554)]; run(e); b = [round(r8(e, x), 1) for x in (0x2544, 0x254C, 0x2554)]
put(e, {L(0x6624): 3000.0}); call(e, 0x71ABA); c = [round(r8(e, x), 1) for x in (0x2544, 0x254C, 0x2554)]
report('K1', a[:2] == [0, 0] and b == [2000.0, 39.2, 90.0] and True, f'kept rpm, load %, coolant: before {a}, at the first fail {b}, after 3000 rpm {c}')


def similar(**k):
    e = new({**LEAN, **STORED}); run(e)                       # code stored
    d = {L(0x97B4): 1.0}
    d.update({'rpm': {L(0x6624): k.get('rpm', 0.0)}, }['rpm'] if 'rpm' in k else {})
    if 'load' in k: d[B(0xAF73)] = k['load']
    if 'ect' in k: d[L(0x6350)] = k['ect']
    put(e, d)
    for i in range(60):
        call(e, 0x71ABA)
    return e.read(A(0x255C), 1)


s = {'same': similar(), 'rpm +370': similar(rpm=2370.0), 'rpm +380': similar(rpm=2380.0), 'load +19 %': similar(load=148), 'load +21 %': similar(load=154), 'coolant 75': similar(ect=75.0), 'coolant 70': similar(ect=70.0)}
report('S1', [v == 1 for v in s.values()] == [True, True, False, True, False, True, False], f'pass mark [255C] after a good run in these conditions: {s}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
