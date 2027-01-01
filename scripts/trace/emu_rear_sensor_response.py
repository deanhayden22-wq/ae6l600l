#!/usr/bin/env python3
"""Corrections item 329: rear oxygen sensor response codes P013A, P013B, P013E, P013F.

  I1  code and settings equal in stock, 20.19c and 20.19e; all four codes on
  A1  P013A: fall time 0.5 -> 0.2 V at the start of an overrun fuel cut
  A2  what a P013A judgement needs: a cut of 5 s, rpm, temperature, a rich start
  B1  P013B: rise time 0.3 -> 0.5 V after the fuel comes back
  E1  P013E: still over 0.5 V at the end of a 5 s cut
  F1  P013F: still under 0.3 V long after the cut
  W1  every RAM byte these tests write lies in their own blocks
"""
import os
from concurrent.futures import ProcessPoolExecutor
import sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
F = T.f2b
B, W, L = (lambda a: (a, 1)), (lambda a: (a, 2)), (lambda a: (a, 4))
T32 = [0x82B40, 0x83AB8, 0x84438, 0x84AB2, 0x80C54]; T64 = [0x80538, 0x80C58, 0x82B4A, 0x83AC6, 0x81B22]; T1024 = [0x80C5C, 0x81B26]
BASE = {L(0x43FC): .75, B(0x7C9D): 0, B(0x7C9C): 0, B(0x6554): 0, L(0x639C): 30.0, L(0x6350): 90.0, L(0x6B30): 600.0, B(0x7450): 1, L(0x8D7C): 50.0, B(0x72A2): 3, L(0xA484): 650.0, L(0x6624): 2500.0,
        L(0x798C): 0.0, L(0x7A20): 0.0, L(0x7C1C): 0.0, L(0x63F8): 0.6, L(0x6540): 1.0, L(0x77C8): 1.0, L(0x65FC): 80.0, L(0x63C4): 30.0, W(0x67EC): 60000, W(0x67EE): 600, L(0x4130): 14.0, L(0x682C): 20.0, L(0x63CC): 30.0}
def verdict(m, k):
    n = m.R[4]; m.out.append((m.t, k, n)); i, b = m.read(0x9A836 + 20 * n, 1), m.read(0x9A837 + 20 * n, 1)
    m.write(0xFFFFADAC + i, 1, m.read(0xFFFFADAC + i, 1) & ~b & 0xFF)
def put(e, d):
    for (a, s), v in d.items():
        e.write(A(a), s, F(v) if isinstance(v, float) else v)
def new(b=C, ch=(), start=True):
    e = mk(b); e.out = []; e.t = 0
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C): e.stub(s, r0=0)
    for g in (0x584BE, 0x584C8, 0x582D2, 0x58504): e.stub(g, r0=1)
    e.stub(0x21D9A, r0=2)
    e.stub(0x582AC, r0=0); e.stub(0x22F92, r0=0)
    e.stub(0x9ED90, fn=lambda m: verdict(m, 'set')); e.stub(0x9EDEC, fn=lambda m: verdict(m, 'clear'))
    e.kept = []
    e.stub(0x582E0, fn=lambda m: m.kept.append((m.t, m.R[4] & 0xFFFF, m.R[5] & 0xFFFFFF, m.R[6])))
    for i in (0x80AFA, 0x81A80, 0x839C4, 0x84378, 0x849F4, 0x84DF0, 0x80ACC, 0x82A9C, 0x839F8, 0x843AC, 0x84A28): call(e, i)
    for q in range(0x60): e.write(0xFFFFADAC+q,1,0xFF)
    put(e, BASE); put(e, {W(0xA48C): 5000, W(0xA48E): 5000, W(0xA516): 1000}); put(e, dict(ch)); return e
def step(e, n, sig):
    """n 32 ms passes; sig(k) -> dict of RAM"""
    for k in range(n):
        put(e, sig(k)); e.t += 1
        for f in T32: call(e, f)
        if e.t % 2 == 0:
            for f in T64: call(e, f)

def drv(a):
    """a = name, fall passes, rise passes, cut passes, fuel passes, changed RAM"""
    n, fall, rise, cut, fuel, ch = a
    e = new(ch=ch); w = set(); ow = e.write
    def spy(ad, s, v):
        w.add(ad & 0xFFFF if ad >= 0xFFFF0000 else ad); return ow(ad, s, v)
    step(e, 150, lambda q: {}); lo = max(.05, .75 - .7 * max(0, cut - 8) / fall)
    e.write = spy; own = set()
    def sig(d):
        own.update(x[0] & 0xFFFF for x in (*d, *dict(ch))); return {**d, **dict(ch)}
    step(e, cut, lambda k: sig({B(0x7C9D): 1, B(0x6554): 1 if k > 5 else 0, L(0x43FC): max(.05, .75 - .7 * max(0, k - 8) / fall)}))
    if n.startswith('dead'):
        step(e, 20, lambda k: sig({B(0x7C9D): 0, B(0x6554): 0})); e.write(A(0xA524), 2, 3500)   # skip the first 112 s of waiting
    step(e, fuel, lambda k: sig({B(0x7C9D): 0, B(0x6554): 1 if k < 8 else 0, L(0x43FC): min(.75, lo + .7 * max(0, k - 8) / rise)}))
    v = {}
    for t, k, c in e.out:
        if 162 <= c <= 165: v[{165: 'A', 164: 'B', 163: 'E', 162: 'F'}[c]] = k
    return n, v, w - own, e.R[15]


if __name__ == '__main__':
    ok = True
    def report(k, good, text):
        global ok
        ok &= bool(good); print(f'{k:4s} {"PASS" if good else "FAIL"}  {text}')
    N = 10 ** 6
    J = [('60', 60, 10, 230, 200, ()), ('75', 75, 10, 230, 200, ()), ('short', 160, 10, 146, 200, ()), ('rpm', 160, 10, 230, 200, ((L(0x6624), 1500.0),)), ('cold', 160, 10, 230, 200, ((L(0xA3DC), 440.0),)),
         ('lean', 160, 10, 230, 200, ((L(0x639C), 0.5),)), ('r420', 10, 420, 230, 420, ()), ('r450', 10, 450, 230, 420, ()), ('rich', N, 10, 230, 200, ()), ('richshort', N, 10, 140, 200, ()), ('dead', 10, N, 230, 240, ()), ('dead2', 10, N, 230, 262, ())]
    with ProcessPoolExecutor(6) as x:
        R = {r[0]: r for r in x.map(drv, J)}
    V = {k: r[1] for k, r in R.items()}
    report('I1', all(b[p:q] == C[p:q] for b in BINS.values() for p, q in ((0x80538, 0x84E6C), (0x97F10, 0x98214), (0xC4940, 0xC49A0), (0xC52B0, 0xC5408), (0xC47A0, 0xC47B0))) and all(all(b[0x9A770 + n] for n in (162, 163, 164, 165)) for b in BINS.values()), 'equal in all three bins; all four codes on')
    report('A1', V['60'].get('A') == 'clear' and V['75'].get('A') == 'set', f"fall 0.5 -> 0.2 V in 0.83 s: {V['60'].get('A')}; in 1.05 s: {V['75'].get('A')} (limit 26 x 32 ms)")
    report('A2', all('A' not in V[k] for k in ('short', 'rpm', 'cold', 'lean')), f"slow sensor, cut 4.7 s: {V['short'].get('A')}; 1500 rpm: {V['rpm'].get('A')}; temperature estimate 440: {V['cold'].get('A')}; under 0.55 V before the cut: {V['lean'].get('A')}")
    report('B1', V['r420'].get('B') == 'clear' and V['r450'].get('B') == 'set', f"rise 0.3 -> 0.5 V in 3.8 s: {V['r420'].get('B')}; in 4.1 s: {V['r450'].get('B')} (limit 125 x 32 ms)")
    report('E1', V['rich'].get('E') == 'set' and V['60'].get('E') == 'clear' and 'E' not in V['richshort'], f"never falls, cut 7.4 s: {V['rich'].get('E')}; normal: {V['60'].get('E')}; never falls, cut 4.5 s: {V['richshort'].get('E')}")
    report('F1', V['dead2'].get('F') == 'set' and 'F' not in V['dead'] and V['60'].get('F') == 'clear', f"under 0.3 V for just under 120 s after the cut: {V['dead'].get('F')}; just over: {V['dead2'].get('F')}; normal: {V['60'].get('F')}")
    w = {x for k, r in R.items() for x in r[2]}
    bad = sorted(hex(x) for x in w if not (0x2E40 <= x < 0x2EF0 or 0xA390 <= x < 0xA540 or 0xADAC <= x < 0xAE10 or 0xBE00 <= x < 0xC000))
    report('W1', not bad and len(w) > 60, f'{len(w)} cells written, outside the blocks 2E40..2EEF / A390..A53F: {bad}')
    print('ALL PASS' if ok else 'FAILED'); sys.exit(0 if ok else 1)
