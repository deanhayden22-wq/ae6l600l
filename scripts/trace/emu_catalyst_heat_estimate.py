#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/catalyst_heat_estimate_trace.txt -- the slow estimate [6B30] made from manifold pressure
(Batch 13 row 54, corrections item 249).

    python3 scripts/trace/emu_catalyst_heat_estimate.py          (under a minute)

  I1  code, tables and constants identical in 20.19c, stock and 20.19e
  A1  0x02ACD4, every 512 ms: where [6B30] settles for a steady manifold pressure; engine speed below 550 rpm counts as 0 (settles at 30)
  A2  how long it takes to follow a step
  B1  0x02B0D0: byte [6B62] = hot long enough, no fuel cut for 25 s and pedal down for 120 s
  C1  the inputs these two functions read: no fuel, spark or boost cell is written
"""
import os
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for a in range(0x6B20, 0x6BC0, 4): s.e.write(A(a), 4, 0)
        s.f(0x6624, 2500.0); s.w(0x67EE, 5000); s.b(0x7C68, 0); s.b(0x85D7, 0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def go(s, n, fn=0x2B1DC):
        for _ in range(n): s.e.steps = 0; s.e.call(fn)
        return s


def steady(x):
    p, rpm = x
    m = M(); m.f(0x61FC, p); m.f(0x6624, rpm); m.go(1200)
    return p, rpm, round(m.gf(0x6B30))


def step(x):
    a, b = x
    m = M(); m.f(0x61FC, a); m.go(1200); v0 = m.gf(0x6B30); m.f(0x61FC, b)
    out = []
    for k in range(400):
        m.go(1); out.append(m.gf(0x6B30))
    v1 = out[-1]
    n = next(i for i, v in enumerate(out) if abs(v - v0) >= .9 * abs(v1 - v0))
    return a, b, round(v0), round(v1), round((n + 1) * .512)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x2ACD4, 0x2B220), (0xC4F10, 0xC4F54), (0xC4884, 0xC4894), (0xAB4E0, 0xAB508))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    with Pool(8) as p:
        S = p.map(steady, [(0., 2500.), (250., 2500.), (300., 2500.), (400., 2500.), (500., 2500.), (600., 2500.), (760., 2500.), (1000., 2500.), (1500., 2500.), (300., 500.)])
        Q = p.map(step, [(300., 1500.), (1500., 300.), (300., 600.)])
    v = [x[2] for x in S]
    report('A1', v[-1] == v[0] == 30 and all(a <= b + 1 for a, b in zip(v[:9], v[1:9])) and v[8] <= 801, f'(mmHg, rpm, settled [6B30]) {S}')
    report('A2', all(q[4] < 200 for q in Q), f'(from, to, start, end, seconds to 90 %) {Q}')
    m = M(); m.f(0x61FC, 760.0); n = 0
    while not m.g(0x6B62) and n < 2000: m.go(1); n += 1
    warm = n * .512; hot = m.gf(0x6B30)
    m.b(0x7C68, 1); m.go(120); c = m.g(0x6B62); m.b(0x7C68, 0); k = 0
    while not m.g(0x6B62) and k < 2000: m.go(1); k += 1
    m.b(0x85D7, 1); m.go(1); j1 = m.g(0x6B62); j = 1
    while m.g(0x6B62) and j < 2000: m.go(1); j += 1
    report('B1', c == 0 and k < 1999 and j < 1999, f'[6B62] = 1 after {warm:.0f} s at 760 mmHg ([6B30] = {hot:.0f}); 0 after a 61 s fuel cut: {c == 0}, back {k * .512:.0f} s after it ends; pedal released: {j1} on the next call, drops after {j * .512:.0f} s')
    m = M(); m.f(0x61FC, 760.0); base = {a: m.e.read(a, 1) for a in range(0xFFFF2000, 0xFFFFBE00)}; m.go(30)
    ch = [a for a in base if m.e.read(a, 1) != base[a]]
    report('C1', all(0xFFFF6B20 <= a < 0xFFFF6BC0 for a in ch if a < 0xFFFFB000), f'{len(ch)} bytes changed, all inside [6B20]..[6BB4] (or the stack)')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
