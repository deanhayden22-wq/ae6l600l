#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/fuel_level_trace.txt -- the fuel tank level (Batch 14 row 62, corrections item 257).

    python3 scripts/trace/emu_fuel_level.py          (a few seconds)

  I1  code and tables identical in 20.19c, stock and 20.19e
  A1  0x01FA9C: sender resistance [5EC0] -> litres [6374]
  B1  0x01FAFC: [637C] = average of 64 samples; time to follow a change; hold for the first seconds after a start
  C1  at key-off the average is kept in [219C]
"""
import os
import sys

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
        for a in range(0x6370, 0x63A0, 4): s.e.write(A(a), 4, 0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def gf(s, a): return round(T.b2f(s.e.read(A(a), 4)), 2)
    def call(s, x, **k): s.e.steps = 0; s.e.call(x, **k)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x1FA80, 0x1FC90), (0xC304C, 0xC3052), (0xC30F4, 0xC30F8), (0xAF450, 0xAF45C), (0xD8A64, 0xD8A66), (0xD8AD4, 0xD8AD8))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    q = {}
    for ohm in (0, 5, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95):
        m = M(); m.f(0x5EC0, float(ohm))
        for _ in range(900): m.call(0x1FA9C)
        q[ohm] = m.gf(0x6374)
    v = list(q.values()); report('A1', v[0] > 60 and v[-1] < 5 and all(b <= a for a, b in zip(v, v[1:])), f'ohm: litres {q}')
    m = M(); m.f(0x6374, 40.); m.e.write(A(0x65BD), 1, 1); m.e.write(A(0x67EC), 2, 0)
    m.call(0x1FAFC); first = m.gf(0x637C)
    m.e.write(A(0x67EC), 2, 700); m.f(0x6374, 20.); k = 0; steps = []
    while k < 40000 and m.gf(0x6380) > 21:
        m.call(0x1FAFC); k += 1
        if k in (767, 768): steps.append(m.gf(0x637C))
    report('B1', first == 40 and steps == [40, 20], f'start {first}; after 767 / 768 passes of 16 ms {steps} (12.3 s); lagged copy [6380] within 1 l after {k * .016:.0f} s')
    kept = M(); kept.f(0x6374, 33.); kept.e.write(A(0x65BD), 1, 1); kept.e.write(A(0x67EC), 2, 0); kept.call(0x1FAFC)
    kept.e.write(A(0x65BD), 1, 0); kept.e.write(A(0x67EC), 2, 700); kept.call(0x1FAFC)
    report('C1', kept.gf(0x219C) == 33, f'[219C] = {kept.gf(0x219C)}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
