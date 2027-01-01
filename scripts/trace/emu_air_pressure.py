#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/air_pressure_trace.txt -- where atmospheric pressure [6898] comes from, the backup estimate [2240], and
the two switched outputs [6A54], [6A5C] (Batch 13 row 50, corrections item 245).

    python3 scripts/trace/emu_air_pressure.py          (under a minute)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x022292 + 0x024CF8: [6898] follows the secondary-air pressure sensor [4108]; time to follow a step
  A2  it is held while the air pump runs, for the first counts after a start and at low battery; limits 400..800
  A3  sensor fault: 760 at once
  B1  0x024DC6: backup estimate [2240] -- engine stopped: = manifold pressure after 10 s; wide open: manifold pressure + drop; drifts on slopes
  B2  it stays 570..770, and is 760 with a manifold sensor fault
  V1  0x027AB8: output [6A5C] on when manifold pressure is 50 mmHg above atmospheric, off below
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
    def __init__(s, **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init); s.pin = []
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): s.e.stub(x, r0=0)
        s.e.stub(0xE6E4, r0=0, fn=lambda x: s.pin.append(x.R[6]))
        for lo, hi in ((0x2200, 0x2260), (0x6550, 0x65A0), (0x6890, 0x68D0), (0x6A50, 0x6A64), (0x4020, 0x4040)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for a in (0x9707, 0x9721, 0x972E, 0x8E46, 0x61F4, 0x65F6, 0x7CB7, 0x65BE, 0x8E98, 0x366E, 0x6596, 0x6587): s.b(a, 0)
        s.w(0x2F80, 5000); s.f(0x4130, 14.0); s.f(0x4108, 730.0); s.f(0x620C, 300.0); s.f(0x42FC, 300.0); s.f(0x6624, 3000.); s.f(0x62DC, 15.)
        s.f(0x6350, 88.); s.f(0x65FC, 0.); s.b(0x6254, 0); s.b(0x6810, 0)
        s.rec(0x2210, 730.0); s.rec(0x2240, 730.0); s.w(0x2248, 0x00FF)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def call(s, *x):
        for y in x: s.e.steps = 0; s.e.call(y)
        return s


R = [T.STOCK, T.REAL, T.REV_E]
spans = ((0x22292, 0x225A4), (0x24CF8, 0x24D30), (0x24D7C, 0x251B4), (0x27AB8, 0x27BEC), (0x2796C, 0x27A8C), (0xC3464, 0xC3474), (0xC34DC, 0xC3510), (0xC30B2, 0xC30CC), (0xC4290, 0xC4298))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
MAIN = (0x22292, 0x24CF8)
m = M(); m.f(0x4108, 630.0); t = None
for k in range(4000):
    m.call(*MAIN)
    if t is None and m.gf(0x6898) <= 640.0: t = k + 1
report('A1', t is not None and abs(m.gf(0x6898) - 630) < 2, f'sensor 730 -> 630 mmHg: 90 % after {t} calls of 32 ms = {t and round(t * .032, 1)} s; end {m.gf(0x6898):.1f}')
q = {}
for name, fn in (('air pump on', lambda m: m.b(0x8E46, 1)), ('just started', lambda m: m.w(0x2F80, 0)), ('battery 5 V', lambda m: m.f(0x4130, 5.0))):
    m = M(); m.f(0x4108, 630.0); fn(m)
    for _ in range(500): m.call(*MAIN)
    q[name] = round(m.gf(0x6898), 1)
lim = []
for v in (200.0, 1100.0):
    m = M(); m.f(0x4108, v)
    for _ in range(3000): m.call(*MAIN)
    lim.append(round(m.gf(0x6898), 1))
report('A2', set(q.values()) == {730.0} and 400 <= lim[0] < 731 < lim[1] <= 800.1, f'held at {q}; sensor stuck at 200 / 1100 -> {lim}')
m = M(); m.b(0x9721, 1); m.call(*MAIN); report('A3', m.gf(0x6898) == 760.0, f'fault byte [9721] = 1 -> {m.gf(0x6898)}')
m = M(); m.b(0x65F6, 1); m.f(0x42FC, 690.0); t = None
for k in range(900):
    m.call(0x24DC6)
    if t is None and abs(m.gf(0x2240) - 690) < 1: t = k + 1
w = M(); w.f(0x62DC, 80.0); w.f(0x620C, 700.0)
for k in range(300): w.call(0x24DC6)
part = M()
for k in range(300): part.call(0x24DC6)
boost = M(); boost.f(0x62DC, 80.0); boost.f(0x620C, 1500.0)
for k in range(300): boost.call(0x24DC6)
report('B1', t and 600 < t < 650 and part.gf(0x2240) == 730.0 and w.gf(0x2240) != 730.0, f'stopped: manifold value taken after {t} calls = {t * .016:.1f} s; part throttle unchanged {part.gf(0x2240)}; ' +
       f'wide open at 700 mmHg -> {w.gf(0x2240):.1f}')
bad = M(); bad.b(0x9707, 1); bad.call(0x24DC6)
report('B2', boost.gf(0x2240) == 770.0 and bad.gf(0x2240) == 760.0, f'in boost (1500 mmHg) -> {boost.gf(0x2240):.1f}; manifold sensor fault -> {bad.gf(0x2240)}')
o = []
for mp in (300, 700, 770, 785, 1500, 785, 770, 300):
    m2 = M() if not o else m2; m2.e.stub(0x281DC, r0=0); m2.e.stub(0x5EAEA, r0=0); m2.f(0x6898, 730.0); m2.f(0x620C, float(mp)); m2.call(0x27AB8); o.append((mp, m2.g(0x6A5C), m2.pin[-1]))
report('V1', [x[1] for x in o] == [0, 0, 0, 1, 1, 1, 0, 0] or [x[1] for x in o] == [1, 1, 1, 0, 0, 0, 1, 1], f'(manifold mmHg, [6A5C], pin) {o}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
