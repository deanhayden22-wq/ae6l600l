#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_sensor_heater_trace.txt -- the front oxygen sensor heater waits until the exhaust is dry
(Batch 14 row 57, corrections item 252).

    python3 scripts/trace/emu_front_sensor_heater.py          (a few seconds)

  I1  code, tables and constants identical in 20.19c, stock and 20.19e
  A1  0x012F84: grams of air wanted [5C3C] = min(table(coolant, start air) + kept [20B0], table(start air))
  A2  0x012FF4: kept [20B0] at key-off, from the air used in that drive and the coolant
  B1  0x0129E6, every 128 ms, cold sensor, 13.5 g/s: heater duty before and after the wanted grams are reached
  B2  duty 0 while [5C44] = 0
  B3  the ceiling of the duty by load and rpm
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
        for a in range(0x5C10, 0x5C74, 4): s.e.write(A(a), 4, 0)
        for a in (0x317C, 0x3190, 0x4B1C, 0x4A98): s.e.stub(a, r0=0)
        for a in (0x9708, 0x9706, 0x9707, 0x970A, 0x970B, 0x36F4, 0x36F5, 0x726C, 0x726E, 0x8E98): s.b(a, 0)
        for a, v in ((0x6624, 1200.), (0x63F8, .3), (0x63E8, .3), (0x4130, 14.), (0x40C8, 700.), (0x40C0, 700.), (0x63D0, 0.), (0x6354, 6.), (0x6368, 5.), (0x64D8, 0.)): s.f(a, v)
        s.b(0x5C44, 1); s.keep(0.0); s.call(0x1328E)

    def keep(s, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(0x20B0)}, fregs={4: v})
    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def call(s, x): s.e.steps = 0; s.e.call(x)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x12928, 0x13330), (0xC0354, 0xC03B8), (0xAA788, 0xAA8A0))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    o = {}
    for iat, ect, k in ((5, 6, 0), (5, 6, 300), (5, 6, 1000), (15, 15, 1000), (25, 25, 1000), (-20, -20, 0), (5, 80, 1000)):
        m = M(); m.f(0x6368, iat); m.f(0x6354, ect); m.keep(float(k)); m.call(0x12F84); o[(iat, ect, k)] = round(m.gf(0x5C3C))
    report('A1', list(o.values())[:5] == [0, 300, 620, 207, 0], f'(start air C, coolant C, kept grams): wanted {o}')
    q = {}
    for g, ect in ((100., 5.), (300., 5.), (300., 15.), (600., 5.), (800., 5.), (1500., 60.), (300., 30.)):
        m = M(); m.keep(-1.0); m.f(0x63D0, g); m.f(0x6354, ect); m.b(0x5C70, 0); m.b(0x8E98, 1); m.call(0x12FF4); q[(g, ect)] = round(m.gf(0x20B0))
    report('A2', q[(100., 5.)] > 0 and q[(300., 5.)] > 500 and q[(1500., 60.)] == 0, f'(air used g, coolant C at key-off): kept {q}')

    def heat(want):
        m = M(); m.f(0x5C3C, want); out = []
        for k in range(560):
            m.f(0x63D0, 13.5 * .128 * k); [m.call(0x12928) for _ in range(4)]; m.call(0x129E6); out.append(m.gf(0x5C28))
        full = next(i for i, x in enumerate(out) if x > 60) * .128
        return round(out[30], 1), round(max(out[:int(max(want, 1) / 13.5 / .128)] or [0]), 1), round(full, 1), round(max(out), 1)
    h = {w: heat(w) for w in (0., 207., 620.)}
    report('B1', h[620.][1] < 10 and 45 < h[620.][2] < 60 and h[0.][2] < 15, f'wanted g: (duty % at 4 s, highest before the grams are reached, seconds until over 60 %, highest) {h}')
    m = M(); m.b(0x5C44, 0); [m.call(0x129E6) for _ in range(20)]
    report('B2', m.gf(0x5C28) == 0, f'duty {m.gf(0x5C28)}')
    t = {}
    for rpm, load in ((2000., .3), (3000., .8), (4000., 1.2), (6000., 2.0)):
        m = M(); m.f(0x6624, rpm); m.f(0x63E8, load); m.call(0x129E6); t[(rpm, load)] = round(m.gf(0x5C50), 1)
    report('B3', t[(6000., 2.0)] < t[(2000., .3)], f'(rpm, [63E8]): ceiling % {t}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
