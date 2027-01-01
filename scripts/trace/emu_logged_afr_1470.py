#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/logged_afr_1470_trace.txt -- when the logged AFR is 14.70 without being a measurement
(Batch 13 row 53, corrections item 248).

    python3 scripts/trace/emu_logged_afr_1470.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x012928: byte [5C44] against battery, coolant and cranking
  A2  0x021A3C: [5C44] = 0 or engine stopped -> lambda 1.0 = 14.70
  B1  0x005004: [40C8] is the sensor's resistance in ohms, from the test voltage; 17.6 .. 760.7
  B2  0x021B64: sensor counted as hot at 35 ohms or less, cold again above 40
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
        for lo, hi in ((0x4040, 0x4048), (0x40B8, 0x4104), (0x5C40, 0x5C74), (0x6530, 0x6560)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for a in (0x726C, 0x8E98, 0x65F6, 0x9708): s.b(a, 0)
        s.f(0x4130, 14.0); s.f(0x6350, 80.0); s.f(0x40C8, 30.0); s.w(0x67EC, 5000); s.f(0x77C8, 1.0); s.f(0x6898, 760.0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def call(s, *x):
        for y in x: s.e.steps = 0; s.e.call(y)
        return s


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x12928, 0x129E6), (0x21A3C, 0x21C68), (0x5004, 0x515C), (0xC0364, 0xC0370), (0xC3190, 0xC31B0), (0xC003C, 0xC0058), (0xC0354, 0xC0355))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    o = {}
    for bat in (8.9, 9.1, 15.9, 16.1):
        m = M(); m.f(0x4130, bat); o[f'{bat} V'] = m.call(0x12928).g(0x5C44)
    m = M(); m.f(0x6350, -41.0); o['-41 C'] = m.call(0x12928).g(0x5C44)
    m = M(); m.b(0x726C, 1); o['cranking'] = m.call(0x12928).g(0x5C44)
    report('A1', list(o.values()) == [0, 1, 1, 0, 0, 0], f'{o}')
    r = {}
    for name, a, b in (('normal', 1, 0), ('[5C44] = 0', 0, 0), ('engine stopped', 1, 1)):
        m = M(); m.b(0x5C44, a); m.b(0x65F6, b); m.f(0x8DE4, 0.9)
        for k in range(200): m.call(0x21A3C)
        r[name] = round(m.gf(0x653C), 4)
    report('A2', r['[5C44] = 0'] == 1.0 == r['engine stopped'] and r['normal'] != 1.0, f'[653C] with the sensor at lambda 0.9: {r}')
    z = {}
    for word, want in ((0xFFFF, 0), (30000, 0), (3000, 0), (0, 0)):
        m = M(); m.b(0x40F6, 1); m.w(0x4044, word); m.e.steps = 0; m.e.call(0x5004, regs={4: 0}); v = max(word * 7.62939453125e-5, .1); z[round(v, 2)] = (round(m.gf(0x40C8), 1), round(min(max(80 / v, 17.6), 760.7), 1))
    report('B1', all(abs(a - b) < .2 for a, b in z.values()), f'test volts -> (ohms, 200 x 0.4 / V limited): {z}')
    m = M(); q = []
    for ohm in (700., 41., 36., 34., 39., 41., 36.): m.f(0x40C8, ohm); m.call(0x21B64); q.append((ohm, m.g(0x6558), m.g(0x6552)))
    report('B2', [x[1] for x in q] == [0, 0, 0, 1, 1, 0, 0], f'(ohms, hot, [6552]) {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
