#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cl_target_helpers_trace.txt -- the last helpers of the closed-loop lambda target
(Batch 11 row 36, corrections item 231).

    python3 scripts/trace/emu_cl_target_helpers.py          (a few seconds)

  I1  code and tables are the same in 20.19c, stock and 20.19e
  S1  0x03388C: passes since the throttle-closed byte and the neutral byte last changed
  D1  0x0338E2: its two counters cannot count in this calibration
  P1  0x033D1C: how much the vapour term lowers the target
  W1  0x033FCE: the warm-up limit [77FC] by time since start and coolant
  T1  the target [77BC] through the whole chain 0x033304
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
    def __init__(s, rpm=2400.0, load=0.5, ect=90.0, passes=20000, plate=15.0, vap=0.0):
        s.e = T.machine(C)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for a in list(range(0x77B0, 0x7880)) + [0x65F0, 0x6254, 0x65C0, 0x8E46, 0x85D7, 0x984D, 0x9720, 0x8E7E, 0x7BEC, 0x90BE, 0x65C5, 0x9709, 0x7869, 0x786A]:
            s.b(a, 0)
        for a in range(0x7900, 0x7908):
            s.b(a, 0)
        for a, v in ((0x6624, rpm), (0x63F8, load), (0x6354, ect), (0x6350, ect), (0x62F8, plate), (0x7A44, vap), (0x6574, 0.0), (0x7BE4, 0.0), (0x68D0, 0.0), (0x68D8, 0.0), (0x63C4, 20.0), (0x7BDC, 1.05), (0x65FC, 80.0), (0x6540, 1.0), (0x653C, 1.0), (0x77C8, 1.0), (0x77C4, 1.0), (0x77BC, 1.0)):
            s.f(a, v)
        s.e.write(A(0x67EC), 2, passes)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def g(s, a): return s.e.read(A(a), 1)
    def h(s, a): return s.e.read(A(a), 2)
    def r(s, a): return T.b2f(s.e.read(A(a), 4))

    def run(s, *fns, n=1):
        for _ in range(n):
            for x in fns:
                s.e.steps = 0
                s.e.call(x)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x33304, 0x340A0), (0xCBF3C, 0xCBFD0), (0xCBBD8, 0xCBBE8), (0xCBC32, 0xCBC36), (0xACE6C, 0xACEA0), (0xAD63C, 0xAD674), (0xAC4E8, 0xAC4F4), (0xAD8B8, 0xAD928))
import struct                             # noqa: E402
W = lambda a: struct.unpack('>I', C[a:a + 4])[0]
data = [(W(0xAD63C + 12), 160), (W(0xAD658 + 12), 160), (W(0xAC4E8 + 8), 16)]
target = [(W(d + 12), n) for d, n in ((0xAD8B8, 220), (0xAD8D4, 220), (0xAD8F0, 312), (0xAD90C, 312))]
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans) and all(x[a:a + n] == C[a:a + n] for x in R for a, n in data),
       f'{len(spans)} spans and {len(data)} helper tables identical in the three bins; the four target tables equal to stock: 20.19c {all(T.STOCK[a:a+n] == C[a:a+n] for a, n in target)}, 20.19e {all(T.STOCK[a:a+n] == T.REV_E[a:a+n] for a, n in target)}')

m = M(); m.run(0x3388C, n=5); a = (m.h(0x7858), m.h(0x785A)); m.b(0x6254, 1); m.run(0x3388C); b = (m.h(0x7858), m.h(0x785A)); m.b(0x65C0, 1); m.run(0x3388C, n=2); c = (m.h(0x7858), m.h(0x785A))
report('S1', (a, b, c) == ((5, 5), (0, 6), (2, 1)), f'after 5 passes {a}; throttle byte changes {b}; neutral byte changes, 2 passes {c}')

m = M(); m.b(0x8E46, 1); m.b(0x85D7, 1); m.run(0x338E2, n=20); d0 = (m.h(0x785C), m.h(0x785E))
for x in (0x6574, 0x7BE4, 0x68D0): m.f(x, -1.0)
m.run(0x338E2, n=20); d1 = (m.h(0x785C), m.h(0x785E))
report('D1', d0 == (0, 0) and d1 == (20, 20), f'inputs at 0: {d0}; they would count only with all three inputs below 0: {d1}')

p = {}
for v in (0.0, 0.04, 0.1, 0.2, 0.35, 1.0):
    m = M(vap=v); m.run(0x33304, n=60); p[v] = round(m.r(0x77E4), 5)
report('P1', p[0.04] == 0.0 and p[1.0] == 0.015, f'[7A44] -> taken off the target: {p}')

w = {}
for ect in (30.0, 40.0, 60.0, 70.0, 80.0, 90.0):
    for sec in (5, 40, 65, 80):
        m = M(ect=ect, passes=int(sec * 125)); m.run(0x33304); w[(ect, sec)] = round(m.r(0x77FC), 4)
report('W1', w[(60.0, 40)] == 0.0312 and w[(90.0, 5)] == 0.0 and w[(60.0, 80)] == 0.0, f'(coolant, s since start) -> limit: {w}')
g = {}
for load, plate in ((0.5, 15.0), (1.2, 15.0), (1.4, 15.0), (0.5, 0.0), (0.5, 5.0)):
    m = M(ect=60.0, passes=2500, load=load, plate=plate); m.run(0x33304); g[(load, plate)] = round(m.r(0x77FC), 4)
report('W2', g[(1.4, 15.0)] == 0.0 and g[(0.5, 0.0)] == 0.0, f'60 C, 20 s: (load, plate opening) -> limit {g}')

t = {}
for key, kw in (('warm cruise 2400/0.5', {}), ('3200/0.8', dict(rpm=3200.0, load=0.8)), ('5000/1.2', dict(rpm=5000.0, load=1.2)), ('idle 800/0.3', dict(rpm=800.0, load=0.3, plate=0.0)), ('2400/0.5, vapour 0.3', dict(vap=0.3)), ('2400/0.5, 60 C, 20 s after start', dict(ect=60.0, passes=2500))):
    m = M(**kw); m.run(0x33304, n=60); t[key] = (round(m.r(0x77BC), 4), round(14.7 * m.r(0x77BC), 2))
report('T1', 0.98 < t['warm cruise 2400/0.5'][0] < 1.0, f'target lambda (AFR): {t}')

print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
