#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/neutral_fuel_terms_trace.txt -- fuel terms that are switched off in this calibration
(Batch 11 row 37, corrections item 232).

    python3 scripts/trace/emu_neutral_fuel_terms.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  A1  [7AE4], added to AFC and AFL in the injector pulse, is 0 whatever was in it
  A2  the same code with the mode byte patched in memory: it would then step to its limits, which are also 0
  B1  [7C1C]: the high-load long-run term stays 0 and its flag never sets on the road
  C1  [7C04], [7C05], [7BEC]: never set over lambda, coolant, airflow and time
  D1  0x03A350 counts, but the only comparison of the count needs more than 65535
  E1  [7ADC], gate of the factor [7AB4]: needs coolant 119 C, no airflow and no speed
  F1  [7ADD], [7ADE]: calls since cranking and since a fuel cut, 0 to 2
"""
import itertools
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
    def __init__(s, img=C):
        s.e = T.machine(img)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for a in list(range(0x7AA8, 0x7AF8)) + list(range(0x7BE4, 0x7C28)) + list(range(0x31B0, 0x31BA)) + list(range(0x7A78, 0x7A88)) + [0x726C, 0x7C68, 0x85D7, 0x65F6, 0x9FC6, 0x7448, 0x8E7E]:
            s.b(a, 0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a): return s.e.read(A(a), 1)
    def h(s, a): return s.e.read(A(a), 2)
    def r(s, a): return T.b2f(s.e.read(A(a), 4))

    def run(s, *fns, n=1):
        for _ in range(n):
            for x in fns:
                s.e.steps = 0
                s.e.call(x)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x37B4C, 0x38158), (0x39E0C, 0x39F42), (0x3A210, 0x3A5E4), (0x63B30, 0x63B58), (0xCC314, 0xCC350), (0xCC47C, 0xCC48C), (0xCC5FC, 0xCC624), (0xCBBF8, 0xCBC00), (0xCBC76, 0xCBC7A), (0xCBC8E, 0xCBC90), (0xCBDA8, 0xCBDB4))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')


def ae4(img=C, start=0.3):
    m = M(img); m.f(0x7AE4, start); m.f(0x31B4, 0.0); m.f(0x7AE8, 0.0); m.w(0x67EE, 2000); m.f(0x65FC, 90.0); m.f(0x7BB4, 0.0)
    m.run(0x37FA4, n=300)
    return round(m.r(0x7AE4), 5), m.g(0x31B8)

a = [ae4(start=s) for s in (-0.4, 0.0, 0.3)]
report('A1', all(x == (0.0, 1) for x in a), f'[7AE4] after 300 passes from -0.4, 0, 0.3: {[x[0] for x in a]}; the kept trip count [31B8] still steps: {a[0][1]}')
img = bytearray(C); img[0xCBBFC] = 0x10
x = ae4(bytes(img))
report('A2', x[0] == 0.0, f'mode byte 0x0CBBFC patched to 0x10 in memory only: [7AE4] = {x[0]}')

m = M(); m.f(0x7C1C, 0.0); m.f(0x63F8, 3.5); m.f(0x65FC, 200.0); m.run(0x3A4A8, n=3000)
z = (m.r(0x7C1C), m.g(0x7C20)); m.f(0x63F8, 6.0); m.f(0x65FC, 310.0); m.b(0x7C20, 1); m.run(0x3A4A8, n=50)
report('B1', z == (0.0, 0) and m.r(0x7C1C) == 0.0, f'load 3.5, 200 km/h: term, flag {z}; flag forced to 1: term {m.r(0x7C1C)}')

bad = 0; n = 0
for lam, ect, maf, t, be4 in itertools.product((0.6, 1.0, 1.7), (-20.0, 90.0), (0.0, 5.0, 300.0), (0, 5000), (0.0, 0.2969)):
    m = M(); m.b(0x8E7E, 1); m.b(0x7448, 1); m.e.stub(0x23E48, r0=0)
    for q, v in ((0x653C, lam), (0x6354, ect), (0x63C4, maf), (0x7BE4, be4)): m.f(q, v)
    m.w(0x67EC, t); m.run(0x39E6E, n=2); n += 1
    bad += any(m.g(q) for q in (0x7C04, 0x7C05, 0x7BEC))
report('C1', bad == 0, f'{n} cases with every enable set: {bad} set a flag')

m = M(); m.f(0x99B4, 9000.0); m.f(0x7C0C, 4000.0); m.f(0x7BE4, 0.0); m.f(0x7A14, 0.0); m.e.stub(0x2B28C, r0=1)
m.run(0x3A350, n=10); d0 = [m.h(0x7C10 + 2 * i) for i in range(4)]
m.f(0x7A78, 2.0); m.run(0x3A350, n=10); d1 = [m.h(0x7C10 + 2 * i) for i in range(4)]
lim = int.from_bytes(C[0xCBDAC:0xCBDAE], 'big')
report('D1', sum(d0) == 0 and sum(d1) == 10 and lim == 65535, f'counts {d0}; with a cylinder term over 1.0 {d1}; limit {lim}')

g = {}
for ect, maf, v in ((90.0, 20.0, 80.0), (119.5, 20.0, 80.0), (119.5, 3.0, 0.0), (119.5, 0.0, 0.0)):
    m = M(); m.f(0x7AD8, ect); m.f(0x63C4, maf); m.f(0x65FC, v); m.run(0x37DD2); g[(ect, maf, v)] = m.g(0x7ADC)
report('E1', list(g.values()) == [0, 0, 0, 1], f'(coolant, airflow, speed) -> gate {g}')

m = M(); m.b(0x726C, 1); m.b(0x7C68, 1); m.run(0x37CA0); f0 = (m.g(0x7ADD), m.g(0x7ADE)); m.b(0x726C, 0); m.b(0x7C68, 0); m.run(0x37CA0); f1 = (m.g(0x7ADD), m.g(0x7ADE)); m.run(0x37CA0, n=5); f2 = (m.g(0x7ADD), m.g(0x7ADE))
report('F1', (f0, f1, f2) == ((0, 0), (1, 1), (2, 2)), f'{f0} -> {f1} -> {f2}')

print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
