#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/outside_air_estimate_trace.txt -- [682C] the coldest temperature seen, [2270] the outside-air estimate
(Batch 12 row 42, corrections item 237).

    python3 scripts/trace/emu_outside_air_estimate.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  C1  cold start: [682C] = the lower of coolant and intake air
  C2  warm restart: the kept value + 2, never the hot engine
  C3  during a drive [682C] only falls
  O1  [2270] standing (heat soak) and driving
  O2  limits of [2270]; intake air sensor fault
  O3  intake heat [2260] drives it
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
    F = dict(ect=0x6350, ect2=0x6354, iat=0x6364, v=0x65FC, maf=0x63C4)

    def __init__(s, kept=40., **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for a in range(0x6910, 0x692C, 4): s.e.write(A(a), 4, 0)
        for a in (0x726C, 0x8E98, 0x65F6): s.b(a, 0)
        s.b(0x65BD, 1); s.b(0x6254, 0); s.w(0x67EC, 0); s.fault = 0
        for a in (0x2224, 0x222C, 0x2234, 0x2270): s.rec(a, kept)
        s.rec(0x2260, 0.); s.rec(0x2268, 30.)
        s.set(kw); s.f(0x6910 - 4 + 0, s.gf(0x6364)); s.f(0x690C, s.gf(0x6364)); s.call(0x242C2)

    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def call(s, x): s.e.steps = 0; s.e.call(x)

    def set(s, d):
        for k, v in d.items():
            if k in s.F: s.f(s.F[k], v)
            else: (s.w if k[0] == 'w' else s.b)(int(k[1:], 16), v)
        return s

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def gf(s, a): return round(T.b2f(s.e.read(A(a), 4)), 2)

    def cold(s, n=1):
        for _ in range(n): s.call(0x24150)
        return s.gf(0x682C)

    def out(s, n=1):
        s.e.stub(0x297C0, r0=s.fault)
        for _ in range(n): s.call(0x258DE); s.call(0x259E0); s.call(0x25B28)
        return s.gf(0x2270)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x24150, 0x24302), (0x25888, 0x25C24), (0xC3064, 0xC307C), (0xC3250, 0xC3268), (0xC3290, 0xC32C0), (0xAAF1C, 0xAAF34))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
c1 = {(e, i): M(kept=5., ect=e, iat=i).cold() for e, i in ((20., 22.), (-5., -3.), (10., 8.))}
report('C1', all(v == min(k) for k, v in c1.items()), f'kept value 5; (coolant, air) -> [682C] {c1}')
c2 = {(e, i): M(kept=12., ect=e, iat=i).cold(5) for e, i in ((85., 50.), (30., 20.), (85., 10.))}
report('C2', c2 == {(85., 50.): 14., (30., 20.): 14., (85., 10.): 10.}, f'kept value 12; (coolant, air) -> [682C] {c2}')
m = M(ect=20., iat=22.); seq = [m.cold()]; m.set(dict(w67EC=9000))
for i in (30., 45., 18., 15., 25.): m.set(dict(ect=80., iat=i)); seq.append(m.cold(5))
report('C3', seq == [20., 20., 20., 18., 15., 15.], f'air 22, 30, 45, 18, 15, 25 -> [682C] {seq}')


def drive(cold, iat0, steps, **kw):
    m = M(kept=cold, ect=90., ect2=90., iat=iat0, v=0., maf=4., w67EC=9000, **kw); m.cold(); m.f(0x682C, cold); m.rec(0x2270, cold); r = []
    for v, maf, iat, n in steps:
        m.set(dict(v=v, maf=maf, iat=iat)); m.b(0x6254, 1 if v == 0 else 0); r.append((v, iat, m.out(n), m.gf(0x2260)))
    return r


r = drive(20., 25., ((0., 4., 45., 800), (100., 25., 45., 100), (100., 25., 27., 1500), (100., 25., 27., 3000)))
print('      ', '(km/h, air, [2270], [2260])', r)
report('O1', r[0][2] <= 25 and 20 <= r[-1][2] <= 27, 'standing with hot intake air does not raise it; driving moves it toward intake air')
hi = drive(20., 60., ((100., 25., 60., 4000),))[0][2]; m = M(ect=90., iat=30., w67EC=9000); m.fault = 2
report('O2', m.out(1) == 50. and hi <= 60., f'air sensor fault -> {m.gf(0x2270)}; 60 C air for a long drive -> {hi}')
z = M(ect=90., iat=30., w67EC=9000); z.f(0x682C, 10.); z.rec(0x2260, 0.); z.b(0x6254, 1); z.set(dict(v=0.)); h = []
for i in (30., 35., 40., 45.): z.set(dict(iat=i)); z.out(300); h.append((i, z.gf(0x2260)))
report('O3', h[-1][1] > h[0][1], f'standing, intake air warming -> [2260] {h}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
