#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/purge_permission_trace.txt -- the vapour purge permission bit and the cold-start stumble flag
(Batch 11 row 39, corrections item 234).

    python3 scripts/trace/emu_purge_permission.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  P1  bit 7 of [6A29] in warm closed-loop cruise, and one condition broken at a time
  P2  warm-up latch [69E8]: grams of air since the start
  P3  bit 5 of [6A29]: the permission during open-loop enrichment
  P4  step period [6A26]
  S1  [67FD]: rpm falls far under the idle target after a cold start
  S2  what S1 needs
  S3  [67FE] never sets
  S4  [67FC] from both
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
GET = (0x29BA4, 0x29828, 0x29808, 0x29818, 0x298C8, 0x29B40, 0x297B0, 0x297D0, 0x29848)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s, **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190) + GET:
            s.e.stub(x, r0=0)
        for a in list(range(0x69E8, 0x6A54)) + list(range(0x67F0, 0x680C)) + [0x726C, 0x6254, 0xA56A, 0xACE6, 0xA56B, 0xACF0, 0x787E, 0x8F24, 0x61F4, 0x7912, 0x7C9D, 0x7CB8, 0x5BE3, 0x65C5, 0x65F6, 0x3158, 0x7952]:
            s.b(a, 0)
        for a in (0x97AC, 0x7948): s.w(a, 0)
        s.w(0x67EA, 5000); s.w(0x67EC, 5000)
        s.set(dict(rpm=2500., v=80., atm=750., map=400., ect=90., ect2=90., maf=15., iat=30., ped=10., air=1000., ol=0., lvl=50.))
        s.b(0x69E8, 1); s.b(0x7912, 1); s.b(0x7448, 1); s.b(0x7453, 1); s.b(0x64F5, 0); s.w(0x6A40, 500); s.w(0x6A42, 500)
        s.set(kw)

    N = dict(rpm=0x6624, v=0x65FC, atm=0x6898, map=0x620C, ect=0x6350, ect2=0x6354, maf=0x63C4, iat=0x6364, ped=0x64D8, air=0x63D4, ol=0x798C, lvl=0x682C, tgt=0x895C)

    def set(s, d):
        for k, v in d.items():
            if k in s.N: s.f(s.N[k], v)
            else: (s.w if k[0] == 'w' else s.b)(int(k[1:], 16), v)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a): return s.e.read(A(a), 1)
    def h(s, a): return s.e.read(A(a), 2)

    def run(s, *fns, n=1):
        for _ in range(n):
            for x in fns:
                s.e.steps = 0; s.e.call(x)
        return s

    def purge(s, n=1): return s.run(0x275E4, 0x2760C, 0x2767E, 0x26842, 0x268AE, 0x26CF4, 0x26E10, 0x26E30, 0x26E4C, n=n)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x23B18, 0x23E48), (0x26642, 0x26F00), (0x26FFC, 0x27032), (0x275E4, 0x27750), (0xC3058, 0xC3064), (0xC3230, 0xC3250), (0xC34D8, 0xC34DC), (0xC41D0, 0xC41F4), (0xC4200, 0xC427C), (0xAAEA0, 0xAAED4), (0xAAF70, 0xAAF84), (0xAB074, 0xAB088), (0xAB1A4, 0xAB1C0))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

on = lambda **k: M(**k).purge(5).g(0x6A29) >> 7
t = {'cruise': on(), 'vacuum 5 mmHg': on(map=745.), 'boost': on(map=1200.), 'open loop': on(b7448=0), 'pedal 100': on(ped=100.), 'cranking': on(b726C=1),
     'not warmed': on(b69E8=0), 'fuel cut mask': on(w7948=0xFFFF), '[787E] running, 30 C air': on(b787E=5), '[787E] running, 60 C air': on(b787E=5, iat=60.),
     'leak test A56A': on(bA56A=1), '94 passes since': on(w6A40=93, w6A42=93), '50': on(w6A40=50), '[7912] 0': on(b7912=0), 'plate closed': on(b6254=1, v=0., rpm=800., maf=3.), 'plate open again': on(b6254=0, v=0., rpm=800., maf=3.)}
report('P1', [k for k, v in t.items() if v] == ['cruise', 'pedal 100', '[787E] running, 60 C air', '94 passes since', 'plate open again'], f'{t}')

g = {}
for ect in (0., 20., 60., 90.):
    lo, hi = 0, 30000
    while hi - lo > 10:
        mid = (lo + hi) // 2
        if M(b69E8=0, ect=ect, ect2=ect, air=float(mid)).run(0x266E0).g(0x69E8): hi = mid
        else: lo = mid
    g[ect] = hi
report('P2', g[0.] > g[20.] > g[60.] > g[90.], f'coolant at -> grams of air {g}')

b5 = {(mp, o): (M(map=mp, ol=o, b7448=0).purge(3).g(0x6A29) >> 5) & 1 for mp in (200., 400., 700., 745., 1200.) for o in (0., .2)}
report('P3', [k for k, v in b5.items() if v] == [(400., .2), (700., .2)], f'open loop: (manifold pressure, enrichment [798C]) -> bit 5 {b5}')
p = {(c, l, s): M(w6A22=c, lvl=l, b5BE3=s).purge().g(0x6A26) for c in (10, 60) for l in (20., 50.) for s in (0, 1)}
report('P4', all((v == 24) == (k[0] == 10) for k, v in p.items()), f'(count, [682C], [5BE3]) -> passes per step {p}')


def start(ect=20., drop=500., flare=True, rel=1, v=0., mp=300., w=100, neutral=1):
    m = M(ect=ect, ect2=ect, v=v, map=mp, tgt=1500., rpm=1650. if flare else 1500., b85D7=rel, b65C0=neutral, b65C5=1, w67EC=w)
    m.run(0x23BA4, 0x23D60, n=5); m.set(dict(rpm=1500. - drop)); c = 0
    while c < 40 and not m.g(0x67FD): m.run(0x23BA4, 0x23D60); c += 1
    m.run(0x23B18)
    return c if m.g(0x67FD) else None, m.g(0x67FE), m.g(0x67FC)


z = {d: start(drop=d)[0] for d in (300., 400., 420., 450., 500., 700.)}
report('S1', z[300.] is None and z[400.] is None and z[450.] == 4, f'rpm under target -> calls until [67FD] {z}')
q = {'below 0 C': start(ect=-5.)[0], 'no flare': start(flare=False)[0], 'pedal': start(rel=0)[0], 'moving': start(v=5.)[0], 'map 150': start(mp=150.)[0], '0.4 s': start(w=50)[0], '11 s': start(w=1300)[0], 'in gear': start(neutral=0)[0]}
report('S2', not any(q.values()), f'{q}')
report('S3', not any(start(drop=d, ect=e)[1] for d in (300., 700., 1200.) for e in (-20., 5., 90.)), '9 cases')
report('S4', start(drop=500.)[2] == 1 and start(drop=300.)[2] == 0, f'[67FC] {start(drop=500.)[2]} after a stumble, {start(drop=300.)[2]} without')

print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
