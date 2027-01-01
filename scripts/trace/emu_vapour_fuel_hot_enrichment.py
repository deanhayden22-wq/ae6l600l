#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/vapour_fuel_hot_enrichment_trace.txt -- the fuel taken out for tank vapour [7A44] and the hot-coolant
enrichment [7A20] (Batch 11 row 34, corrections item 229).

    python3 scripts/trace/emu_vapour_fuel_hot_enrichment.py          (a few seconds)

  I1  code, records and constants are the same in 20.19c, stock and 20.19e
  V1  0x037186 run whole: [7A44] = 100 * [7D68] * airflow share, and how fast it follows the valve
  V2  0x026FA8 (tail 0x02782C): the limit on the share, so the largest steady [7A44] by manifold pressure
  C1  0x037186: coolant under -40, a leak test, or the cut bits
  H1  0x036E86 with 0x036F76: hot-coolant enrichment by coolant, going up and coming down
  H2  the throttle and load it needs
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
    def __init__(s, img=C):
        s.e = T.machine(img)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)

    def b(s, a, v):
        s.e.write(A(a), 1, v)

    def w(s, a, v):
        s.e.write(A(a), 2, v)

    def f(s, a, v):
        s.e.write(A(a), 4, T.f2b(v))

    def g(s, a):
        return s.e.read(A(a), 1)

    def r(s, a):
        return T.b2f(s.e.read(A(a), 4))

    def run(s, a, **k):
        s.e.steps = 0
        s.e.call(a, **k)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x36E60, 0x37570), (0x26FA8, 0x26FFC), (0x2782C, 0x278F0), (0x27032, 0x27132), (0xCC25C, 0xCC2B4), (0xCBBF0, 0xCBBF8), (0xAB140, 0xAB154), (0xAD0F0, 0xAD118), (0xAD9EC, 0xADA24))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')


def vap(conc, flow, maf, ect=80.0):
    m = M()
    for a in range(0x7A44, 0x7A78):
        m.b(a, 0)
    for a in (0x61F4, 0x8F24, 0xA56A, 0xACE6, 0x6A29, 0xAF3B, 0x726D, 0x8E98):
        m.b(a, 0)
    m.e.stub(0x22F92, r0=0)
    m.e.stub(0xBDBCC, r0=0)
    for a, v in ((0x7D68, conc), (0x7D6C, 0.05), (0x69F4, flow), (0x63C4, maf), (0x63FC, 0.0), (0x6350, ect), (0x3194, 0.0), (0x319C, 0.0), (0x8EAC, 0.0)):
        m.f(a, v)
    return m


out, bad = {}, 0
for conc, flow, maf in ((0.02, 0.5, 10.0), (0.05, 0.6, 20.0), (0.10, 0.3, 10.0), (0.25, 0.8, 40.0), (0.25, 0.8, 3.0)):
    m = vap(conc, flow, maf)
    for _ in range(100):
        m.run(0x37186)
    v = m.r(0x7A44)
    out[(conc, flow, maf)] = round(v, 4)
    bad += abs(v - 100 * conc * min(flow / maf, 0.125)) > 0.02
m = vap(0.05, 0.6, 20.0)
rise = []
for _ in range(60):
    m.run(0x37186)
    rise.append(m.r(0x7A44))
t90 = next(i for i, v in enumerate(rise, 1) if v > 0.9 * rise[-1])
m.f(0x69F4, 0.0)
fall = []
for _ in range(60):
    m.run(0x37186)
    fall.append(m.r(0x7A44))
f10 = next(i for i, v in enumerate(fall, 1) if v < 0.1 * rise[-1])
report('V1', bad == 0 and fall[-1] == 0.0, f'([7D68], flow g/s, airflow g/s) -> [7A44]: {out}; 90 % after {t90} calls of 32 ms, valve shut: under 10 % after {f10}, then 0')

lim = {}
for mp in (100.0, 200.0, 300.0, 400.0, 500.0, 600.0, 700.0, 760.0, 1000.0):
    best = 0.0
    for conc in [k / 200 for k in range(1, 51)]:
        m = M()
        m.f(0x620C, mp); m.f(0x7878, 0.0); m.f(0x7D68, conc)
        m.b(0x6A53, 0); m.b(0x6A52, 0)
        m.f(0x6364, 30.0)
        m.run(0x26FA8)
        best = max(best, 100 * conc * min(m.r(0x6A04), 0.0700073))
    lim[int(mp)] = round(best, 3)
report('V2', max(lim.values()) < 0.36, f'largest steady [7A44] (AFL 0, any vapour strength) by manifold pressure mmHg: {lim}')

res = {}
for nm, kw in (('normal', {}), ('coolant -41', dict(ect=-41.0)), ('leak test [A56A]', dict(b=0xA56A)), ('[8F24]', dict(b=0x8F24)), ('[61F4] bit 2', dict(b=0x61F4, v=4))):
    m = vap(0.05, 0.6, 20.0, kw.get('ect', 80.0))
    if 'b' in kw:
        m.b(kw['b'], kw.get('v', 1))
    for _ in range(60):
        m.run(0x37186)
    res[nm] = round(m.r(0x7A44), 3)
report('C1', res['normal'] > 0.14 and res['coolant -41'] == res['[8F24]'] == res['[61F4] bit 2'] == 0.0, f'{res}')


def hot():
    m = M()
    for a in range(0x7A20, 0x7A44):
        m.b(a, 0)
    m.e.stub(0x22CF4, r0=0)
    for a in (0x9705, 0x972E):
        m.b(a, 0)
    m.w(0x67EC, 2000)
    return m


def hstep(m, ect, plate=30.0, rpm=4000.0, load=2.0, spd=80.0, n=10):
    for a, v in ((0x6350, ect), (0x62F8, plate), (0x6624, rpm), (0x6400, load), (0x65FC, spd)):
        m.f(a, v)
    for _ in range(n):
        m.run(0x36F76)
        m.run(0x36E86)
    return round(m.r(0x7A20), 3)


m = hot()
up = [(t / 2, hstep(m, t / 2)) for t in range(196, 214)]
down = [(t / 2, hstep(m, t / 2)) for t in range(213, 195, -1)]
edge = lambda s: [s[i] for i in range(len(s)) if i == 0 or s[i][1] != s[i - 1][1]]
report('H1', edge(up) == [(98.0, 0.0), (101.0, 0.1), (105.0, 0.2)] and edge(down) == [(106.5, 0.2), (101.5, 0.1), (99.5, 0.0)],
       f'coolant up: {edge(up)}; coming down: {edge(down)}')

need = {}
for rpm in (1200.0, 2000.0, 2400.0, 2800.0, 4000.0, 6000.0):
    p = next((k / 2 for k in range(0, 180) if hstep(hot(), 103.0, plate=k / 2, rpm=rpm, load=4.0) > 0), None)
    l = [next((k / 20 for k in range(0, 60) if hstep(hot(), 103.0, plate=85.0, rpm=rpm, load=k / 20, spd=s) > 0), None) for s in (60.0, 100.0, 180.0)]
    need[int(rpm)] = (p, l)
off = hstep(m := hot(), 103.0), hstep(m, 103.0, plate=2.0), hstep(m, 103.0, load=0.3)
report('H2', need[2800][0] <= 12.0 and off == (0.1, 0.0, 0.0), f'rpm: (least throttle opening, least load at 60, 100, 180 km/h) {need}; (on, throttle shut, load gone) = {off}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
