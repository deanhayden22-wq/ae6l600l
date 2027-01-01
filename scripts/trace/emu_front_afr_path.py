#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_afr_path_trace.txt -- how fast and how far the logged front AFR follows the sensor, and the
secondary-air pressure group that row 44 was named for (Batch 12 row 44, corrections item 239).

    python3 scripts/trace/emu_front_afr_path.py          (under a minute)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  S1  sensor volts -> current [40E0] -> AFR, and the two ends of the scale
  S2  the step limit: largest change per pass
  S3  the lag factor by airflow and load
  S4  time for a real AFR step to show, light load and boost
  Z1  the kept zero [2050]: limits and the error a wrong zero gives
  P1  the pressure group: [2200] and [2208] with the engine stopped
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
    def __init__(s, zero=2.2, maf=60., load=2.):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for a in range(0x40C0, 0x4110, 4): s.e.write(A(a), 4, 0)
        s.b(0x4101, 1); s.rec(0x2050, zero); s.f(0x63CC, maf); s.f(0x63F8, load); s.f(0x6898, 760.)
        s.call(0x58944)

    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def call(s, x, **k): s.e.steps = 0; s.e.call(x, **k)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))

    def volts(s, v, n=1):
        s.e.write(A(0x403C), 2, max(0, min(65535, round(v / 7.629394531e-05))))
        for _ in range(n): s.call(0x5376, regs={4: 0})
        return s.gf(0x40E0)

    def afr(s): s.call(0x58902); return s.gf(0x8DE4) * 14.7


V = lambda ma: 2.2 + ma * 1.38
if __name__ == '__main__':
    R = [T.REAL, T.STOCK, T.REV_E]
    spans = ((0x4C68, 0x5760), (0x588F0, 0x58A60), (0xC0030, 0xC0080), (0x21F34, 0x225AC), (0xC31BC, 0xC31E4), (0xC3460, 0xC3474))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    s1 = {}
    for ma in (-1.6, -1.3, -.87, 0., .74, 1.): m = M(); m.volts(V(ma)); s1[ma] = (round(m.gf(0x40E0), 2), round(m.afr(), 2))
    report('S1', s1[-1.6][1] == s1[-1.3][1] == 11.15 and s1[1.][1] == 20.28 and s1[0.][1] == 14.7, f'true mA -> ([40E0], AFR) {s1}')
    m = M(); m.volts(V(0.)); m.volts(V(-1.)); d1 = -m.gf(0x40D4) + 2.2
    report('S2', abs(d1 - .004883) < 2e-4, f'one pass after a full step the voltage moved {d1:.5f} V = {d1 / 1.38:.5f} mA')
    k = {(q, l): round(M(maf=q, load=l).gf(0x40E4), 2) for q in (10., 20., 26., 32., 44.) for l in (.3, .6, .75, .975, 1.2)}
    report('S3', min(k.values()) < .06 and max(k.values()) > .89, f'(g/s, load) -> share of the new value per pass {k}')

    def steps(a, b, q, l, frac=.9):
        m = M(maf=q, load=l); m.volts(V(a), 1); x0 = m.afr(); m2 = M(maf=q, load=l); m2.volts(V(b)); x1 = m2.afr(); n = 0
        while abs(m.afr() - x0) < frac * abs(x1 - x0) and n < 2000: m.volts(V(b)); n += 1
        return n
    s4 = {f'{n} at {q:.0f} g/s load {l}': steps(a, b, q, l) for n, a, b in (('14.7 to 11.2', 0., -1.28), ('14.7 to 15.2', 0., .1), ('11.2 to 12.2', -1.28, -.87)) for q, l in ((12., .4), (150., 2.5))}
    report('S4', all(v < 2000 for v in s4.values()), f'passes to 90 % {s4}')
    z = {}
    for v in (2.174, 2.2, 2.226):
        m = M(zero=v); m.volts(V(-.87)); y = m.afr(); m = M(zero=v); m.volts(V(0.)); z[v] = (round(m.afr(), 2), round(y, 2))
    report('Z1', z[2.2][0] == 14.7 and abs(z[2.174][0] - 14.7) < .15, f'kept zero -> AFR shown for a true 14.7 and 12.17: {z}')
    m = M(); m.e.stub(0x299F0, r0=0); m.e.stub(0x2F8EA, r0=0); m.e.stub(0x317C, r0=0); m.e.stub(0x3190, r0=0)
    m.b(0x8E46, 0); m.e.write(A(0x2F80), 2, 60000); m.f(0x4108, 740.); m.f(0x6624, 0.); m.rec(0x2200, 760.); m.rec(0x2208, 760.)
    for a in range(0x6558, 0x659C, 4): m.e.write(A(a), 4, 0)
    for _ in range(600): m.call(0x21FE0)
    report('P1', abs(m.gf(0x2200) - 740) < 2, f'engine stopped, secondary-air pressure sensor at 740 mmHg -> [2200] {m.gf(0x2200):.1f}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
