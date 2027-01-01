#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/sensor_check_leftovers_trace.txt -- four trouble-code checks
(Batch 18 row 93, corrections item 288).

    python3 scripts/trace/emu_sensor_check_leftovers.py          (a few seconds)

  I1  code and limits identical in 20.19c, stock and 20.19e; enable bytes
  A1  0x06C2A8 P0134: front sensor resistance over 500 ohm with the heater value at 70 or more
  B1  0x06CAFE P2257: [97F5] = 2 or 3 for 21 passes with bit 4 of port 0xFFFFF754 clear
  C1  0x06F6E2 P1449: pressure jump against the older sample, at three speeds
  D1  0x06FA10: pressure 49 or more away from the reference
  E1  RAM written by the four functions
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


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
B = lambda e, a, v: e.write(A(a), 1, v)
WR = set()


def mk(lo, hi):
    e = T.machine(C); e.codes = []
    for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    e.stub(0x9ED90, r0=0, fn=lambda m: m.codes.append(m.R[4] & 255)); e.stub(0x9EDEC, r0=0); e.stub(0x582D2, r0=1); e.stub(0x584C8, r0=1); return e


def runs(e, f, n):
    w = e.write
    def lw(a, s, v):
        if a >= 0xFFFF0000 and a < 0xFFFFB000: WR.add(a & 0xFFFF)
        return w(a, s, v)
    e.write = lw
    for k in range(1, n + 1):
        e.steps = 0; e.call(f)
        if e.codes: e.write = w; return k, e.codes[0]
    e.write = w; return None


def p0134(ohm, heat, use=1):
    e = mk(0x9560, 0x9584); F(e, 0x40C8, ohm); F(e, 0x5C14, heat); B(e, 0x5C44, use); return runs(e, 0x6C2A8, 600)


def p2257(v, port=0):
    e = mk(0x95A8, 0x95AC); rd = e.read; e.read = lambda a, n: port if (a & 0xFFFFFFFF) == 0xFFFFF754 else rd(a, n)
    B(e, 0x97F5, v); return runs(e, 0x6CAFE, 60)


def p1449(jump, kmh):
    e = mk(0x96B0, 0x96EC); e.write(A(0x24F4), 4, 0x00FF00FF); F(e, 0x7E68, 700. + jump); F(e, 0x96B4, 700.); F(e, 0x65FC, kmh); B(e, 0x96B9, 1); return runs(e, 0x6F6E2, 10)


def p0451(d):
    e = mk(0x96F0, 0x9704); F(e, 0x7E64, 700. + d); F(e, 0x96F0, 700.); B(e, 0x96F4, 1)
    for a in range(0xAD50, 0xAE08, 4): e.write(A(a), 4, 0)
    runs(e, 0x6FA10, 20); return e.read(A(0x96F5), 1), e.read(A(0x96F6), 1)


if __name__ == '__main__':
    spans = ((0x6C2A8, 0x6C3B4), (0x6CAFE, 0x6CC48), (0x6F6E2, 0x6F844), (0x6FA10, 0x6FC04), (0xC529C, 0xC52A4), (0xC493A, 0xC493E), (0xC5778, 0xC577C), (0xC4AFA, 0xC4AFC), (0xC47C9, 0xC47CB), (0xD8A5B, 0xD8A5C))
    en = {n: [x[0x9A770 + i] for i in (61, 191, 154, 156)] for n, x in (('20.19c', C), ('stock', T.STOCK), ('20.19e', T.REV_E))}
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), f'code and limits identical; enable bytes for P0134, P2257, P1449, P0451: {en}')
    q = {k: p0134(*k) for k in ((600., 80.), (499., 80.), (600., 69.), (600., 80., 0))}
    report('A1', q[(600., 80.)] and q[(600., 80.)][1] == 61 and sum(v is not None for v in q.values()) == 1, f'(ohm, heater value, usable) -> (pass, index): {q}')
    q = {v: p2257(v) for v in (0, 1, 2, 3)}; q['2, port bit set'] = p2257(2, 0x10)
    report('B1', q[2] == q[3] == (21, 191) and q[0] is None and q[1] is None and q['2, port bit set'] is None, f'[97F5] -> (pass, index): {q}')
    q = {(j, v): p1449(j, v) for v in (0., 60., 300.) for j in (5., 7., 12.)}
    report('C1', q[(7., 0.)] == q[(12., 60.)] == q[(12., 300.)] == (2, 154) and q[(7., 60.)] is None and q[(5., 0.)] is None, f'(jump, km/h) -> (pass, index): {q}')
    q = {d: p0451(d) for d in (-60., -48., 0., 48., 50.)}
    report('D1', q[50.] == q[-60.] == (1, 0) and q[0.] == q[48.] == q[-48.] == (0, 1), f'difference -> (bad, good): {q}')
    w = sorted(f'{a:04X}' for a in WR if not 0xBE00 <= a)
    report('E1', all(0x9560 <= int(a, 16) < 0x9704 or a.startswith('24F') for a in w), f'RAM written: {w}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
