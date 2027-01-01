#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_sensor_test_trace.txt -- the self-test of the front oxygen sensor that swings the fuel
(Batch 14 row 59, corrections item 254).

    python3 scripts/trace/emu_front_sensor_test.py          (about 40 seconds)

  I1  code, constants and trim table identical in 20.19c, stock and 20.19e
  A1  0x069A56 with [94B1] = 1: byte [94B3] flips every 63 / 62 passes of 8 ms, a full swing every 125
  A2  with [94B1] = 0: stays 0
  B1  0x032204: AFC = centre + 0.03 while [94B3] = 0, centre - 0.03 while 1; without the test it does not follow [94B3]
  C1  0x0693EC / 0x069158: what lets the test start, one condition removed at a time
"""
import multiprocessing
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
        for a in range(0x93B0, 0x9560, 4): s.e.write(A(a), 4, 0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def g(s, a): return s.e.read(A(a), 1)
    def call(s, x, **k): s.e.steps = 0; s.e.call(x, **k)


GOOD = {0x65FC: 80., 0x6624: 2500., 0x63C4: 20., 0x6B30: 600., 0x69F0: .1, 0x69F4: .1, 0x935C: .01, 0x6898: 740., 0x6350: 90., 0x40C8: 28., 0x7D68: .05, 0x653C: 1.0, 0x9410: .02, 0x9414: .02}


def start(change=None, n=5600):
    """32 ms passes of 0x069158 until [94B1] = 1, or None."""
    m = M()
    for a, v in {**GOOD, **{k: v for k, v in (change or {}).items() if isinstance(v, float)}}.items(): m.f(a, v)
    for a in (0x7824, 0x983C): m.w(a, 0)
    m.w(0x67EC, 60000)
    for a in (0x76E0, 0x36F4, 0x36F5, 0xA56A, 0x94B9, 0x94B4, 0x94B3): m.b(a, 0)
    m.b(0x7449, 1); m.b(0xAE09, 1); m.b(0x94A2, 0); m.b(0x94A3, 0)
    for k, v in (change or {}).items():
        if k != 'dtc' and not isinstance(v, float): (m.w if k in (0x67EC, 0x983C, 0x7824) else m.b)(k, v)
    m.e.stub(0x582D2, r0=1); m.e.stub(0x582AC, r0=0)
    if 'dtc' in (change or {}): m.e.stub(0x582D2, r0=0)
    for k in range(n):
        m.b(0x94A2, 200); m.b(0x94A3, 200); m.f(0x9418, 1.0); m.call(0x69158)
        if m.g(0x94B1): return round(k * .032)
    return None


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x69158, 0x6B200), (0xC4780, 0xC47C0), (0xC4900, 0xC4960), (0xC51A0, 0xC52C0), (0xABEE4, 0xABF00), (0x32204, 0x32900))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

    def flips(on):
        m = M(); m.b(0x94B1, on); out = []
        for _ in range(600): m.call(0x69A56); out.append(m.g(0x94B3))
        ch = [i for i in range(1, 600) if out[i] != out[i - 1]]
        return [b - a for a, b in zip(ch, ch[1:])], out
    d, _ = flips(1); d0, o0 = flips(0)
    report('A1', len(d) > 5 and all(x in (62, 63) for x in d) and all(d[i] + d[i + 1] == 125 for i in range(len(d) - 1)), f'passes between flips {d[:6]}: a full swing = {(d[0] + d[1]) * 8} ms')
    report('A2', not any(o0), 'no flips without the test')

    def afc(on):
        m = M()
        for a in range(0x7480, 0x7720, 4): m.e.write(A(a), 4, 0)
        for a, v in ((0x653C, 1.), (0x77C8, 1.), (0x63C4, 20.), (0x6624, 2500.), (0x7494, 5.), (0x7714, .75), (0x7710, 1.25), (0x93E4, 1.01), (0x9418, 0.)): m.f(a, v)
        m.b(0x7448, 1); m.b(0x94B9, 0); m.b(0x94B1, on); r = []
        for sel in (1, 0, 1, 0):
            m.b(0x94B3, sel)
            for _ in range(5): m.call(0x31D1E)
            r.append(round(m.gf(0x76D4), 4))
        return r
    a, b = afc(1), afc(0)
    report('B1', a == [.98, 1.04, .98, 1.04] and not (b[0] == b[2] and b[1] == b[3]), f'centre 1.01, [94B3] = 1, 0, 1, 0: AFC factor {a} in the test, {b} without')
    P = multiprocessing.Pool(8)
    base = start()
    ch = {'speed 25 km/h': {0x65FC: 25.}, 'rpm 4100': {0x6624: 4100.}, 'air 45 g/s': {0x63C4: 45.}, 'air 8 g/s': {0x63C4: 8.}, 'coolant 65': {0x6350: 65.}, 'air pressure 550': {0x6898: 550.},
          'open loop': {0x7449: 0}, 'tank vapour [7D68] .25': {0x7D68: .25}, 'done [94B9]': {0x94B9: 1}, 'cold sensor 60 ohm': {0x40C8: 60.}, 'related code stored': {'dtc': 1}}
    q = dict(zip(ch, P.map(start, list(ch.values()))))
    P.close()
    report('C1', base == 170 and all(v is None for v in q.values()), f'all met: starts after {base} s; one missing: {q}')
