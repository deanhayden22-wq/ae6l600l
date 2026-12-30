#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_sensor_sharpness_trace.txt -- how the "slow front sensor" numbers are built
(Batch 16 row 78, corrections item 273).

    python3 scripts/trace/emu_front_sensor_sharpness.py          (under a minute)

  I1  code and limits identical in 20.19c, stock and 20.19e
  A1  sharpness [9398] against movement [93A0] for a made-up lambda signal (a step up and down every 0.5 s) seen by sensors of different lag
  B1  [93B8] and [93BC]: average time the signal stands still at its rich and at its lean turning point
"""
import math
import os
import sys
from multiprocessing import Pool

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


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x9350, 0x9540, 4): e.write(A(a), 4, 0)
    for a in (0x9360, 0x9364, 0x9368, 0x938C, 0x93A4, 0x94EC, 0x94F0, 0x94F4): e.write(A(a), 4, T.f2b(1.0))
    e.write(A(0x94AA), 1, 1); e.stub(0x582AC, r0=0)
    return e


def feed(e, lam):
    e.write(A(0x653C), 4, T.f2b(lam)); e.write(A(0x654C), 4, T.f2b(lam))


def sharp(tau):
    e = mk(); y = 1.0; amp = 0.03
    for n in range(3750):                                         # 30 s
        x = 1 + (amp if (n // 62) % 2 else -amp); y += (x - y) * (1 - math.exp(-8.0 / tau))
        feed(e, y)
        for f in (0x680C0, 0x6867A): e.steps = 0; e.call(f)
    return tau, round(T.b2f(e.read(A(0x9398), 4)), 2), round(T.b2f(e.read(A(0x93A0), 4)), 2)


def runs(_):
    """up in 40 calls, stand 30 at the lean end, down in 40, stand 12 at the rich end"""
    e = mk()
    for n in range(1300):
        k = n % 122
        z = k / 40 if k < 40 else 1.0 if k < 70 else (110 - k) / 40 if k < 110 else 0.0
        feed(e, 0.97 + 0.06 * z)
        for f in (0x68844, 0x688A6, 0x68972): e.steps = 0; e.call(f)
    return [round(T.b2f(e.read(A(a), 4)), 1) for a in (0x93B8, 0x93BC, 0x93B0, 0x93B4)]


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x68096, 0x680C0), (0x680C0, 0x6819E), (0x6847E, 0x687F8), (0x68844, 0x68E7C), (0x68E7E, 0x6912C), (0xC48F2, 0xC4910), (0xC5150, 0xC51A8), (0x97590, 0x976BC))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    with Pool(8) as P:
        s = P.map(sharp, (20, 60, 120, 200, 300, 500)); b = P.map(runs, [0])[0]
    print('      lag ms, sharpness, movement:', s)
    r = [x[1] / x[2] for x in s]
    report('A1', all(p > q for p, q in zip(r, r[1:])) and r[-1] > 1, f'sharpness / movement by lag in ms {dict((x[0], round(q, 2)) for x, q in zip(s, r))}; the code needs less than 1')
    report('B1', abs(b[0] - 12 * 8) <= 16 and abs(b[1] - 30 * 8) <= 16 and b[2] == 0 and abs(b[3] - (b[1] - b[0])) < .2, f'time standing at the rich turn, at the lean turn (true 96 and 240 ms): {b[:2]}; differences {b[2:]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
