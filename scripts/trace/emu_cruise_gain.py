#!/usr/bin/env python3
"""Emulation checks for the cruise control sums (item 332): 0x018DC0, 0x01912E and 0x0193F0 run in ROM order every 8 ms with the
speed held at a fixed distance from the set speed.  An open-loop test: a real car would speed up and end the error."""
import os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
F = T.f2b


def run(a):
    err, kmh, rpm, gear, secs, unit, decoy = a
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C):
        e.stub(s, r0=0)
    g = lambda x: T.b2f(e.read(A(x), 4))
    for x, v in {0x6624: rpm, 0x620C: 500., 0x6898: 760., 0x65FC: decoy or kmh, 0x5FA0: kmh, 0x5FA4: kmh, 0x5FA8: kmh}.items():
        e.write(A(x), 4, F(v))
    for x, v in {0x5FC0: gear, 0x65C5: 1, 0x5F96: 1, 0x5F00: unit, 0x5F03: unit, 0x5DB5: 1}.items():
        e.write(A(x), 1, v)
    for x in (0x61B0, 0x20CC, 0x20C4):
        e.write(A(x), 4, F(kmh * (1.06 if unit else 1.) + err))
    out = []
    n = int(round(secs / .008))
    marks = {300 + int(round(t / .008)) - 1 for t in (.5, 1, 3, 8)}
    for i in range(300 + n):
        e.write(A(0x6155), 1, 1 if i >= 300 else 0)
        for f in (0x18DC0, 0x1912E, 0x193F0):
            call(e, f)
        if i in marks:
            out.append((round(g(0x6088), 1), round(g(0x60AC), 0)))
    return out, round(g(0x5FFC), 1), g(0x60A8)


def main():
    ok = True

    def report(k, good, text):
        nonlocal ok
        ok &= bool(good)
        print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')

    same = all(b[0x18DC0:0x1BB00] == C[0x18DC0:0x1BB00] and b[0xC21A0:0xC2A00] == C[0xC21A0:0xC2A00] and b[0xAAAC0:0xAADF0] == C[0xAAAC0:0xAADF0] for b in BINS.values())
    report('I1', same, 'cruise control code, constants and table records are the same in every bin compared')
    f = lambda a: __import__('struct').unpack('>6f', C[a:a + 24])
    report('G1', f(0xC267C) == (1.,) * 6 and f(0xC26AC) == (1.,) * 6 and C[0xC21AE] == 2, f'per-gear factors {f(0xC267C)} and {f(0xC26AC)}; mode byte 0x0C21AE = {C[0xC21AE]}')
    J = [(e, 100., 2600., 5, 8, 0, 0) for e in (0., 1., 3., 8., -1., -3.)] + [(3., 100., 2600., g, 3, 0, 0) for g in (2, 3, 4, 6)] + [(3., 100., 2600., 5, 1, 1, 0), (3., 100., 2600., 5, 3, 0, 40.)]
    with ProcessPoolExecutor(6) as p:
        R = list(p.map(run, J))
    for j, (o, v, _) in zip(J, R):
        print(f'      error {j[0]:+.0f} km/h, gear {j[3]}, unit {j[5]}: (power, torque) at 0.5 / 1 / 3 / 8 s = {o}')
    report('P1', all(x == (0., 0.) for x in R[0][0] + R[4][0] + R[5][0]), 'at or above the set speed nothing is asked for')
    report('P2', 20 <= R[1][0][0][1] <= 24 and 60 <= R[1][0][3][1] <= 72, '1 km/h slow: about 22 torque after 0.5 s, about 68 after 8 s')
    report('P3', 210 <= R[2][0][2][1] <= 235 and R[2][0][3][1] == 350, '3 km/h slow: about 224 after 3 s, the ceiling of 350 before 8 s')
    report('P4', R[3][0][2][1] == 350, '8 km/h slow: the ceiling of 350 within 3 s')
    report('G2', all(abs(R[i][0][2][0] - R[2][0][2][0]) < 5 for i in (6, 7, 8, 9)), f'power after 3 s in gears 2, 3, 4, 6: {[R[i][0][2][0] for i in (6, 7, 8, 9)]}, gear 5: {R[2][0][2][0]}')
    report('V1', R[10][1] == 106.0 and R[2][1] == 100.0 and R[11][0] == R[2][0][:3], 'the speed used is [5FA0], times 1.06 with [5F00] = 1; the logged speed [65FC] is not read')
    report('D1', all(r[2] == 0. for r in R), '0x019F12 output [60A8] stays 0 in this mode')
    print('ALL PASS' if ok else 'SOME FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
