#!/usr/bin/env python3
"""Emulation checks for the crank window speed 0x00BB6C / 0x00BC8C that feeds the misfire monitor (item 335)."""
import math, os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
WHEEL = list(range(0, 13)) + list(range(15, 31)) + [33]
F = lambda e, a: T.b2f(e.read(A(a), 4))


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def run(speed, cycles=3, width=None, sync=1, drop=None, shown=None):
    """speed(deg) -> rpm; returns [(deg, channel, value)] at every finished window"""
    e = T.machine(C); out = []; clock = 0.; t = 0.; now = [0]
    for s in (0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(s, r0=0)
    e.stub(0xFDB4, fn=lambda m: out.append((now[0], (m.R[4] & 0xFF) - 25)))
    e.call(0xBADC)
    for ch in (0, 1):
        e.steps = 0; e.call(0xBA84, regs={4: C[0xC4753 + ch], 5: width or C[0xC4755 + ch], 6: ch})
    e.write(A(0x4166), 1, sync); vals = []; last = 0
    for c in range(cycles):
        for turn in (0, 1):
            for slot in WHEEL:
                deg = 720 * c + 360 * turn + 10 * slot
                while last < deg:
                    t += 1 / 6 / speed(last + .5) * 4e6; last += 1
                if drop == deg: continue
                now[0] = deg; n = len(out)
                e.mmio(0xFFFFF434, int(t) & 0xFFFFFFFF); e.write(A(0x4165), 1, slot); e.write(A(0x4167), 1, 12 * turn + slot // 3)
                e.write(A(0x4150), 4, T.f2b(float(shown or speed(deg)))); e.steps = 0; e.call(0xBB6C)
                for d, ch in out[n:]: vals.append((d, ch, F(e, 0x4330 + 0x40 * ch)))
    return vals, e


def main():
    same = all(b[0xBA08:0xC33E] == C[0xBA08:0xC33E] and b[0xC4753:0xC4757] == C[0xC4753:0xC4757] and b[0xC4F88:0xC4F90] == C[0xC4F88:0xC4F90] and b[0xC4896:0xC4898] == C[0xC4896:0xC4898] for b in BINS.values())
    report('I1', same, 'code, window start and length and the 8000 rpm limits are the same in every bin compared')
    v = {n: run(lambda d: n)[0] for n in (750., 3000., 6700.)}
    report('U1', all(abs(x - n) < n * .001 for n, l in v.items() for _, _, x in l) and len(v[3000.]) >= 10, f'steady speed: value for 750 / 3000 / 6700 rpm = {[round(l[-1][2], 1) for l in v.values()]}: the unit is rpm')
    q = [d % 720 for d, _, _ in v[3000.]][:4]
    report('P1', sorted(q) == [110, 290, 470, 650], f'a window ends at {q} crank degrees, four per two turns; it started 270 degrees earlier')
    r = {}
    for wid in (18, 27):
        l, _ = run(lambda d: 3000. - (100. if 740 <= d < 920 else 0.), width=wid); r[wid] = [(d, round(x - 3000, 1)) for d, _, x in l if x < 2999]
    report('D1', len(r[27]) == 2 and -68 < min(x for _, x in r[27]) < -66, f'100 rpm dip for exactly one half turn: change of each window (end degree, rpm): 270 degree window {r[27]}')
    h, e = run(lambda d: 3000. + 10 * (d // 180), cycles=4); k = [round(F(e, 0x4330 + 4 * i), 0) for i in range(8)]
    report('H1', all(a > b for a, b in zip(k, k[1:])), f'[4330].. keeps the last 8 windows, newest first, while the speed rises: {k}')
    n = run(lambda d: 3000., sync=0)[0]
    report('N1', not n, 'nothing is measured until the engine position is known')
    hi, e = run(lambda d: 3000., shown=8100, cycles=6); s = e.read(A(0x43B2), 1); ch = {c for _, c, _ in hi}
    report('T1', ch == {0, 1} and s == 2, f'the second set of windows takes over only above 8000 rpm (speed cell set to 8100: state {s}), which the rev limit prevents')
    m = run(lambda d: 3000., drop=740)[0]
    bad = [(d, round(x)) for d, _, x in m if abs(x - 3000) > 3]
    report('M1', len(bad) == 1 and bad[0][1] < 1000, f'one tooth missed at a window start: the start time of two turns earlier is used and one window reads far too low: {bad}')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
