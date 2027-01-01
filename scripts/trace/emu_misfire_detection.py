#!/usr/bin/env python3
"""Emulation checks for the misfire detector itself (item 331): the whole per-window chain 0x0758DE is run on an
invented crank speed trace, so the numbers are the ROM's answer to that trace, not a claim about this engine."""
import os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
F = T.f2b
CNT = (0x9FD1, 0x9FD2, 0x9FD3, 0x9FD4)


def new(rpm, load, mapp, kmh, neutral):
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4, 0xBA84, 0xBAC0):
        e.stub(s, r0=0)
    for f in (0x9ED90, 0x9EDEC, 0x9EE48):
        e.stub(f, fn=lambda m: 0)
    for a in range(0x25CC, 0x2AAC, 2):
        e.write(A(a), 2, 0x8000)
    for a, v in {0x6350: 90., 0x6354: 90., 0x63F8: load, 0x620C: mapp, 0x65FC: kmh, 0x6624: rpm, 0x4130: 14., 0x7E90: 20., 0x7E94: 20.,
                 0x7E98: 20., 0x7E9C: 20., 0x7F0C: 20., 0x61FC: mapp}.items():
        e.write(A(a), 4, F(v))
    e.write(A(0x65B1), 1, 1); e.write(A(0x65C5), 1, 1); e.write(A(0x65C0), 1, neutral)
    call(e, 0x76164); call(e, 0x77B8E)

    def allow(m):                                    # items 322, 323 covered when counting is allowed; here it is forced on
        m.write(A(0xA176), 1, m.read(A(0xA176), 1) | 1); m.write(A(0xA189), 1, 1); m.write(A(0xA18A), 1, 1)
    e.stub(0x778E4, fn=allow); e.stub(0x77774, fn=lambda m: 0); e.stub(0x77868, fn=lambda m: 0)
    return e


def drive(a):
    rpm, load, mapp, kmh, neutral, dip, at, n, rec, slope = a
    e = new(rpm, load, mapp, kmh, neutral); h = [rpm] * 6; dv = 0.
    for i in range(n):
        dv *= rec
        if i in at:
            dv -= dip
        h = [rpm + slope * i + dv] + h[:5]
        for k, x in enumerate(h):
            e.write(A(0x4330 + 4 * k), 4, F(x))
        e.write(A(0x4330 + 60), 1, i % 4); e.write(A(0x4330 + 61), 1, 0)
        call(e, 0x758DE)
    return [e.read(A(x), 1) for x in CNT], e.read(A(0x9FC9), 1)


def thr(a):
    rpm, load, b0 = a
    e = new(rpm, load, 400., 60., 0)
    e.write(A(0xA198), 4, F(rpm)); e.write(A(0xA174), 1, b0)
    for f in (0x77A82, 0x77ADE, 0x77BBA):
        call(e, f)
    for _ in range(3):
        e.call(0x77BC4, regs={4: 0x97DFC, 5: 1})
    call(e, 0x78142)
    g = lambda x: T.b2f(e.read(A(x), 4))
    return g(0x9A34), g(0x9A04), g(0x99CC), g(0x9A1C)


STEPS = (5, 7.5, 10, 12.5, 15, 17.5, 20, 25, 30, 35, 40, 50, 60, 80, 100)


def smallest(p):
    for d in STEPS:
        c, r = drive((*p, d, (12,), 20, .5, 0.))
        if sum(c):
            return d
    return None


POINTS = {(750., .25, 250., 0., 1): 25, (1500., .3, 300., 60., 0): 17.5, (2000., .3, 300., 60., 0): 15, (2000., .75, 600., 60., 0): 30, (3000., .4, 400., 60., 0): 12.5,
          (3000., 1.5, 1100., 60., 0): 60, (4000., 2., 1500., 60., 0): 50, (6500., 2.2, 1700., 60., 0): 35}


def main():
    ok = True

    def report(k, good, text):
        nonlocal ok
        ok &= bool(good)
        print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')

    same = all(b[0x75800:0x79500] == C[0x75800:0x79500] and b[0xAB100:0xAC180] == C[0xAB100:0xAC180] and b[0xC4750:0xC4778] == C[0xC4750:0xC4778]
               and b[0xC4F40:0xC5034] == C[0xC4F40:0xC5034] for b in BINS.values())
    report('I1', same, 'detector code, its table records and its single constants are the same in every bin compared')
    with ProcessPoolExecutor(6) as p:
        got = list(p.map(smallest, POINTS))
        report('D1', got == list(POINTS.values()), 'smallest single dip counted, by (rpm, load): ' + ', '.join(f'{int(k[0])}/{k[1]}: {g}' for k, g in zip(POINTS, got)))
        P = (2000., .5, 400., 60., 0)
        one = list(p.map(drive, [(*P, 40., tuple(range(12 + i, 52, 4)), 56, .5, 0.) for i in range(4)]))
        report('D2', all(sum(1 for x in c if x) == 1 and 9 <= sum(c) <= 10 for c, _ in one) and len({c.index(max(c)) for c, _ in one}) == 4,
               f'one cylinder failing every cycle for 10 cycles, counts per cylinder: {[c for c, _ in one]}')
        sl = list(p.map(drive, [(*P, 0., (), 40, .5, s) for s in (0., -5., -10., -15., 10.)]))
        report('D3', all(sum(c) == 0 and r == 0 for c, r in sl), 'smooth speed change of 0, -5, -10, -15, +10 rpm per window: nothing counted')
        t = list(p.map(thr, [(r, l, b) for b in (0, 1) for r in (750., 1500., 2500., 3000.) for l in (.25, .75, 1.5)]))
        t = [x for x in t if x[1] < 1000.]            # one point (750 rpm, load 1.5) has a limit of 2585 rpm: switched off in practice
        report('R1', all(.78 < x[0] / x[1] < .82 for x in t), f'"rough" limit / misfire limit = {min(x[0] / x[1] for x in t):.3f} to {max(x[0] / x[1] for x in t):.3f} in {len(t)} cases')
        rg = list(p.map(drive, [(750., .25, 250., 0., 1, d, (12,), 20, .5, 0.) for d in (20., 25.)] + [(4000., 2., 1500., 60., 0, d, (12,), 20, .5, 0.) for d in (30., 40., 50.)]))
        report('R2', [(sum(c), r) for c, r in rg[2:]] == [(0, 0), (0, 1), (1, 0)], f'4000 rpm, load 2.0, dips 30 / 40 / 50 rpm, (counted, rough): {[(sum(c), r) for c, r in rg[2:]]}')
    print('ALL PASS' if ok else 'SOME FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
