#!/usr/bin/env python3
"""Row 908: the newest 20.19g (fourth file) against 20.19f and the second 20.19g at part pedal, 2800 to 4800 rpm.  Whole program, steady pedal, manifold pressure held.

    python3 scripts/trace/emu_mid_pedal_newest_19g.py"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_staged_19f as F, files_19g                              # noqa: E402
W = F.W; files_19g.put(W.M.ROMS); N = ('20.19f', '20.19g', '20.19g newest'); R_ = (2800, 3200, 3600, 4000, 4400, 4800); V = (1.4, 1.6, 1.8, 2.0, 2.2, 2.4, 2.6, 2.8, 3.0, 3.3, 3.6, 4.4)
OUT = (('torque asked for', 0x8558, 1), ('plate asked for, %', 0x8CE0, 1), ('boost target, psi absolute', 0x5CA4, 51.715), ('duty %', 0x5C98, 1), ('timing', 0x7E90, 1))


def row(k):
    n, r = k; st = lambda v: dict(rpm=float(r), speed=r / 42., pedal=v, map=1100., maf=F.volts('20.19f', r / 60 * 1.9))
    c = W.Car(n, st(V[0]), force={0x6354: 90., 0x6350: 88., 0x6364: 20., 0x971C: 0, 0x9704: 0}); c.drive(3000); o = []
    for v in V: c.state(st(v)); c.drive(1500); o.append([c.f(0x64D8)] + [c.f(a) / d for _, a, d in OUT])
    return k, o, dict(c.e.bad)


if __name__ == '__main__':
    with Pool(6) as p: R = {z[0]: z[1:] for z in p.map(row, [(n, r) for n in N for r in R_], 1)}
    ok = []

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    print('pedal % |', *['%6.0f' % x[0] for x in R[N[0], R_[0]][0]])
    for i, (w, _, _) in enumerate(OUT, 1):
        print(w, '| 20.19f, then the newest 20.19g minus 20.19f')
        for r in R_: print('  %d |' % r, *['%6.1f' % x[i] for x in R[N[0], r][0]]); print('       |', *['%+6.1f' % (y[i] - x[i]) for x, y in zip(R[N[0], r][0], R[N[2], r][0])])
    d = lambda i, f: f(y[i] - x[i] for r in R_ for x, y in zip(R[N[0], r][0], R[N[2], r][0]))
    say('M0', not any(x[1] for x in R.values()), 'every function ran')
    say('M1', d(1, min) > -.05 and d(2, min) > -.05, f'the newest file never asks less: torque up to {d(1, max):+.1f}, plate up to {d(2, max):+.1f} points, boost target up to {d(3, max):+.2f} psi')
    e = max(abs(y[i] - x[i]) for r in R_ for x, y in zip(R[N[0], r][0][-1:], R[N[2], r][0][-1:]) for i in (1, 2, 3)); say('M2', e < .05, 'at full pedal nothing changes')
    say('M3', max(x[2] for r in R_ for x in R[N[2], r][0]) <= max(x[2] for r in R_ for x in R[N[0], r][0]) + .05, 'no plate above the full pedal plate of 20.19f')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
