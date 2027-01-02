#!/usr/bin/env python3
"""Plan row 1723: the front-page limits that item 1135 left out, just under and just over, in the whole program.

  R1  after a rev cut, rpm back under the resume limit: fuel returns under 1260 mmHg absolute, not over (the editor shows it as 9.67 psi boost, which holds at 760 mmHg outside)      R2  the same after the launch limiter
  S1  cold-start retard [7FBC]: start at 69 C, at 71 C      (tip-in 0.85: one step of the number under and at it, section C of emu_tipin_enrichment.py, item 121)"""
import os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as WC, emu_idle_whole_program as I
PSI = 51.715


def cut(j):
    """cut first at 15 psi, then rpm under the resume limit and manifold pressure at `mm` mmHg absolute: cut byte [7CB9] before and 1.5 s after"""
    what, mm = j; v = 0. if what == 'launch' else 100.; top, low = (4100., 3900.) if what == 'launch' else (6750., 6600.); w = {0x6354: 90.}; w.update({0x65FC: 0., 0x6600: 0.} if what == 'launch' else {})
    s = lambda r, p: dict(rpm=r, pedal=3.3, map=760 + p * PSI, maf=3.3, speed=v); c = WC.Car('20.19f', s(top, 15.), force=w); c.drive(1500); a = c.b(0x7D80) & 15; atm = c.f(0x689C)
    c.state({**s(low, 9.), 'map': mm}); c.drive(1500); return j, a, c.b(0x7D80) & 15, (round(c.f(0x620C)), round((c.f(0x620C) - atm) / PSI, 2), round(atm))


def cold(t):
    c = I.Idle('20.19f', 900., start=t); m = [0.]; c.run(14000, lambda cc, x: m.__setitem__(0, max(m[0], cc.f(0x7FBC)))); return t, round(m[0], 2)


def job(j): return cut(j) if isinstance(j, tuple) else cold(j)


if __name__ == '__main__':
    with get_context('fork').Pool(8) as p: R = p.map(job, [('rev', 1245.), ('rev', 1275.), ('launch', 1245.), ('launch', 1275.), 68., 69.5, 70.5, 72.], 1)
    ok = []
    for n, k, w in (('R1', 0, 'rev limit'), ('R2', 2, 'launch limiter')):
        a, b = R[k], R[k + 1]; ok.append(a[1] and b[1] and not a[2] and bool(b[2])); print(n, 'PASS' if ok[-1] else 'FAIL', f'{w}: injectors off before {a[1]:04b} / {b[1]:04b}; after rpm is back: {a[2]:04b} at {a[3]}, {b[2]:04b} at {b[3]} (mmHg absolute, psi over the outside pressure, outside pressure)')
    C = R[4:]; ok.append(C[0][1] > 5 and C[1][1] > 5 and C[2][1] < .1 and C[3][1] < .1); print('S1', 'PASS' if ok[-1] else 'FAIL', 'most degrees taken off within 14 s, by coolant at the start:', C); print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
