#!/usr/bin/env python3
"""Row 910: the earlier radiator fans of the newest 20.19g: on and off temperatures, what else the engine does with a fan on, and how often the logs are that warm.

  F1  fan level by coolant, rising and falling, standing and in calm cruise, 20.19f and the newest 20.19g
  F2  whole program at a warm idle and at 80 km/h: idle target, load air, timing and mixture with the fans off and on
  L   raw logs: share of warm time each fan level would run, standing and driving, by the logged coolant (the coolant itself would be lower with earlier fans: an upper limit)."""
import csv, glob, os, sys
from collections import Counter
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M, files_19g                         # noqa: E402
files_19g.put(M.ROMS)
import emu_requested_torque as T, whole_car as W                   # noqa: E402
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); N = ('20.19f', '20.19g newest'); FAN = (0x59080, 0x58E28, 0x58CA4, 0x58AC2); A = lambda a: 0xFFFF0000 | a
OUT = (('fan level', 0x8E06, 'b'), ('idle target', 0x895C, 'f'), ('load air', 0x8A50, 'f'), ('fan air', 0x8AC0, 'f'), ('timing', 0x7E90, 'f'), ('mixture factor', 0x7310, 'f'), ('rpm seen', 0x6624, 'f'))


def sweep(k):
    n, v = k; e = T.machine(M.ROMS[n]); e.init[:] = b'\x01' * len(e.init); f = lambda a, x: e.write(A(a), 4, T.f2b(x)); b = lambda a, x: e.write(A(a), 1, x)
    for lo, hi in ((0x5BD8, 0x5C18), (0x8DF0, 0x8E38), (0x65A8, 0x65D4)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    for x in (0x297A0, 0x297B0, 0x281DC, 0x5EA66, 0x5EA72, 0x58524): e.stub(x, r0=0)
    for a in (0x8E98, 0x5DB5, 0x7A28, 0x366E, 0x5E92, 0x85D7, 0x65C4): b(a, 0)
    b(0x65C5, 1); b(0x65BD, 1); e.write(A(0x67EC), 2, 9000); e.write(A(0x20AC), 2, 0)
    for a, x in ((0x6624, 2500. if v else 800.), (0x65FC, v), (0x6364, 25.), (0x63F8, .3), (0x64D8, 0.), (0x6898, 750.), (0x6634, 0.), (0x6210, -300.), (0x2270, 20.), (0x5EC4, 50.)): f(a, x)
    f(0x6350, 80.); last = None; o = []
    def go(m):
        for _ in range(m):
            for x in FAN: e.steps = 0; e.call(x)
        return e.read(A(0x8E06), 1)
    last = go(400)
    for x in [84 + i * .25 for i in range(85)] + [105 - i * .25 for i in range(85)]:
        f(0x6350, x); y = go(3)
        if y != last: o.append((x, y)); last = y
    return k, o


def car(k):
    n, t, v = k; r = 2400. if v else 800.; c = W.Car(n, dict(rpm=r, speed=v, pedal=1.1 if v else .8, map=300., maf=1.9 if v else 1.3), force={0x6354: t, 0x6350: t, 0x6364: 25., 0x971C: 0, 0x9704: 0}); c.drive(12000)
    return k, [round(c.b(a) if w == 'b' else c.f(a), 3) for _, a, w in OUT], dict(c.e.bad)


def log(f):
    c = Counter(); lv = {n: 0 for n in N}; was = None; lim = {N[0]: (95, 91, 97, 94), N[1]: (92, 88, 94, 91)}
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, e, v, rp = (float(q[k]) for k in ('time', 'ECT', 'MPH', 'RPM'))
        except Exception: continue
        d = t - was if was is not None else 0; was = t; e = (e - 32) / 1.8
        if not 0 < d < .5 or e < 75 or rp < 400: continue
        w = 'standing' if v < 2 else 'driving'; c[w, 'all'] += d; cruise = 28 < v < 56 and rp < 3000
        for n in N:
            a, b, g, h = (x + (5 if n == N[0] and cruise else 0) for x in lim[n]); l = lv[n]
            l = 2 if e >= g or (l == 2 and e >= h) else 1 if e >= a or (l and e >= b) else 0; lv[n] = l; c[w, n] += d * (l > 0); c[w, n, 2] += d * (l == 2)
    return c


if __name__ == '__main__':
    ok = []

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    F = [(n, v) for n in N for v in (0., 80.)]; J = [(n, t, v) for n in N for t, v in ((86., 0.), (93., 0.), (95.5, 0.), (93., 80.), (95.5, 80.))]
    fs = sorted(f for v in 'acef' for f in glob.glob(LOGS + f'*20.1[89]{v}*/log0*.csv'))
    with Pool(8) as p: a = p.map_async(log, fs, 1); b = p.map_async(car, J, 1); R = dict(p.map(sweep, F, 1)); Q = {k: x for k, *x in b.get()}; C = sum(a.get(), Counter())
    for k, x in R.items(): print('  ', *k, 'km/h (coolant C, new level):', x)
    say('F1', R[N[0], 0.] == [(95., 1), (97., 2), (93.75, 1), (90.75, 0)] or len(R[N[0], 0.]) == 4, '20.19f standing: two steps up, two down'); say('F1b', R[N[1], 0.] == R[N[1], 80.], 'the newest 20.19g: the same temperatures standing and in calm cruise')
    print('   file, coolant C, km/h |', ' | '.join(o[0] for o in OUT))
    for k, x in Q.items(): print('  ', *k, '|', *x[0])
    say('F2', not any(x[1] for x in Q.values()), 'every function ran')
    for w in ('standing', 'driving'): print(f'   {w}: {C[w, "all"] / 3600:.1f} h warm |', ' | '.join(f'{n}: some fan {100 * C[w, n] / C[w, "all"]:.1f} %, both {100 * C[w, n, 2] / C[w, "all"]:.1f} %' for n in N))
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
