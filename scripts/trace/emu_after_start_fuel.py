#!/usr/bin/env python3
"""Row 290: base fuel in the first two minutes after a start, by coolant at the start, split into the parts of the sum 0x02FFE0.  Idle, no pedal."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import log_replay as P
T = (-10, 0, 10, 20, 35, 50, 65, 80, 90); AT = (2, 5, 10, 15, 25, 40, 60, 90, 120)
PARTS = {'[7354]': (0x7354,), '[7374]': (0x7374,), '[7A14]': (0x7A14,), 'coolant [73A4]+[7BE4]': (0x73A4, 0x7BE4), 'load map [798C]+[7A20]': (0x798C, 0x7A20), 'rest': (0x73B4, 0x7A08, 0x7AF4, 0x7B8C, 0x7BCC, 0x7BA8)}

def row(t, ect):
    rpm = 0. if t < .2 else 220. if t < 1. else max(800., 1350. - 9 * t) if ect < 60 else 1200. if t < 3 else 800.
    f = lambda c: c * 1.8 + 32
    return {'time': t, 'RPM': rpm, 'ATM(psi)': 14.4, 'ECT': f(min(90., ect + .12 * t)), 'IAT': f(max(-10., min(35., ect))), 'MPH': 0., 'Accelerator': 0., 'Throttle': 3., 'MAF': .3 * rpm / 60, 'mrp': -9.6 if rpm > 400 else 0., 'AFC': 0., 'AFL': 0.}

def run(k):
    name, ect = k; R = P.ColdStart(name, row(0., ect), stop_ect=max(ect, 60.)); out = {}; t = 0.
    while t < max(AT):
        t = round(t + .1, 1); o = R.step(row(t, ect), ms=100)
        if t in AT: out[t] = (o['FFB'], {n: sum(R.e.f(a) for a in c) for n, c in PARTS.items()}, R.e.f(0x7310))
    return k, out, dict(R.e.bad)

if __name__ == '__main__':
    with Pool(9) as p: Q = {r[0]: r[1:] for r in p.map(run, [(n, e) for n in ('20.19e', 'stock') for e in T], 1)}
    for n in ('20.19e', 'stock'):
        print(f'{n}: base fuel (AFR) at s after the first turn of the starter\n   start C  ' + ''.join(f'{a:7}' for a in AT))
        for e in T: print(f'   {e:7}  ' + ''.join(f'{Q[n, e][0][a][0]:7.2f}' for a in AT))
    print('20.19e, the parts (added to 1.0)')
    for e in T:
        for a in (2, 5, 15, 40, 90): print(f'   start {e:3} C, {a:3} s: factor {Q["20.19e", e][0][a][2]:.3f} ', {n: round(v, 3) for n, v in Q['20.19e', e][0][a][1].items() if abs(v) > .0005})

    ok = []; g = lambda e, a, n='20.19e': Q[n, e][0][a]
    def report(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    # medians of 33 logged starts of the car (20.19c, 20.19e; pedal up), s after 350 rpm, coolant at the start 5-7, 15-20, 34-38 and 83-95 C: number of starts, AFR at 5, 10, 15, 25 s
    LOG = {10: (5, 9.1, 10.0, 11.0, 12.5), 20: (7, 10.1, 11.3, 12.4, 12.8), 35: (6, 12.3, 13.8, 14.1, 14.0), 90: (15, 10.5, 11.2, 12.0, 13.0)}
    d = {e: [round(g(e, a)[0] - v, 2) for a, v in zip((5, 10, 15, 25), LOG[e][1:])] for e in LOG}
    report('A0', not any(x[1] for x in Q.values()), 'every function ran')
    report('A1', all(abs(x) < .9 for v in d.values() for x in v), f'program less log at 5, 10, 15, 25 s, AFR: {d}')
    report('A2', all(abs(g(e, 5)[1]['[7A14]'] - (.3 if e >= 80 else 0)) < 1e-4 for e in T), 'the hot-restart part [7A14] is 0.30 from 80 C up and 0 below')
    report('A3', all(abs(g(e, a)[0] - g(e, a, 'stock')[0]) < .06 for e in T for a in AT), 'stock and 20.19e the same')
    report('A4', all(abs(g(e, a)[0] - g(e, 120)[0]) < .2 for e in (35, 50, 65, 80, 90) for a in (40, 60, 90)), 'from 35 C up the start fuel is gone after 40 s')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
