#!/usr/bin/env python3
"""Row 292: from closed loop into load.  Load rises from 0.6 to 2.2 in 0.3, 1 and 3 s, and a gear change at 5500 rpm; when does closed loop end, how fast does the enrichment come?  Warm engine.  About 2 minutes."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
from emu_fuel_learning_maf import Fuel, bits, W
from emu_full_pedal_limits import cells
RAMP_CELLS = 'Primary Open Loop Enrichment Ramp Step (RPM)'                                   # really the step of the open loop enrichment, per 10 ms (item 123)
ORIG = {}
CASE = {'0.3 s': (3000, 300), '1 s': (3000, 1000), '3 s': (3000, 3000), '0.3 s at 5500': (5500, 300), 'gear change at 5500': (5500, 0)}


def run(k):
    name, case, x = k; rpm, ms = CASE[case]; orig = ORIG.setdefault(name, W.M.ROMS[name]); rom = bytearray(orig)      # a worker does several jobs: always start from the real ROM
    if x != 1: cells(rom, RAMP_CELLS, lambda v: v * x)
    W.M.ROMS[name] = bytes(rom); shift = not ms; c = Fuel(name, rpm, 2.2 if shift else .6)
    for a, n, v in ((0x6354, 4, bits(90.)), (0x9703, 1, 0), (0x971C, 1, 0)): c.hold(a, n, v); c.e.put(a, n, v)
    c.run(62000)
    if shift: c.go(rpm, .25); c.run(400)
    t0 = c.t; o = []

    def each(_, t):
        q = t - t0
        if shift:
            if q == 1: c.go(rpm - 1300, 2.2)
        elif q <= ms and q % 10 == 0: c.go(rpm, .6 + 1.6 * q / ms)
        if q % 10 == 0: o.append((q, c.f(0x63F8), c.b(0x7452), 14.7 / c.f(0x7310), c.f(0x798C), c.f(0x7990)))
    c.run(max(ms, 100) + 6000, each); end = o[-1]
    sw = next((y for y in o if not y[2]), (None, 0)) if not shift else (None, 0); t90 = next(y[0] for y in o if y[4] >= .9 * end[4]); l90 = next(y[0] for y in o if y[1] >= .9 * end[1])
    return k, dict(leaves=(sw[0], round(sw[1], 2)), load90=l90, enrich90=t90, end=round(end[3], 2), worst=round(max(y[3] - end[3] for y in o if y[0] >= l90), 2)), [tuple(round(v, 3) for v in y) for y in o[::10]], dict(c.e.bad)


if __name__ == '__main__':
    J = [(n, k, x) for k in CASE for n, x in (('20.19e', 1), ('20.19c', 1), ('stock', 1), ('20.19e', 2), ('20.19e', 4))]
    with Pool(9) as p: Q = p.map(run, J, 1)
    R = {k: r for k, r, *_ in Q}
    print('rom, load rise, ramp x | leaves closed loop (ms, load) | load at 90 % ms | enrichment at 90 % ms | base fuel AFR at the end | most AFR leaner than that once the load is there')
    for k, r in R.items(): print(*k, '|', *r.values())
    for k, _, o, _ in Q:
        if k in (('20.19e', '0.3 s', 1), ('20.19e', '0.3 s at 5500', 1)): print(*k, ': ms, load, closed loop allowed, base fuel AFR, enrichment, its target'); [print('  ', *y) for y in o[:13]]
    ok = []; T = ('20.19e', '20.19c')

    def report(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    g = lambda c, n='20.19e', x=1: R[n, c, x]
    report('O0', not any(b for *_, b in Q), 'every function ran')
    report('O1', all(.75 < g(c, n)['leaves'][1] < 1.05 for n in T for c in ('0.3 s', '1 s', '3 s')), f"closed loop ends at load {[g(c)['leaves'][1] for c in ('0.3 s', '1 s', '3 s')]} for a rise in 0.3, 1 and 3 s")
    late = {c: g(c)['enrich90'] - g(c)['load90'] for c in CASE}
    report('O2', max(late[c] for c in ('1 s', '3 s', '0.3 s at 5500')) <= 0 < late['0.3 s'] < late['gear change at 5500'] and all(g(c, n)['worst'] < .4 for n in T for c in CASE),
           f"ms from load at 90 % to enrichment at 90 %: {late}; base fuel at most {max(g(c, n)['worst'] for n in T for c in CASE)} AFR leaner than at the end once the load is there")
    report('O3', g('0.3 s', x=4)['enrich90'] < g('0.3 s', x=2)['enrich90'] < g('0.3 s')['enrich90'], f"ramp cells x 1, 2, 4: enrichment at 90 % after {[g('0.3 s', x=x)['enrich90'] for x in (1, 2, 4)]} ms, at 5500 rpm {[g('0.3 s at 5500', x=x)['enrich90'] for x in (1, 2, 4)]}")
    report('O4', all(abs(g(c, T[0])['enrich90'] - g(c, T[1])['enrich90']) <= 20 for c in CASE), 'the same within 20 ms in 20.19c and 20.19e')
    report('O5', all(g(c, 'stock')['leaves'][0] > 4000 and g(c, 'stock')['worst'] > 2.5 for c in ('0.3 s', '1 s', '3 s')), f"stock: {[(c, g(c, 'stock')['leaves'], g(c, 'stock')['enrich90']) for c in CASE]}")
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
