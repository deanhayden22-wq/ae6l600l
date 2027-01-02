#!/usr/bin/env python3
"""Plan row 934: limits quoted on the front pages (CLAUDE.md, findings-for-the-tune.md), each run just under and just over in the whole program.

    python3 scripts/trace/front_limits.py"""
import os, sys, multiprocessing as mp
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as WC                                  # noqa: E402
W = {0x6354: 90.}; CL = {**W, 0x6552: 1, 0x63A4: 1, 0x43FC: .6, 0x653C: 1.05, 0x6540: 1.05, 0x7A14: 0.}
FP = dict(rpm=4000, pedal=3.3, map=1500, maf=3.3, speed=110); ST = lambda r, v=0: dict(rpm=r, pedal=2.5, map=900, maf=2.3, speed=v)
HC = dict(rpm=3200, pedal=1.6, map=650, maf=1.95, speed=115); psi = 51.715
# name: (statement, [(cell, under, over)], state, extra force, ms, how the answer is read)
last = lambda a, k='f': ('last', a, k); top = lambda a, k='b': ('max', a, k)
C = {
 'fan': ('20.19c: fans 1st step from 95 C coolant', (0x6350, 94.5, 95.5), 'cruise', W, 2500, last(0x8E12, 'b')),
 'hot': ('extra fuel from 214 F = 101 C coolant, at cruise too', (0x6350, 100.5, 101.5), HC, W, 11000, last(0x7A20)),
 'hot2': ('20 % from 105 C', (0x6350, 104.5, 105.5), HC, W, 11000, last(0x7A20)),
 'air duty': ('50 F air: no duty taken from there up', (0x6364, 5., 11.), FP, W, 2500, last(0x5CC4)),
 'air duty+': ('same, 11 against 25 C', (0x6364, 11., 25.), FP, W, 2500, last(0x5CC4)),
 'cold duty': ('full duty from 68 F = 20 C coolant', (0x6350, 15., 20.5), FP, W, 2500, last(0x5CC4)),
 'cold duty+': ('same, 20.5 against 80 C', (0x6350, 20.5, 80.), FP, W, 2500, last(0x5CC4)),
 'cold spark': ('cold coolant adds timing under 122 F = 50 C', (0x6350, 45., 50.5), FP, W, 2500, last(0x7E90)),
 'cold spark+': ('same, 50.5 against 80 C', (0x6350, 50.5, 80.), FP, W, 2500, last(0x7E90)),
 'air spark': ('warm air takes timing from 50 F = 10 C up', (0x6364, 9., 20.), FP, W, 2500, last(0x7E90)),
 'air spark-': ('same, 0 against 9 C', (0x6364, 0., 9.), FP, W, 2500, last(0x7E90)),
 'launch': ('launch limiter under 8.05 km/h: cut at 4000', (0x65FC, 7.9, 8.2), ST(4500), W, 2500, top(0x7CB9)),
 'rev': ('rev limit 6700', ('rpm', 6650., 6750.), ST(6700, 100), W, 2500, top(0x7CB9)),
 'launch rpm': ('launch limiter cuts at 4000', ('rpm', 3950., 4050.), ST(4000), {**W, 0x65FC: 3.}, 2500, top(0x7CB9)),
 'cruise air': ('Cruise maps end at 50 g/s', (0x63C4, 44., 51.), dict(rpm=2500, pedal=1.0, map=500, maf=1.6, speed=90), W, 6000, last(0x90BE, 'b')),
 'learn': ('fuel learning only under 70 C intake air', (0x6364, 69., 71.), 'cruise', CL, 7000, top(0x7883)),
 'learn hot': ('fuel learning stops at 95 C coolant', (0x6350, 94., 96.), 'cruise', CL, 7000, top(0x78A4)),
 'learn cool': ('fuel learning only from 75 C coolant', (0x6350, 74., 76.), 'cruise', CL, 7000, top(0x78A4)),
 'parked': ('parked rev limit: after 30 s at 5600, not under', ('rpm', 5500., 5700.), ST(5600), {**W, 0x65FC: 0., 0x5FC0: 6, 0x6810: 6}, 33000, top(0x7CD5)),
 'MAP code': ('P0108 from 36.48 psi absolute', (0x4040, 36.3, 36.7), FP, W, 2500, top(0x9707)),
}


def one(k):
    txt, (cell, lo, hi), st, fo, ms, how = C[k]; r = []
    for v in (lo, hi):
        s, f = st, dict(fo)
        if cell == 'rpm': s = {**st, 'rpm': v}
        elif cell == 0x4040: s = {**st, 'map': v * psi}
        else: f[cell] = v
        c = WC.Car('20.19c', s, force=f); c.drive(1000); m = [0]; a = how[1]; e0 = [c.f(x) for x in range(a, a + 16, 4)] if how[0] == 'moved' else None
        if how[0] == 'max': c.drive(ms, lambda cc, t: m.__setitem__(0, max(m[0], cc.b(a))))
        else: c.drive(ms)
        r.append(round(max(abs(c.f(x) - y) for x, y in zip(range(a, a + 16, 4), e0)), 4) if e0 else m[0] if how[0] == 'max' else c.b(a) if how[2] == 'b' else round(c.f(a), 3))
    return k, r


WANT = {'fan': '0<1', 'hot': '0<', 'hot2': '<', 'air duty': '<', 'air duty+': '=', 'cold duty': '<', 'cold duty+': '=', 'cold spark': '>', 'cold spark+': '=', 'air spark': '>', 'air spark-': '=', 'launch': '1>0',
        'rev': '0<1', 'launch rpm': '0<1', 'cruise air': '1>0', 'learn': '1>0', 'learn hot': '1>0', 'learn cool': '0<1', 'parked': '0<1', 'MAP code': '0<1'}


def holds(w, a, b): return ({'<': a < b, '>': a > b, '=': a == b}[w.strip('01')]) and (not w[0].isdigit() or a == int(w[0])) and (not w[-1].isdigit() or b == int(w[-1]))


if __name__ == '__main__':
    bad = n = 0
    with mp.get_context('fork').Pool(6) as p:
        for k, r in p.imap(one, [x for x in C if not sys.argv[1:] or x in sys.argv[1:]]):
            g = holds(WANT[k], *r); n += 1; bad += not g; print(f'{"PASS" if g else "FAIL"} {k:12} {C[k][0]:55} at {C[k][1][1]:g}: {r[0]:g}   at {C[k][1][2]:g}: {r[1]:g}', flush=True)
    print('ALL PASS' if not bad else 'FAIL', n); sys.exit(bool(bad))
