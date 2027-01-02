#!/usr/bin/env python3
"""Plan row 1303, item 1303: is the drop in lean and knock alarms after 20.18 the tune, or cooler air and calmer driving?

  Hits of scripts/alarms.py (knock: FBKC -2.8 or lower; lean) against time at load 0.9 and more (knock) or 1.3 and more (lean), 20.15 to 20.18 against 20.18a to 20.19f.
  T1  plain rates      T2  the same in boxes of equal load, air (20 F) and rpm (1000): rate ratio of Mantel and Haenszel, range from 400 draws of whole logs      T3  only at 60 to 100 F air; only without 20.18; 20.18 against 20.18a alone, days apart with one change (the cam, item 557)      T4  hits by tune      Logs are only read.
"""
import collections, csv, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18'); OK = []; random.seed(5); LO = {'knock': .9, 'lean': 1.3}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(f):
    """{(kind, tune, load box, air box, rpm box): [hits, seconds]}"""
    tune = os.path.basename(os.path.dirname(f)).split()[-1]; hit = {(h[0], round(h[1], 3)) for h in A.scan(f) if h[0] in LO}; o = collections.defaultdict(lambda: [0, 0.]); last = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, m, a = (float(q[k]) for k in ('time', 'RPM', 'MAF', 'IAT'))
        except (KeyError, TypeError, ValueError): continue
        dt = t - last if last is not None and 0 < t - last < .5 else 0; last = t; l = m * 60 / max(r, 1)
        for k, lo in LO.items():
            h = (k, round(t, 3)) in hit
            if l >= lo or h: c = o[k, tune, sum(l >= x for x in (1, 1.2, 1.5, 2, 2.6)), int(a // 20), int(r // 1000)]; c[0] += h; c[1] += dt
    return dict(o)


def ratio(D, kind, ga, gb, air=None, box=lambda k: k[2:]):
    c = collections.defaultdict(lambda: [0, 0., 0, 0.])
    for o in D:
        for k, (h, s) in o.items():
            if k[0] == kind and (air is None or air[0] <= k[3] * 20 < air[1]) and (k[1] in ga or k[1] in gb): i = 0 if k[1] in ga else 2; q = c[box(k)]; q[i] += h; q[i + 1] += s
    a = sum(e * m / (n + m) for e, n, _, m in c.values() if n and m); b = sum(g * n / (n + m) for _, n, g, m in c.values() if n and m); return a / b if b else float('inf') if a else float('nan'), sum(q[0] for q in c.values() if q[3]), sum(q[2] for q in c.values() if q[1])


def rng(D, *a, **k): v = sorted(x for x in (ratio(random.choices(D, k=len(D)), *a, **k)[0] for _ in range(400)) if x == x); return v[len(v) // 40], v[-1 - len(v) // 40]


if __name__ == '__main__':
    F = A.files([L + x for x in sorted(os.listdir(L)) if '20.1' in x and os.path.isdir(L + x) and x.split()[-1] >= '20.15'])
    with Pool(5) as p: D = p.map(one, F, 1)
    T = sorted({k[1] for o in D for k in o}); late = [t for t in T if t not in EARLY]; tot = lambda kind, g: [sum(v[i] for o in D for k, v in o.items() if k[0] == kind and k[1] in g) for i in (0, 1)]
    for kind in LO: (a, s), (b, u) = tot(kind, EARLY), tot(kind, late); say('T1 ' + kind, a + b > 10, f'20.15 to 20.18 {a} in {s / 60:.0f} min at load {LO[kind]} and more = {3600 * a / s:.1f} an hour; later {b} in {u / 60:.0f} min = {3600 * b / u:.1f}; x {a / s / (b / u):.1f}')
    for kind in LO: x = ratio(D, kind, EARLY, late); q = rng(D, kind, EARLY, late); say('T2 ' + kind, q[0] > 1, f'early against later at equal load, air and rpm: x {x[0]:.1f} ({q[0]:.1f} to {q[1]:.1f}), {x[1]} and {x[2]} hits in boxes both have')
    for kind in LO:
        for n, ga, gb, air in (('air 60 to 100 F', EARLY, late, (60, 100)), ('air 80 F and more', EARLY, late, (80, 999)), ('without 20.18', EARLY[:-1], late, None), ('20.18 against 20.18a', ('20.18',), ('20.18a',), None), ('20.18 against 20.15 to 20.17a', ('20.18',), EARLY[:-1], None)): x = ratio(D, kind, ga, gb, air); q = rng(D, kind, ga, gb, air); print(f'     T3 {kind}, {n}: x {x[0]:.1f} ({q[0]:.1f} to {q[1]:.1f}), {x[1]} and {x[2]} hits')
    for kind in LO: print(f'     T4 {kind}: ' + ', '.join(f'{t} {tot(kind, (t,))[0]} in {tot(kind, (t,))[1] / 60:.0f} min' for t in T))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
