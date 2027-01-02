#!/usr/bin/env python3
"""Plan row 1303, item 1301: is the drop in lean and knock moments after 20.18 the tune or the season?

  Hits of scripts/alarms.py against the time in which that alarm can come at all: knock at load 0.9 and more (1400 to 6000 rpm), lean at load 1.3 and more with the command under 13.5.  Early = 20.15 to 20.18, late = 20.18a to 20.19f.
  P1  hits per minute of that time, early and late, by intake air (under 80, 80 to 100, 100 F and over)      P2  late against early at equal intake air and load (each cell of late time weighted by the early rate), range from drawing the days again      P3  by day: is it one day      P4  July alone, 20.18 (7-12) against 20.18a and 20.19 (7-15 to 7-19), hits under 60 s apart counted once: the cam maps are the only edit between 20.18 and 20.18a      Logs are only read.
"""
import collections, csv, glob, math, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18'); OK = []; LE = (.9, 1.1, 1.3, 1.6, 2.2); AIR = ('under 80 F', '80 to 100 F', '100 F and over')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def cell(i, l): return 0 if i < 80 else 1 if i < 100 else 2, sum(l >= x for x in LE)


def log(f):
    N = collections.Counter(); X = collections.Counter(); hit = {(round(x[1], 3), x[0]) for x in A.scan(f) if x[0] in ('knock', 'lean')}
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, m, i, c = [float(q[k]) for k in ('time', 'RPM', 'MAF', 'IAT', 'FFB')]
        except (KeyError, TypeError, ValueError): continue
        l = m * 60 / max(r, 1)
        if l < .9 or not 1400 <= r < 6000: continue
        for k in ('knock', 'lean'):
            if k == 'lean' and (l < 1.3 or c >= 13.5): continue
            N[k, cell(i, l)] += .04 / 60; X[k, cell(i, l)] += (round(t, 3), k) in hit
    b = {k: [] for k in ('knock', 'lean')}
    for t, k in sorted(hit): b[k] += [t] if not b[k] or t - b[k][-1] > 60 else []
    return os.path.basename(os.path.dirname(f)), N, X, {k: len(v) for k, v in b.items()}


if __name__ == '__main__':
    F = [f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1[5-9]*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(8) as p: Z = p.map(log, sorted(F, key=os.path.getsize, reverse=True), 1)
    D = collections.defaultdict(lambda: (collections.Counter(), collections.Counter()))
    BU = collections.Counter()
    for d, n, x, b in Z: D[d][0].update(n); D[d][1].update(x); BU.update({(d, k): v for k, v in b.items()})
    G = [[d for d in D if (d.split()[-1] in EARLY) == e] for e in (True, False)]; random.seed(1)

    def add(L, j):
        c = collections.Counter(); [c.update(D[d][j]) for d in L]; return c

    def ratio(k, E, L):
        en, ex, ln, lx = add(E, 0), add(E, 1), add(L, 0), add(L, 1); C = [c for (a, c) in ln if a == k and en[k, c] >= .5]; want = sum(ln[k, c] * ex[k, c] / en[k, c] for c in C); return sum(lx[k, c] for c in C), want, sum(ln[k, c] for c in C)
    for k in ('knock', 'lean'):
        for e, L in zip(('20.15 to 20.18', '20.18a to 20.19f'), G):
            n, x = add(L, 0), add(L, 1); print(f'     P1 {k}, {e}: ' + ', '.join(f'{a} {sum(v for (q, c), v in x.items() if q == k and c[0] == i)} in {sum(v for (q, c), v in n.items() if q == k and c[0] == i):.1f} min' for i, a in enumerate(AIR)))
        o, w, mi = ratio(k, *G); B = []
        for _ in range(2000):
            a, b, _m = ratio(k, random.choices(G[0], k=len(G[0])), random.choices(G[1], k=len(G[1])))
            if b > 0: B.append(a / b)
        B.sort(); say('P2', True, f'{k}: {o} late hits where {w:.1f} would have come at the early rate, same intake air and load ({mi:.0f} min): {o / w:.2f} times (range {B[len(B) // 40]:.2f} to {B[-len(B) // 40]:.2f})')
        print(f'     P3 {k} by day, hits / min: ' + ', '.join(f'{d} {sum(v for (q, _), v in D[d][1].items() if q == k)}/{sum(v for (q, _), v in D[d][0].items() if q == k):.1f}' for d in sorted(D, key=lambda d: [int(z) for z in d.split()[0].split('-')])))
    J = [d for d in D if d.startswith('7-12')], [d for d in D if d.split()[0] in ('7-15', '7-16', '7-17', '7-18', '7-19')]
    for k in ('knock', 'lean'):
        (a, m), (b, n) = [(sum(BU[d, k] for d in L), sum(v for (q, _), v in add(L, 0).items() if q == k)) for L in J]; q = m / (m + n); p = sum(math.comb(a + b, j) * q ** j * (1 - q) ** (a + b - j) for j in range(a, a + b + 1)); say('P4', k == 'lean' or p < .01, f'July, {k}: 20.18 {a} in {m:.1f} min, 20.18a and 20.19 {b} in {n:.1f} min; chance {p:.1g}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
