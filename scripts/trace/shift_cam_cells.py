#!/usr/bin/env python3
"""Plan row 768, item 968: which cells of the intake cam map does a gear change pass, and what else uses them?

  Moments 0 to 1.5 s after the pedal was closed for a gear change (rpm fell by 400), over 12 psi absolute and 1200 rpm.  The cam map of the tune on the car is read at logged rpm and load (MAF x 60 / rpm) and set beside the logged cam.
  Cruise and Non-Cruise cam maps hold the same data in every tune of these logs from 1200 rpm up (checked in N1), so one map is enough.
  N1  both maps equal      N2  knocks by cell      N3  how the cam comes back to its map after the pedal was closed      N4  who else uses those cells      N5  knocks of shifts in those cells, by what the map asked for      N6  20.18 against 20.18a, which differ in the cam map alone      N7  N5 at equal intake air temperature      Logs and bins are only read.
"""
import bisect, collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; T = {t.name: t for t in defs.load().tables}; N, C = (T[f'Intake Cam Advance Angle {k} (AVCS)'] for k in ('Non-Cruise', 'Cruise')); BOX = lambda n, l: 1800 <= n < 3200 and .85 <= l < 1.35


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def grid(r, t=N): return [list(x.read(r)) for x in t.axes], [list(z) for z in t.read(r)]


def look(g, x, y):
    (X, Y), Z = g
    def f(A, v): v = min(max(v, A[0]), A[-1]); i = min(max(bisect.bisect(A, v) - 1, 0), len(A) - 2); return i, (v - A[i]) / (A[i + 1] - A[i])
    (i, a), (j, b) = f(X, x), f(Y, y); return (Z[j][i] * (1 - a) + Z[j][i + 1] * a) * (1 - b) + (Z[j + 1][i] * (1 - a) + Z[j + 1][i + 1] * a) * b


def warm(r, t): (X, Y), Z = grid(M.ROMS[r], t); return X, Y, [z for y, z in zip(Y, Z) if y >= 1200]


def log(f):
    R = []; o = []; U = collections.Counter(); shut = -9; rev = os.path.basename(os.path.dirname(f)).split()[-1]; g = grid(M.ROMS[rev])
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'avcs', 'MAF', 'IAT')])
        except Exception: pass
    for i in range(50, len(R)):
        x = R[i]
        if x[4] < .5: shut = x[0]
        if x[1] < 1200: continue
        dt = x[0] - shut; l = x[7] * 60 / x[1]; s = 0 < dt < 1.5 and x[5] > 12 and x[2] > 12 and max(y[1] for y in R[i - 50:i]) - x[1] > 400
        if x[5] > 12: U[BOX(x[1], l), 'shift' if s else 'over 60 mph' if x[2] > 60 else 'other driving'] += 1
        if s: p = R[i - 2]; o.append((rev, f, x[3] - R[i - 1][3] < -.9, x[1], l, p[6], look(g, l, x[1]), dt, x[8]))
    return o, U


def rate(Q):
    n = sum(map(len, Q.values())); return 1000 * sum(a[2] for v in Q.values() for a in v) / n if n else 0


def span(Q):
    r = random.Random(2); k = list(Q); v = sorted(rate({j: Q[f] for j, f in enumerate(r.choices(k, k=len(k)))}) for _ in range(300)); return v[15], v[284]


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]; rv = sorted({os.path.basename(os.path.dirname(f)).split()[-1] for f in fs})
    say('N1', all(warm(r, N) == warm(r, C) for r in rv), f'Cruise and Non-Cruise cam maps equal from 1200 rpm up in all {len(rv)} tunes of these logs (20.12 differs in one cell at 1000 rpm)')
    with Pool(6) as p: Z = p.map(log, fs, 1)
    A = [a for o, _ in Z for a in o]; U = sum((u for _, u in Z), collections.Counter()); K = [a for a in A if a[2]]; B = [a for a in A if BOX(a[3], a[4])]; k = [a for a in B if a[2]]
    c = collections.Counter((int(a[3] // 400) * 400, int(a[4] * 5) / 5) for a in K); print('   knocks by rpm and load (from): ' + ', '.join(f'{r} {l:.1f}: {n}' for (r, l), n in sorted(c.items()) if n > 2)); say('N2', len(k) > .6 * len(K), f'{len(k)} of {len(K)} knocks lie between 1800 and 3200 rpm and load 0.85 to 1.35, with {len(B) / len(A):.0%} of the rows')
    g = []
    for s in range(0, 15, 3): w = [a for a in A if s / 10 <= a[7] < (s + 3) / 10]; g.append(st.fmean(a[5] - a[6] for a in w)); print(f'     {s / 10:.1f} s after the pedal: cam {st.fmean(a[5] for a in w):.1f}, map {st.fmean(a[6] for a in w):.1f}, {1000 * sum(a[2] for a in w) / len(w):.1f} knocks per 1000 rows')
    say('N3', g == sorted(g), f'the cam is {-g[0]:.0f} degrees short of its map when the pedal opens and {-g[-1]:.0f} short after 1.2 s'); n = {w: U[True, w] for w in ('shift', 'over 60 mph', 'other driving')}; say('N4', sum(n.values()) > 1e4, 'rows in those cells: ' + ', '.join(f'{w} {v / 1500:.0f} min' for w, v in n.items()))
    def cut(f): q = collections.defaultdict(list); [q[a[1]].append(a) for a in B if f(a)]; return q
    G = [('map under 14', cut(lambda a: a[6] < 14)), ('14 to 18', cut(lambda a: 14 <= a[6] < 18)), ('18 and more', cut(lambda a: a[6] >= 18))]; r = [(n, rate(q), *span(q), sum(a[2] for v in q.values() for a in v), len(q)) for n, q in G]; say('N5', r[2][1] > r[0][1], 'knocks per 1000 rows: ' + ', '.join(f'{n} {a:.1f} ({b:.1f} to {c:.1f}; {k} knocks, {l} logs)' for n, a, b, c, k, l in r))
    J = collections.defaultdict(list); [J[tuple(round(look(grid(M.ROMS[r]), l, 2600), 1) for l in (.9, 1., 1.1, 1.2, 1.3))].append(r) for r in rv]
    for z, v in J.items(): q = cut(lambda a: a[0] in v); print(f'     map at 2600 rpm, load 0.9 to 1.3: {list(z)}: {rate(q):.1f} ({", ".join("%.1f" % x for x in span(q))}) knocks per 1000 rows, {sum(a[2] for w in q.values() for a in w)} knocks, {sum(map(len, q.values()))} rows; {", ".join(v)}') if q else None
    a, b = M.ROMS['20.18'], M.ROMS['20.18a']; w = [(t.address, t.address + 2 * len(grid(a, t)[0][0]) * len(grid(a, t)[0][1])) for t in (N, C)]; d = [i for i in range(len(a)) if a[i] != b[i]]; e = [i for i in d if not any(x <= i < y for x, y in w)]; print(f'     20.18 to 20.18a: {len(d)} bytes differ, outside the cam maps: ' + (', '.join(f'0x{i:06X}' for i in e[:12]) or 'none')); q = [cut(lambda a: a[0] == r) for r in ('20.18', '20.18a')]; say('N6', all(i >= 0x0FFB80 for i in e) and rate(q[1]) < .3 * rate(q[0]), '20.18 to 20.18a, which differ in the cam maps (and checksum) alone: ' + ' to '.join(f'{rate(x):.1f} ({sum(a[2] for v in x.values() for a in v)} knocks, {sum(map(len, x.values()))} rows)' for x in q))
    hot = [[cut(lambda a: (a[6] >= 18) == w and x <= a[8] < y) for w in (True, False)] for x, y in ((60, 90), (90, 110), (110, 150))]; say('N7', all(rate(b) < .5 * rate(a) for a, b in hot), 'equal intake air, map 18 and more against less: ' + ', '.join(f'{n} F {rate(a):.1f} against {rate(b):.1f} ({sum(map(len, a.values()))} and {sum(map(len, b.values()))} rows)' for n, (a, b) in zip(('60 to 90', '90 to 110', 'over 110'), hot)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
