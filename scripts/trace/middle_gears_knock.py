#!/usr/bin/env python3
"""Plan row 782, item 982: why do gears 2 to 4 knock about 3 times as often as 5th even in steady driving (open point of item 965)?

  Steady as there: pedal still within 3 points, pressure within 1.5 psi for 1 s, not within 1.5 s of a closed pedal, over 1200 rpm and 12 psi.  A knock counts once per event (first FBKC step after 3 s without one).
  Every line gives the knocks of gears 2 to 4 over what the rows of 5th gear, equal in the things named, would give.
  W1  as item 965: rpm and pressure      W2  knock rate by seconds since the gear was engaged, each gear group      W3  add one thing at a time: time in gear, cam the map asks for, intake air, pedal, load rising or falling      W4  all that helps together      W5  what is different in the knocks that are left      Range = 5 to 95 %, logs drawn anew.  Logs and bins are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
L = S.L; OK = []; GEAR = {5: 39.55, 4: 61.75, 3: 82.9, 2: 101.4}; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; shut = -9; last = -9; eng = None; was = None; rev = os.path.basename(os.path.dirname(f)).split()[-1]; g0 = S.grid(S.M.ROMS[rev])
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'MAF', 'IAT', 'avcs', 'Timing')])
        except Exception: pass
    def gear(x): return next((g for g, k in GEAR.items() if x[2] >= 8 and abs(x[1] / x[2] / k - 1) < .04), None)
    for i in range(50, len(R)):
        x = R[i]; h = gear(x)
        if x[4] < .5: shut = x[0]
        if h != was or h is None: eng = x[0]
        was = h; hit = x[3] - R[i - 1][3] < -.9; first = hit and x[0] - last > 3
        if hit: last = x[0]
        if x[1] < 1200 or x[5] < 12 or h is None or x[0] - eng < .4 or 0 <= x[0] - shut < 1.5: continue
        w = R[i - 25:i]
        if max(y[4] for y in w) - min(y[4] for y in w) > 3 or abs(x[5] - w[0][5]) > 1.5: continue
        a = x[0] - eng; l = x[6] * 60 / x[1]; rise = (x[1] - R[i - 50][1]) / 2
        o.append((h, first, int(x[1] // 400), int(x[5] // 2), 0 if a < 3 else 1 if a < 10 else 2 if a < 30 else 3, int(S.look(g0, l, x[1]) >= 16), int(x[7] // 20), int(x[4] // 8), 0 if rise < 30 else 1 if rise < 120 else 2, a, x[8], x[9], l, x[7], x[4]))
    C = collections.defaultdict(lambda: [0, 0]); E = []
    for r in o:
        k = (r[0] == 5, *r[2:9]); C[k][0] += r[1]; C[k][1] += 1
        if r[1]: E.append((r[0], rev, *r[9:], r[2] * 400, r[3] * 2))
    return f, {k: tuple(v) for k, v in C.items()}, E


def ratio(Z, keep):
    """Knocks of gears 2 to 4 over those 5th gear would have in the same cells; only cells where 5th has 250 rows."""
    A = collections.defaultdict(lambda: [0, 0, 0, 0])
    for f, C, E in Z:
        for k, (n, w) in C.items(): q = A[tuple(k[j] for j in keep)]; q[0 if k[0] else 2] += n; q[1 if k[0] else 3] += w
    e = g = m = 0
    for a, b, c, d in A.values():
        if b >= 250 and d: e += d * a / b; g += c; m += d
    return g / e if e else float('nan'), g, e, m * .04 / 60


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    r = random.Random(4)
    def show(t, keep):
        a = ratio(Z, keep); v = sorted(x for x in (ratio([r.choice(Z) for _ in Z], keep)[0] for _ in range(200)) if x == x); print(f'     {t}: x {a[0]:.1f} ({v[len(v) // 20]:.1f} to {v[-len(v) // 20]:.1f}); {a[1]} knocks, {a[2]:.1f} expected, {a[3]:.0f} min'); return a[0], v[len(v) // 20]
    a = show('equal rpm and pressure', (1, 2)); say('W1', a[0] > 1.5, 'the riddle is there when a knock counts once'); T = collections.defaultdict(lambda: [0, 0])
    for f, C, E in Z:
        for k, (n, w) in C.items(): T[k[0], k[3]][0] += n; T[k[0], k[3]][1] += w
    N = ('under 3 s', '3 to 10 s', '10 to 30 s', 'over 30 s'); say('W2', T[False, 0][0] > 5, 'events in 10 minutes by time in gear: ' + '; '.join(n + ' ' + ', '.join(f'{N[j]} {T[q, j][0] / max(T[q, j][1], 1) * 15000:.1f} ({T[q, j][0]})' for j in range(4)) for n, q in (('5th', True), ('2nd to 4th', False))))
    b = {n: show('rpm, pressure and ' + n, (1, 2, j)) for n, j in (('time in gear', 3), ('cam map 16 or more', 4), ('intake air', 5), ('pedal', 6), ('speed of rise of rpm', 7))}; say('W3', min(v[0] for v in b.values()) > 1.5, 'no single one of them takes it away'); c = show('rpm, pressure, time in gear, cam', (1, 2, 3, 4)); d = show('rpm, pressure, time in gear, cam, intake air', (1, 2, 3, 4, 5)); v = {q: [sum(T[q, j][i] for j in (1, 2, 3)) for i in (0, 1)] for q in (True, False)}; x = v[False][1] * v[True][0] / v[True][1]; Y = [(f, {k: n for k, n in C.items() if k[3] > 0}, E) for f, C, E in Z]; z = ratio(Y, (1, 2))
    import math
    pb = 1 - sum(math.exp(-z[2]) * z[2] ** i / math.factorial(i) for i in range(z[1])); say('W4', pb > .05, f'from 3 s in gear on: 2nd to 4th {v[False][0]} events in {v[False][1] * .04 / 60:.0f} min, {x:.1f} at the rate of 5th; at equal rpm and pressure {z[1]} against {z[2]:.1f}, so many or more by chance {pb:.0%}; adding time, cam and air leaves x {c[0]:.1f} and {d[0]:.1f}, on 9 and 4 knocks only')
    E = [e for f, C, e_ in Z for e in e_]; n, m = [e for e in E if e[0] < 5], [e for e in E if e[0] == 5]; q = lambda v, j: f'{md(e[j] for e in v):.1f}'; say('W5', len(n) > 10, f'middle of {len(n)} events in 2nd to 4th and {len(m)} in 5th: ' + ', '.join(f'{t} {q(n, j)} / {q(m, j)}' for t, j in (('seconds in gear', 2), ('cam', 3), ('timing', 4), ('load', 5), ('air F', 6), ('pedal', 7), ('rpm from', 8), ('psi from', 9))) + '; by tune ' + ', '.join(f'{k} {v}' for k, v in collections.Counter(e[1] for e in n).most_common())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
