#!/usr/bin/env python3
"""Plan row 1224, item 1224: what comes just before a knock step on the highway?

  Steps: first FBKC step after 3 s without one, over 60 mph, load 1.0 and more, 2200 to 4000 rpm, pedal open for 5 s and more, 20.18a to 20.19f.  Each is held against all other rows of the SAME log that meet the same terms, within 150 rpm and 0.08 load (30 at least).  FLKC steps of 1.0 count too; the band load 1.0 to 1.2 is shown apart, because over about 1.25 FBKC answers only while load moves (docs/knock.md) and would fake the result.
  Shown for 13 figures of the second before: middle of the place of the step among its like rows (0.5 = plain), and the chance of such places (rank test).  Under 0.4 % counts (13 figures tried).      Logs are only read.
"""
import csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; md = st.median; K = ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'Timing', 'FLKC', 'wbo2', 'MAP', 'Throttle', 'IAT', 'avcs', 'MPH', 'AFC')
NAME = ('pedal moved in 1 s', 'pedal moved in 0.3 s', 'load gained in 1 s', 'load gained in 0.3 s', 'timing now', 'timing gained in 1 s', 'rpm gained in 1 s', 'roughness of rpm in 1 s', 'wideband AFR', 'intake air', 'cam less its middle', 'seconds since the last step', 'leanest wideband AFR in the next 0.5 s')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    S, C, low, last = [], [], -99, -99
    for i in range(1, len(R)):
        x = R[i]; low = x[0] if x[3] < .5 else low; s = x[4] - R[i - 1][4] < -.9 or -1.05 < x[6] - R[i - 1][6] < -.95; ev = s and x[0] - last > 3; gap = min(x[0] - last, 600); last = x[0] if s else last; l = x[2] * 60 / max(x[1], 1)
        if i < 27 or x[12] < 60 or l < 1 or not 2200 <= x[1] < 4000 or x[0] - low < 5 or R[i - 26][0] < x[0] - 1.3: continue
        if not ev and (x[0] - last < 3 or i % 3): continue
        w = R[i - 26:i]; a, b, c = w[0], w[18], w[-1]; L = lambda y: y[2] * 60 / max(y[1], 1); T = lambda y: y[5] - y[4] - y[6]; rp = [y[1] for y in w]
        v = (abs(c[3] - a[3]), abs(c[3] - b[3]), L(c) - L(a), L(c) - L(b), T(c), T(c) - T(a), c[1] - a[1], st.mean(abs(rp[j + 1] - 2 * rp[j] + rp[j - 1]) for j in range(1, 25)), c[7], c[10], c[11], gap, max(y[7] for y in R[i:i + 13]))
        (S if ev else C).append((x[1], l, v, x[4] - R[i - 1][4] < -.9))
    o = []; r2 = []
    for r, l, v, fb in S:
        c = [w for a, b, w, _ in C if abs(a - r) < 150 and abs(b - l) < .08]
        if len(c) >= 30: o.append((l, fb, [(sum(w[k] < v[k] for w in c) + .5 * sum(w[k] == v[k] for w in c)) / len(c) for k in range(13)]))
    for r, l, v, fb in S:
        c = [w for a, b, w, _ in C if abs(a - r) < 250 and abs(b - l) < .12 and abs(w[3] - v[3]) < .03]
        if len(c) >= 10 and v[3] > .03: r2.append([(sum(w[k] < v[k] for w in c) + .5 * sum(w[k] == v[k] for w in c)) / len(c) for k in (4, 8, 12, 10)])
    g = lambda v: next(k for k, t in enumerate((-.02, .02, .05, .1, 99)) if v < t)
    return len(S), o, [(g(v[3]), l >= 1.2, 0) for _, l, v, _ in C] + [(g(v[3]), l >= 1.2, 1) for _, l, v, _ in S], r2


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    A = [x for _, o, _, _ in Z for x in o]; say('H1', len(A) > 20, f'{sum(a for a, _, _, _ in Z)} steps, {len(A)} with at least 30 like rows in their log')
    for t, D in (('all', A), ('load under 1.2 (FBKC answers there, load moving or not)', [x for x in A if x[0] < 1.2]), ('load 1.2 and more', [x for x in A if x[0] >= 1.2]), ('steps of FBKC', [x for x in A if x[1]]), ('steps of FLKC', [x for x in A if not x[1]])):
        n = len(D); print(f'   {t}: {n}')
        if n < 4: continue
        for k, m in enumerate(NAME):
            u = [d[2][k] for d in D]; z = (st.mean(u) - .5) * math.sqrt(12 * n); ch = math.erfc(abs(z) / math.sqrt(2))
            if t == 'all' or k in (2, 3): print(f'     {m}: place {md(u):.2f} in the middle, mean {st.mean(u):.2f}, chance {ch:.1%}')
    Q = [x for z in Z for x in z[2]]; T = {}
    for hi in (False, True):
        for k, m in enumerate(('falling over 0.02', 'steady', 'rising 0.02 to 0.05', 'rising 0.05 to 0.1', 'rising over 0.1')):
            e = sum(x[2] for x in Q if x[0] == k and x[1] == hi); n = sum(1 - x[2] for x in Q if x[0] == k and x[1] == hi) * .12 / 60; T[hi, k] = e, n; print(f'   load {"1.2 and more" if hi else "1.0 to 1.2"}, {m} in 0.3 s: {e} steps in {n:.1f} min = {e / max(n, .01):.2f} a minute')
    a, b = (sum(T[False, k][0] for k in (2, 3, 4)), sum(T[False, k][1] for k in (2, 3, 4))), (T[False, 0][0] + T[False, 1][0], T[False, 0][1] + T[False, 1][1]); n = a[0] + b[0]; f = a[1] / (a[1] + b[1]); ch = sum(math.comb(n, i) * f ** i * (1 - f) ** (n - i) for i in range(a[0], n + 1)); say('H2', True, f'load 1.0 to 1.2: rising {a[0]} in {a[1]:.1f} min, not rising {b[0]} in {b[1]:.1f} min; x {a[0] / a[1] / (b[0] / b[1]):.1f}, chance {ch:.2%}')
    D = [x for z in Z for x in z[3]]; n = len(D); print(f'   {n} steps with load rising over 0.03, against rows of the same log rising as fast:')
    for k, m in enumerate(('timing now', 'wideband AFR now', 'leanest wideband AFR in the next 0.5 s', 'cam')):
        u = [d[k] for d in D]; z = (st.mean(u) - .5) * math.sqrt(12 * n); print(f'     {m}: mean place {st.mean(u):.2f}, chance {math.erfc(abs(z) / math.sqrt(2)):.1%}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
