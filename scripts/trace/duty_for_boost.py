#!/usr/bin/env python3
"""Plan row 756, item 956: does the same boost need the same wastegate duty all year?

  Rows over 18 psi absolute, plate over 40, duty the same within 4 for 0.4 s, pressure changing by less than 2 psi in that time.
  Pressure ratio (manifold / outside) is modelled as a straight line in rpm, rpm squared, air temperature, plate, rate of change and ONE of two: each day gets a level of its own.
    leak   with the airflow: air that is measured and then lost lowers the pressure for the same airflow      turbo   with the duty instead: a tired turbo or a weak wastegate lowers the pressure for the same duty
  D1, D2  level of each day and change May to December, uncertainty from drawing the pulls anew 40 times      D3  sign of duty
  D4  a planted loss of 1 psi on the last day is found      Logs are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; key = lambda d: int(d.split('-')[0]) + int(d.split('-')[1]) / 31; ALL = NAMES = ('duty / 10', 'airflow / 50 g/s', 'rpm / 1000', 'rpm squared', 'air temperature / 10 F', 'plate / 10', 'rise, psi in 0.4 s')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; d = f[len(L):].split('/')[0].split()[0]; n = 0; lt = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAP', 'ATM(psi)', 'wgdc', 'Throttle', 'IAT', 'MAF', 'Trgt_Boost')])
        except Exception: pass
    for i in range(12, len(R), 2):
        x = R[i]; a = R[i - 10]; w = [y[4] for y in R[i - 10:i + 1]]
        if x[2] > 18 and x[2] < 36.9 and x[5] > 40 and .3 < x[0] - a[0] < .6 and abs(x[2] - a[2]) < 2 and max(w) - min(w) < 4 and w[-1] > 20 and abs(x[1] - a[1]) < 400:
            if x[0] - lt > 2: n += 1
            lt = x[0]; r = x[1] / 1000; o.append((d, (f, n), x[2] / x[3], (x[4] / 10, x[7] / 50, r, r * r, x[6] / 10, x[5] / 10, x[2] - a[2])))
    for i in range(12, len(R) - 11, 3):
        x = R[i]; a = R[i - 10]; b = R[i + 10]; w = R[i - 10:i + 11]; t = b[0] - a[0]
        if min(y[4] for y in w) > 70 and min(y[5] for y in w) > 40 and max(y[5] for y in w) - min(y[5] for y in w) < 6 and .6 < t < 1.1 and a[2] > 15 and b[2] < 36 and min(y[8] - y[2] + y[3] for y in w) > 1 and 0 < b[1] - a[1] < 900:
            if x[0] - lt > 2: n += 1
            lt = x[0]; r = x[1] / 1000; m = x[2] / 10; o.append((d, (f, n), (b[2] - a[2]) / t / 14.3, (m, m * m, r, r * r, r * m, (b[1] - a[1]) / t / 300, x[6] / 10, x[5] / 10), 1))
    return o


RISE = ('pressure / 10', 'squared', 'rpm / 1000', 'squared', 'rpm x pressure', 'rpm gain / 300 a s', 'air temperature / 10 F', 'plate / 10')


def solve(A, b):
    n = len(b); M = [r[:] + [v] for r, v in zip(A, b)]
    for i in range(n):
        p = max(range(i, n), key=lambda k: abs(M[k][i])); M[i], M[p] = M[p], M[i]
        for k in range(n):
            if k != i: f = M[k][i] / M[i][i]; M[k] = [u - f * v for u, v in zip(M[k], M[i])]
    return [M[i][n] / M[i][i] for i in range(n)]


def fit(X, W=None):
    """least squares with a level per day (taken out as day means)"""
    G = collections.defaultdict(list); [G[x[0]].append(x) for x in X]; n = len(NAMES); A = [[1e-9 * (i == j) for j in range(n)] for i in range(n)]; b = [0.] * n; m = {}
    for d, v in G.items():
        mx = [st.fmean(x[3][k] for x in v) for k in range(n)]; my = st.fmean(x[2] for x in v); m[d] = (mx, my)
        for x in v:
            u = [p - q for p, q in zip(x[3], mx)]
            for i in range(n): b[i] += u[i] * (x[2] - my); [A[i].__setitem__(j, A[i][j] + u[i] * u[j]) for j in range(n)]
    c = solve(A, b); lev = {d: my - sum(p * q for p, q in zip(c, mx)) for d, (mx, my) in m.items()}; z = md(lev.values()); res = [x[2] - lev[x[0]] - sum(p * q for p, q in zip(c, x[3])) for x in X]
    return c, {d: 14.3 * (v - z) for d, v in lev.items()}, 14.3 * st.pstdev(res), 1 - st.pvariance(res) / st.pvariance(x[2] for x in X)


def table(X, P, lev, n=40):
    Y = collections.defaultdict(list); [Y[x[1]].append(x) for x in X]; random.seed(1); ks = {d: list(P[d]) for d in lev}; B = [fit([x for d in lev for k in random.choices(ks[d], k=len(ks[d])) for x in Y[k]])[1] for _ in range(n)]
    return B, {d: st.pstdev(b[d] for b in B) for d in lev}


W = lambda l: md(v for d, v in l.items() if key(d) > 11) - md(v for d, v in l.items() if key(d) < 8)
if __name__ == '__main__':
    with Pool(7) as p: X = [x for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for x in o]
    SP = [x[:4] for x in X if len(x) == 5]; X = [x for x in X if len(x) == 4]; R = {}; N = {}
    for tag, U, keep, names in (('leak', X, (1, 2, 3, 4, 5, 6), ALL), ('climb', SP, range(8), RISE), ('duty', X, (0, 2, 3, 4, 5, 6), ALL)):
        P = collections.defaultdict(set); [P[x[0]].add(x[1]) for x in U]; P = {d: v for d, v in P.items() if len(v) >= 4}; last = max(P, key=key); NAMES = [names[k] for k in keep]; Z = [(x[0], x[1], x[2], tuple(x[3][k] for k in keep)) for x in U if x[0] in P]
        c, lev, sd, r2 = fit(Z); B, se = table(Z, P, lev); g = fit([(x[0], x[1], x[2] - 1 / 14.3, x[3]) if x[0] == last else x for x in Z])[1][last] - lev[last]
        R[tag] = lev, se, st.pstdev(W(b) for b in B), g, c; N[tag] = P; print(f'   {tag}: {len(Z)} rows, {sum(map(len, P.values()))} pulls, {len(lev)} days; {100 * r2:.0f} % explained, rest {sd:.1f}; for each step: ' + ', '.join(f'{n} {14.3 * v:+.2f}' for n, v in zip(NAMES, c)))
    print('   day: pressure for the same airflow, psi (a leak lowers it) | how fast boost climbs with the wastegate shut, psi a second (a tired turbo lowers it); against the middle day, uncertainty, pulls')
    for d in sorted(set(R['leak'][0]) | set(R['climb'][0]), key=key): print(f'     {d:6}' + ''.join(f'   {R[t][0][d]:+5.1f} {R[t][1][d]:4.1f} ({len(N[t][d]):2})' if d in R[t][0] else ' ' * 18 for t in ('leak', 'climb')))
    for n, t, lim in (('D1', 'leak', 1.), ('D2', 'climb', 4.)):
        l, se, ws, g, c = R[t]; e = (ws ** 2 + st.pstdev(l.values()) ** 2 / 3) ** .5; say(n, abs(W(l)) < 2 * e and W(l) > -lim, f'{t}: November and December against May to July {W(l):+.1f}, uncertainty {e:.1f}; days scatter by {st.pstdev(l.values()):.1f}')
    print(f'   typical climb {14.3 * md(x[2] for x in SP):.1f} psi a second')
    say('D3', R['duty'][4][0] < 0, f'why duty itself is no measure: 10 points more duty go with {14.3 * R["duty"][4][0]:+.1f} psi, as the ECU adds duty when boost is short'); say('D4', all(-1.2 < R[t][3] < -.8 for t in ('leak', 'climb')), 'a planted loss of 1 on the last day: ' + ', '.join(f'{t} {R[t][3]:+.1f}' for t in ('leak', 'climb'))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
