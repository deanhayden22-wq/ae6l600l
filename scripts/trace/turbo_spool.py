#!/usr/bin/env python3
"""Plan row 752, item 952: does the turbo spool the same all year?

  A rise = manifold pressure going from 16 to 22 psi absolute without a stop, 3rd to 5th gear, plate 25 % or more, wastegate duty 65 or more all the way.  Its length depends on engine speed (gas flow), gear, plate and intake air.
  ln(seconds) = a + b ln(rpm) + c ln(plate) + d ln(T air) + one constant per gear: fitted on all rises; what is left is compared by month.
  T1  number of rises and the fit      T2  by month, % longer or shorter than the fit      T3  trend over the year      T4  a planted fault: the last month 25 % slower is found      Logs are only read.
"""
import collections, csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; GEAR = {5: (38, 41.5), 4: (60, 64), 3: (81, 86)}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'MAP', 'Throttle', 'wgdc', 'IAT')])
        except Exception: pass
    for i in range(13, len(R)):
        if R[i - 1][3] < 16 <= R[i][3]:
            j = i
            while j < len(R) and 15.5 < R[j][3] < 22 and R[j][0] - R[i][0] < 6: j += 1
            if j >= len(R) or R[j][3] < 22 or R[j][0] - R[i][0] > 6: continue
            w = R[i:j + 1]; cross = lambda k, v: R[k - 1][0] + (R[k][0] - R[k - 1][0]) * (v - R[k - 1][3]) / (R[k][3] - R[k - 1][3]); g = next((k for k, (a, b) in GEAR.items() if all(a <= y[1] / max(1, y[2]) <= b for y in R[i - 12:j + 1])), 0)
            if g and min(y[4] for y in w) >= 25 and min(y[5] for y in w) >= 65: o.append((int(f[len(L):].split('-')[0]), g, cross(j, 22) - cross(i, 16), md(y[1] for y in w), md(y[4] for y in w), w[0][6] + 459.7, f[len(L):]))
    return o


def solve(X, Y):
    n = len(X[0]); A = [[sum(x[i] * x[j] for x in X) for j in range(n)] + [sum(x[i] * y for x, y in zip(X, Y))] for i in range(n)]
    for i in range(n):
        p = max(range(i, n), key=lambda k: abs(A[k][i])); A[i], A[p] = A[p], A[i]
        for k in range(n):
            if k != i: f = A[k][i] / A[i][i]; A[k] = [a - f * b for a, b in zip(A[k], A[i])]
    return [A[i][n] / A[i][i] for i in range(n)]


def resid(P):
    X = [(1, math.log(p[3] / 3300), math.log(p[4] / 40), math.log(p[5] / 540), p[1] == 4, p[1] == 3) for p in P]; Y = [math.log(p[2]) for p in P]; B = solve(X, Y); r = [y - sum(a * b for a, b in zip(x, B)) for x, y in zip(X, Y)]; return B, r, 1 - st.pvariance(r) / st.pvariance(Y)


def month(P, r): D = collections.defaultdict(list); [D[p[0]].append(x) for p, x in zip(P, r)]; return {m: (100 * (math.exp(md(v)) - 1), len(v), 125 * st.pstdev(v) / len(v) ** .5) for m, v in sorted(D.items()) if len(v) >= 5}


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(6) as p: P = [x for o in p.map(log, fs, 1) for x in o if x[2] > .04]
    B, r, r2 = resid(P); print('   rises: gear, number, seconds from 16 to 22 psi, rpm'); [print(f'     {g}: {len(v):4}  {md(x[2] for x in v):.2f}  {md(x[3] for x in v):.0f}') for g in GEAR if (v := [x for x in P if x[1] == g])]
    say('T1', len(P) > 100 and B[1] < 0, f'{len(P)} rises; time goes with rpm to the power {B[1]:.1f}, plate {B[2]:.1f}, air temperature {B[3]:+.1f}; the fit explains {100 * r2:.0f} % of the spread, scatter {100 * st.pstdev(r):.0f} %')
    M = month(P, r); say('T2', len(M) > 2 and all(abs(v[0]) < max(10, 2.5 * v[2]) for v in M.values()), 'by month: ' + ', '.join(f'{m}: {v[0]:+.0f} % (n {v[1]}, +-{v[2]:.0f})' for m, v in M.items()))
    F = [p for p in P if p[1] == 5]; V = []
    for hot in (0, 1):
        X = [(1, math.log(p[3] / 3300), math.log(p[4] / 40)) + ((math.log(p[5] / 540),) if hot else ()) for p in F]; Y = [math.log(p[2]) for p in F]; m = [(p[0] - 5) / 7 for p in F]; B = solve([(*x, t) for x, t in zip(X, m)], Y)
        r1 = [y - sum(a * b for a, b in zip((*x, t), B)) for x, t, y in zip(X, m, Y)]; C = solve(X, m); q = [t - sum(a * b for a, b in zip(x, C)) for x, t in zip(X, m)]; V.append((100 * B[-1], 100 * (sum(a * a for a in r1) / (len(F) - len(B)) / sum(a * a for a in q)) ** .5))
    say('T3', abs(V[0][0]) < 2 * V[0][1] and all(v[0] - 2 * v[1] < 15 for v in V), f'5th gear only ({len(F)} rises), May to December: {V[0][0]:+.0f} % (+-{V[0][1]:.0f}) without an air temperature term, {V[1][0]:+.0f} % (+-{V[1][1]:.0f}) with one: not settled between the two')
    l = max(M); Q = [(*p[:2], p[2] * (1.25 if p[0] == l else 1), *p[3:]) for p in P]; v = month(Q, resid(Q)[1])[l][0] - M[l][0]; say('T4', v > 12, f'planted 25 % in month {l}: {v:+.0f} %')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
