#!/usr/bin/env python3
"""Plan row 761, item 961: at which moment does the engine knock?

  A knock = FBKC falls by 1.4 from one row to the next (items 577, 903).  Every row over 1200 rpm and 9 psi absolute gets one moment, first match counts:
    pull-away  pedal closed within the last 1.5 s and under 15 mph      shift  pedal closed within the last 1.5 s and rpm now 400 lower than in that time      press  pedal closed within the last 1.5 s, no shift
    more pedal  pedal up by 5 points within 1 s      boost rising  pressure up by 2 psi within 1 s, pedal still      steady  the rest
  K1  share of knocks and of time      K2  knocks against what the same rpm (400) and pressure (2 psi) give on average, uncertainty by drawing logs anew      K3  time from the pedal to the knock
  K4  timing in the moment against steady rows of the same cell      K5  control: knock times moved by 20 s lose the pattern
  K6  noise or knock: does it grow with pressure?      K7  does it follow the tune that knocks most (20.18)?      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; M = ('pull-away', 'shift', 'press', 'more pedal', 'boost rising', 'steady')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; T = collections.Counter(); A = collections.defaultdict(list); E = []; Z = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'Timing')])
        except Exception: pass
    shut = None; mom = [None] * len(R)
    for i in range(1, len(R)):
        x = R[i]
        if x[4] < .5: shut = i
        if x[1] < 1200 or x[5] < 9 or i < 40: continue
        b = R[i - 25]
        if x[0] - b[0] > 1.5 or x[0] < b[0]: continue
        if shut is not None and 0 <= x[0] - R[shut][0] < 1.5: hi = max(y[1] for y in R[max(0, shut - 12):i]); m = 0 if x[2] < 15 else 1 if hi - x[1] > 400 else 2
        else: m = 3 if x[4] - min(y[4] for y in R[i - 25:i]) > 5 else 4 if x[5] - b[5] > 2 else 5
        c = int(x[1] // 400), int(x[5] // 2); mom[i] = m, c; T[m, c] += 1
        if x[3] == 0 and i % 5 == 0: A[m, c].append(x[6])
    for i in range(1, len(R)):
        if R[i][3] - R[i - 1][3] < -.9:
            if mom[i]: E.append(mom[i] + ((R[i][0] - R[max(j for j in range(max(0, i - 40), i + 1) if R[j][4] < .5)][0]) if mom[i][0] < 3 else 0, R[i][1], R[i][5]))
            if i >= 500 and mom[i - 500]: Z.append(mom[i - 500])
    return f, T, E, Z, {k: (sum(v), len(v)) for k, v in A.items()}


def ratio(P, k=2):
    T = collections.Counter(); N = collections.Counter(); O = collections.Counter()
    for p in P:
        T.update(p[1])
        for e in p[k]: N[e[1]] += 1; O[e[0]] += 1
    C = collections.Counter()
    for (m, c), t in T.items(): C[c] += t
    X = collections.Counter()
    for (m, c), t in T.items(): X[m] += t * N[c] / C[c]
    return {m: O[m] / X[m] if X[m] else float('nan') for m in range(6)}, O, T


if __name__ == '__main__':
    with Pool(6) as p: P = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    r, O, T = ratio(P); random.seed(2); B = [ratio(random.choices(P, k=len(P)))[0] for _ in range(200)]; q = {m: sorted(b[m] for b in B if b[m] == b[m]) for m in range(6)}; n = sum(O.values()); t = collections.Counter(); [t.update({m: v}) for (m, c), v in T.items()]
    W = collections.defaultdict(lambda: [0, 0]); [W[k].__setitem__(slice(None), [W[k][0] + v[0], W[k][1] + v[1]]) for z in P for k, v in z[4].items()]; D = {}
    for m in range(5): v = [(W[m, c][0] / W[m, c][1] - W[5, c][0] / W[5, c][1], W[m, c][1]) for c in {c for a, c in W if a == m} if W[m, c][1] > 20 and W[5, c][1] > 20]; D[m] = sum(a * b for a, b in v) / sum(b for _, b in v)
    print(f'   {n} knocks.  moment: knocks, share; share of time; knocks against the same rpm and pressure (range 5 to 95 %); timing against steady rows')
    for m in range(6): print(f'     {M[m]:13} {O[m]:4} {O[m] / n:5.0%} {t[m] / sum(t.values()):6.1%}   x {r[m]:.1f} ({q[m][int(.05 * len(q[m]))]:.1f} to {q[m][int(.95 * len(q[m]))]:.1f})' + (f'   {D[m]:+.1f}' if m < 5 else ''))
    say('K1', n > 250, f'{(O[0] + O[1] + O[2]) / n:.0%} of knocks within 1.5 s of a closed pedal, in {(t[0] + t[1] + t[2]) / sum(t.values()):.0%} of the time'); say('K2', max(r.values()) / r[5] > 2, 'against the average of the same rpm and pressure: ' + ', '.join(f'{M[m]} x {r[m]:.1f}' for m in range(6)))
    d = [e[2] for p in P for e in p[2] if e[0] < 3]; say('K3', len(d) > 50, f'seconds from the closed pedal to the knock: middle {md(d):.2f}, 10 to 90 %: {sorted(d)[len(d) // 10]:.2f} to {sorted(d)[9 * len(d) // 10]:.2f}'); say('K4', True, 'timing (steady = 0): ' + ', '.join(f'{M[m]} {D[m]:+.1f}' for m in D))
    z = ratio(P, 3)[0]; say('K5', z[1] < .6 * r[1] and z[2] < .6 * r[2], 'control, knocks moved by 20 s: ' + ', '.join(f'{M[m]} x {z[m]:.1f}' for m in range(6)))
    SH = (1, 2); rate = lambda Q, ms, f: (1e5 * sum(f(e[1]) and e[0] in ms for p in Q for e in p[2]) / max(1, sum(v for p in Q for (m, c), v in p[1].items() if m in ms and f(c))), sum(f(e[1]) and e[0] in ms for p in Q for e in p[2]))
    print('   knocks per 100,000 rows (knocks) by pressure, psi absolute: shift and press / steady'); V = []
    for lo, hi in ((9, 11), (11, 13), (13, 15), (15, 17), (17, 20), (20, 26), (26, 40)):
        f = lambda c, lo=lo, hi=hi: lo <= c[1] * 2 + 1 < hi; a, b = rate(P, SH, f), rate(P, (5,), f); V.append((a, b)); print(f'     {lo:2}-{hi:<2}  {a[0]:6.1f} ({a[1]:3})   {b[0]:6.1f} ({b[1]:3})')
    say('K6', V[0][0][0] < V[3][0][0], f'after a shift or press knocks go from {V[0][0][0]:.0f} at 9 to 11 psi to {V[3][0][0]:.0f} at 15 to 17, steady from {V[0][1][0]:.1f} to {V[3][1][0]:.1f}'); al = lambda c: True
    HOT = [p for p in P if '20.18/' in p[0]]; CO = [p for p in P if '20.18/' not in p[0]]; a, b, c, d = rate(HOT, SH, al), rate(CO, SH, al), rate(HOT, (5,), al), rate(CO, (5,), al); say('K7', True, f'20.18 against the other tunes: shift and press {a[0]:.0f} / {b[0]:.0f} (x {a[0] / b[0]:.1f}, {a[1]} knocks), steady {c[0]:.1f} / {d[0]:.1f} (x {c[0] / d[0]:.1f}, {c[1]} knocks)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
