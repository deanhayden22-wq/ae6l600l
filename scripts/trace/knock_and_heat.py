#!/usr/bin/env python3
"""Plan row 762, item 962: does the engine knock more while warming up, or when it is hot?

  A knock = FBKC falls by 1.4 from one row to the next.  Rows over 1200 rpm and 12 psi absolute.  Each group is set against what the same rpm (400) and pressure (2 psi) give on average; range = 5 to 95 % with the logs drawn anew 200 times.
  W1  by coolant temperature      W2  by time since the start      W3  by intake air temperature      W4  the same without 20.18      W5  control: a knock-free clock, the time of day modulo 10 minutes      Logs are only read.
"""
import collections, csv, glob, os, random, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
CUT = {0: (120, 150, 170, 185, 195), 1: (60, 300, 900), 2: (60, 80, 95, 110), 3: (150, 300, 450)}; WHAT = ('coolant F', 'seconds since the start', 'intake air F', 'control')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def bin_(j, v): return None if v is None or v != v else sum(v >= c for c in CUT[j])


def name(j, b): c = CUT[j]; return f'under {c[0]}' if b == 0 else f'{c[-1]} and more' if b == len(c) else f'{c[b - 1]} to {c[b]}'


def log(f):
    R = []; T = collections.Counter(); E = []; t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'FBKC', 'MAP', 'IAT')] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    for i, x in enumerate(R):
        if x[1] < 260 and (i == 0 or R[i - 1][1] > 260 or x[0] - R[i - 1][0] > 1): t0 = x[0]
        if x[1] < 1200 or x[3] < 12: continue
        c = int(x[1] // 400), int(x[3] // 2); g = [bin_(0, x[5]), bin_(1, None if t0 is None or x[0] < t0 else x[0] - t0), bin_(2, x[4]), bin_(3, x[0] % 600)]
        for j, b in enumerate(g): T[j, b, c] += 1
        if i and x[2] - R[i - 1][2] < -.9: E.append((g, c))
    return f, T, E


def ratio(P):
    T = collections.Counter(); N = collections.Counter(); O = collections.Counter(); D = collections.defaultdict(set)
    for f, t, e in P:
        T.update(t)
        for g, c in e:
            for j, b in enumerate(g):
                if b is not None: O[j, b] += 1; N[j, c] += 1; D[j, b].add(f)
    C = collections.Counter(); X = collections.Counter(); S = collections.Counter()
    for (j, b, c), t in T.items():
        if b is not None: C[j, c] += t
    for (j, b, c), t in T.items():
        if b is not None: X[j, b] += t * N[j, c] / C[j, c]; S[j, b] += t
    return {k: (O[k] / X[k] if X[k] else 0, O[k], len(D[k]), S[k]) for k in S}


def show(P, js):
    r = ratio(P); random.seed(1); B = [ratio(random.choices(P, k=len(P))) for _ in range(200)]; o = {}
    for j in js:
        print(f'   {WHAT[j]}: times the average of the same rpm and pressure (range), knocks, in how many logs, minutes')
        for k in sorted(k for k in r if k[0] == j): v = sorted(b[k][0] for b in B if k in b); o[k] = r[k][0], v[len(v) // 20], v[-1 - len(v) // 20], r[k][1], r[k][2]; print(f'     {name(*k):16} x {o[k][0]:.1f} ({o[k][1]:.1f} to {o[k][2]:.1f})  {o[k][3]:4} {o[k][4]:3} {r[k][3] * .04 / 60:6.0f}')
    return o


if __name__ == '__main__':
    with Pool(6) as p: P = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    r = show(P, range(4)); s = lambda k: f'x {r[k][0]:.1f} ({r[k][1]:.1f} to {r[k][2]:.1f}, {r[k][3]} knocks in {r[k][4]} logs)'
    say('W1', r[0, 5][1] > 1 and r[0, 3][1] < 1 < r[0, 3][2], f'coolant from 195 F {s((0, 5))}; 170 to 185 F {s((0, 3))}; 150 to 170 F {s((0, 2))}'); say('W2', r[1, 3][2] > .9 and r[1, 1][1] < 1.5, f'first minute {s((1, 0))}; 1 to 5 min {s((1, 1))}; after 15 min {s((1, 3))}')
    say('W3', r[2, 4][1] < 1.3, f'intake air under 60 F {s((2, 0))}; 95 to 110 F {s((2, 3))}; from 110 F {s((2, 4))}'); print('   the same without 20.18'); q = show([p for p in P if '20.18/' not in p[0]], (0, 2)); say('W4', q[0, 5][0] > 1 and q[2, 3][1] < 1.2, f'without 20.18: coolant from 195 F x {q[0, 5][0]:.1f} ({q[0, 5][1]:.1f} to {q[0, 5][2]:.1f}), intake air 95 to 110 F x {q[2, 3][0]:.1f}')
    say('W5', all(r[3, b][1] < 1.05 and r[3, b][2] > .95 for b in range(4)), 'control: ' + ', '.join(f'x {r[3, b][0]:.1f}' for b in range(4))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
