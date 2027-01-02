#!/usr/bin/env python3
"""Plan row 1250, item 1250: is the lean moment in a load rise deeper in one tune than in another?

  Rows and measure of item 1238 (lean_rise_by_temperature.py), warm engine (75 C and over), 20.17 to 20.19f.  Every tune against all others in cells of equal rise, load and rpm.
  The first version took its range from draws of whole logs; its control (every second log against the rest) then differed by 0.6 points, just outside that range, so the range was too narrow.  Now each difference is set against 200 RANDOM sets of as many logs.
  V1  each tune: difference and how often a random set of as many logs differs as much; nine tunes are looked at, so 5 % / 9 is asked for      V2  control, reported and not counted: does the split into every second log lie inside what random halves give      Logs are only read.
"""
import collections, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import lean_rise_by_temperature as T
OK = []; TU = ('20.17', '20.17a', '20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); Z = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def init(z): Z.extend(z)


def diff(s):
    C = collections.defaultdict(lambda: ([], []))
    for i, o in enumerate(Z):
        for c, w in o: C[c][i in s].append(w)
    P = [(min(len(u), len(v)), md(v) - md(u)) for u, v in C.values() if len(u) > 9 and len(v) > 9]; n = sum(p[0] for p in P); return (sum(a * b for a, b in P) / n, n) if n else None


def job(k):
    n, s = k; rnd = random.Random(n); a = diff(s); B = [b[0] for b in (diff(set(rnd.sample(range(len(Z)), len(s)))) for _ in range(200)) if b]; return n, len(s), a, sum(abs(b) >= abs(a[0]) for b in B) / len(B) if a and B else None, sorted(map(abs, B))[int(.95 * len(B))] if B else None


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU]
    with Pool(3) as p: X = [(os.path.basename(os.path.dirname(f)).split()[-1], [(c, w) for c, w, e, *_ in o if e >= 167]) for f, o in zip(F, p.map(T.log, F, 2))]
    X = [x for x in X if x[1]]; N = [x[0] for x in X]; J = [(t, {i for i, n in enumerate(N) if n == t}) for t in TU] + [('half', set(range(0, len(X), 2)))]
    with Pool(3, init, ([x[1] for x in X],)) as p: R = p.map(job, [j for j in J if j[1]], 1)
    for n, k, a, q, lim in R[:-1]: print(f'     {n}: {k} logs, ' + (f'{a[0]:+.1f} points of lean against the others ({a[1]} rows each); random sets of {k} logs reach {lim:.1f}, as much in {100 * q:.0f} %' if a else 'too few rows'))
    hit = [r[0] for r in R[:-1] if r[3] is not None and r[3] < .05 / 9]; say('V1', len(R) > 8, f'tunes that stand out from random sets: {", ".join(hit) or "none"}'); n, k, a, q, lim = R[-1]; print(f'V2 CONTROL {"holds" if q >= .05 else "FAILED"}: every second log {a[0]:+.1f}, random halves reach {lim:.1f}, as much in {100 * q:.0f} % (5 % asked for). Not counted as a pass: the result is given as "cannot be told".'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
