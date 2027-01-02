#!/usr/bin/env python3
"""Plan row 1253, item 1253: why does every second log differ from the rest in the lean moment (the control that failed in item 1250)?

  Rows and measure of item 1250.  The difference is made again with one log left out at a time, then with every log counting at most 300 rows, then with each log's own mean in place of its rows.
  Q1  how much one log moves the difference      Q2  the same difference with at most 300 rows a log, against 400 random halves      Q3  do the nine tunes still not stand out that way?      Logs are only read.
"""
import collections, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import lean_rise_by_tune as B
OK = []; CAP = 300


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def rows():
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in B.TU]
    with Pool(3) as p: X = [(f, [(c, w) for c, w, e, *_ in o if e >= 167]) for f, o in zip(F, p.map(B.T.log, F, 2))]
    return [x for x in X if x[1]]


def rand(k): n, size = k; r = random.Random(n); d = B.diff(set(r.sample(range(len(B.Z)), size))); return d[0] if d else None


if __name__ == '__main__':
    X = rows(); half = set(range(0, len(X), 2)); B.Z[:] = [x[1] for x in X]; full = B.diff(half)[0]; L = []
    for i in range(len(X)): keep = B.Z[i]; B.Z[i] = []; L.append((full - B.diff(half)[0], os.path.basename(os.path.dirname(X[i][0])) + '/' + os.path.basename(X[i][0])[:-4], len(keep))); B.Z[i] = keep
    L.sort(key=lambda x: -abs(x[0])); N = sorted((len(x[1]) for x in X), reverse=True); print(f'     {len(X)} logs, {sum(N)} rows; the five longest hold {100 * sum(N[:5]) / sum(N):.0f} %'); say('Q1', True, f'every second log: {full:+.2f}; one log left out moves it most: ' + '; '.join(f'{n} ({k} rows) by {d:+.2f}' for d, n, k in L[:4]))
    rnd = random.Random(1); cap = [rnd.sample(x[1], min(CAP, len(x[1]))) for x in X]; B.Z[:] = cap; a = B.diff(half)[0]; names = [os.path.basename(os.path.dirname(x[0])).split()[-1] for x in X]
    with Pool(3, B.init, (cap,)) as p:
        R = [r for r in p.map(rand, [(i, len(half)) for i in range(400)], 20) if r is not None]; q = sum(abs(r) >= abs(a) for r in R) / len(R); say('Q2', q >= .05, f'at most {CAP} rows a log: {a:+.2f}, random halves as much in {100 * q:.0f} %'); T = []
        for t in B.TU:
            s = {i for i, n in enumerate(names) if n == t}; d = B.diff(s) if s else None
            if d and len(s) > 4: V = [r for r in p.map(rand, [(1000 + i, len(s)) for i in range(400)], 20) if r is not None]; T.append((t, d[0], sum(abs(v) >= abs(d[0]) for v in V) / len(V)))
    say('Q3', all(x[2] > .05 / len(T) for x in T), '; '.join(f'{t} {d:+.1f} ({100 * q:.0f} %)' for t, d, q in T)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
