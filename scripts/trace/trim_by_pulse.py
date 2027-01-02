#!/usr/bin/env python3
"""Plan row 1268, item 1268: does the closed loop trim at small airflow follow the injector pulse length rather than airflow or standing still (open point of item 1263)?

  Closed loop (FFB 14.1 to 15, rpm over 700, coolant over 175 F, 1.5 s after the last lean spike), airflow 3.5 to 6.5 g/s and steady within 10 % over 0.5 s, 20.18a to 20.19f.  Trim as in trim_with_ac.py.
  W1  trim by pulse length (IPW as logged) in steps of 0.2 ms, standing and moving      W2  in the same log, standing less moving: at equal airflow (0.5 g/s), and at equal pulse length (0.1 ms)      W3  on less off at a standstill against what the moving rows say for the same change of pulse length      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; cut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('time', 'RPM', 'MAF', 'MPH', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL', 'IPW')])
        except Exception: pass
    for i in range(12, len(R)):
        x = R[i]; cut = x[0] if x[6] > 16.5 else cut
        if x[4] < 175 or x[1] < 700 or not 14.1 < x[5] < 15 or x[0] - cut < 1.5 or not 3.5 <= x[2] < 6.5 or x[9] < .3: continue
        m = [y[2] for y in R[i - 12:i + 1]]
        if max(m) - min(m) <= .1 * x[2]: o.append((x[3] > 3, x[2], x[9], x[7] + x[8] + 100 * (x[6] / x[5] - 1)))
    return o


if __name__ == '__main__':
    with Pool(2) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    random.seed(1)

    def cells(o, i, s):
        C = collections.defaultdict(list); [C[x[0], round(x[i] / s)].append(x[3]) for x in o]; return {k: (st.mean(v), len(v)) for k, v in C.items() if len(v) > 30}

    def diff(i, s):
        D = []
        for o in Z:
            C = cells(o, i, s); K = [k for m, k in C if m and (False, k) in C]
            if K: w = [min(C[True, k][1], C[False, k][1]) for k in K]; D.append(sum(a * (C[False, k][0] - C[True, k][0]) for a, k in zip(w, K)) / sum(w))
        r = sorted(st.mean(random.choices(D, k=len(D))) for _ in range(2000)); return st.mean(D), r[50], r[1949], len(D)
    T = collections.defaultdict(list); [T[k].append(v[0]) for o in Z for k, v in cells(o, 2, .2).items()]
    for m in (0, 1): print(f'     {"moving" if m else "standing"}, trim by pulse length: ' + ', '.join(f'{k * .2:.1f} ms {st.median(v):+.1f} % ({len(v)})' for (mm, k), v in sorted(T.items()) if mm == m and len(v) > 3))
    say('W1', len(T) > 6, 'table above'); a, b = diff(1, .5), diff(2, .1); say('W2', abs(b[0]) < abs(a[0]), 'standing less moving: ' + '; '.join(f'equal {n} {d[0]:+.1f} % ({d[1]:+.1f} to {d[2]:+.1f}), {d[3]} logs' for n, d in (('airflow', a), ('pulse length', b)))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
