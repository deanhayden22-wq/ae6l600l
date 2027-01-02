#!/usr/bin/env python3
"""Plan row 754, item 954: how quick is the front oxygen sensor?

  After an overrun cut of 1.5 s or more both sensors stand on pure air (over 19.5).  When fuel comes back they fall through 14.7.
  delay = injector time over 0 until the reading passes 17.5 (gas travel and sensor).   fall = from 19 to 15 (the speed limit of the ECU, item 239, not the sensor), times between log rows by straight lines.   Front sensor = AFR, outside wideband = wbo2.
  Same airflow only: 6 to 14 g/s over the first half second, no new cut for 1.5 s.
  F1  front sensor delay and fall, by month      F2  the same for the wideband      F3  delay by airflow (gas travel)      F4  front sensor against wideband, drift      F5  a lag of 0.1 s put on the LOGGED reading is found (a real sensor lag up to 0.2 s is hidden by the ECU speed limit: front_sensor_speed_limit.py)      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def cross(W, k, v):
    for a, b in zip(W, W[1:]):
        if a[k] > v >= b[k]: return a[0] + (b[0] - a[0]) * (a[k] - v) / (a[k] - b[k])


def log(a):
    f, lag = a; R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'IPW', 'AFR', 'wbo2', 'MAF', 'RPM')])
        except Exception: pass
    if lag:
        y = R[0][2]
        for i in range(1, len(R)): y += (R[i][2] - y) * min(1, (R[i][0] - R[i - 1][0]) / lag); R[i][2] = y
    for i in range(40, len(R) - 40):
        if R[i][1] > 0 and all(x[1] == 0 for x in R[i - 36:i]) and R[i][0] - R[i - 36][0] < 2:
            W = R[i - 1:i + 39]
            if W[-1][0] - W[0][0] > 1.8 or min(x[1] for x in W[1:]) == 0 or R[i - 1][2] < 19.4 or R[i - 1][3] < 19: continue
            r = [int(f[len(L):].split('-')[0]), st.fmean(x[4] for x in W[1:13]), R[i][5]]
            for k in (2, 3): c = [cross(W, k, v) for v in (19, 17.5, 15)]; r += [c[1] - R[i][0], c[2] - c[0]] if None not in c else [None, None]
            o.append(r)
    return o


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(6) as p: A = [x for o in p.map(log, [(f, 0) for f in fs], 1) for x in o]; m1 = max(x[0] for x in A); S = [x for o in p.map(log, [(f, .1) for f in fs if f[len(L):].startswith(f'{m1}-')], 1) for x in o]
    use = lambda Q: [x for x in Q if 6 <= x[1] < 14 and None not in x]; B = use(A); M = collections.defaultdict(list); [M[x[0]].append(x) for x in B]; M = {m: v for m, v in sorted(M.items()) if len(v) >= 12}
    print(f'   {len(A)} ends of cuts, {len(B)} used.  month: number, front delay, fall; wideband delay, fall (s)')
    for m, v in M.items(): print(f'     {m:2}: {len(v):4}  {md(x[3] for x in v):.3f} {md(x[4] for x in v):.3f}   {md(x[5] for x in v):.3f} {md(x[6] for x in v):.3f}')
    g = lambda k: {m: md(x[k] for x in v) for m, v in M.items()}; dr = lambda d: d[max(d)] - d[min(d)]; fa, wa, de, wd = g(4), g(6), g(3), g(5)
    say('F1', len(M) > 2 and max(fa.values()) < .3 and dr(fa) < .05, f'front sensor: fall {min(fa.values()):.2f} to {max(fa.values()):.2f} s, first to last month {dr(fa):+.3f}; delay {dr(de):+.3f}'); say('F2', abs(dr(wa)) < .05, f'wideband: fall {min(wa.values()):.2f} to {max(wa.values()):.2f} s, first to last month {dr(wa):+.3f}; delay {dr(wd):+.3f}')
    T = []; print('   airflow g/s: number, front delay, wideband delay')
    for a, b in ((6, 8), (8, 10), (10, 12), (12, 16), (16, 30)):
        v = [x for x in A if a <= x[1] < b and None not in x]
        if len(v) >= 10: T.append(md(x[3] for x in v)); print(f'     {a}-{b}: {len(v):4}  {T[-1]:.3f}  {md(x[5] for x in v):.3f}')
    say('F3', T[0] > T[-1], f'delay {T[0]:.2f} s at 6 to 8 g/s, {T[-1]:.2f} at the highest airflow'); z = {m: md(x[3] - x[5] for x in v) for m, v in M.items()}; say('F4', abs(dr(z)) < .06, 'front minus wideband delay by month: ' + ', '.join(f'{m}: {v:+.2f}' for m, v in z.items()))
    l = max(M); v = md(x[4] for x in use(S)) - fa[l]; w = md(x[3] for x in use(S)) - de[l]; say('F5', w > .05, f'planted lag of 0.1 s in month {l}: fall {v:+.2f} s, delay {w:+.2f} s'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
