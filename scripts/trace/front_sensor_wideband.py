#!/usr/bin/env python3
"""Plan row 735, item 935: the car's own front oxygen sensor (column AFR) against the outside wideband (column wbo2), May to December.

  L1  how far apart when both stand still, by mixture      L2  by month, near 14.7 and when rich      L3  how much later the wideband is, by airflow (mixture changes of closed loop and pulls, best match of the two curves)
  L4  lowest value each of them can show     L5  the difference by airflow (an exhaust leak would show at low flow)
  steady = 1.2 s without the wideband's own warm-up (over 20 with fuel on, item 925), with the wideband moving under 0.4 and the front sensor under 0.5, engine fuelled all the time, coolant over 165 F, from 60 s after the start of the log
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; av = st.fmean
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'wbo2', 'MAF', 'CL/OL')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; idx = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k] or 'nan') if k != 'ECT' else float(q.get(k) or 180) for k in K]
        except Exception: continue
        if v[5] == v[5] and (not R or v != R[-1]): R.append(v)
    o = []; lag = []
    for i in range(1500, len(R) - 31, 15):
        w = R[i:i + 31]
        if w[-1][0] - w[0][0] > 1.6 or any(x[2] <= 0 for x in w) or w[0][3] < 165: continue
        a, b = [x[4] for x in w], [x[5] for x in w]
        if max(a) - min(a) < .5 and max(b) - min(b) < .4 and max(b) < 20: o.append((av(a), av(b), av(x[6] for x in w), av(x[1] for x in w)))
    for i in range(1500, len(R) - 101, 100):                                                                                 # 4 s windows
        w = R[i - 5:i + 125]
        if len(w) < 130 or any(x[2] <= 0 for x in w) or w[-1][0] - w[0][0] > 6 or max(x[6] for x in w) > 1.6 * min(x[6] for x in w): continue
        a = [x[4] for x in w]; b = [x[5] for x in w]
        if st.pstdev(a[:100]) < .15 or max(b) > 17 or max(a) > 17: continue
        best = None
        for s in range(-5, 26):
            x = a[5:100]; y = b[5 + s:100 + s]; mx, my = av(x), av(y); n = sum((p - mx) * (q - my) for p, q in zip(x, y)); d = (sum((p - mx) ** 2 for p in x) * sum((q - my) ** 2 for q in y)) ** .5
            r = n / d if d else 0
            if best is None or r > best[0]: best = (r, s)
        if best[0] > .8 and -5 < best[1] < 25: lag.append((md(x[6] for x in w), best[1] * (w[-1][0] - w[0][0]) / (len(w) - 1)))
    return f[len(LOGS):], o, lag, [x[5] for x in R[1500:] if x[2] > 0 and x[4] < 11.15 and x[5] < 18], min((x[4] for x in R if x[2] > 0), default=99), min((x[5] for x in R if x[2] > 0), default=99)


if __name__ == '__main__':
    fs = [f for f in glob.glob(LOGS + '*20.*/log*.csv')]
    with Pool(8) as p: Z = p.map(log, sorted(fs), 1)
    T = [x + (int(z[0].split('-')[0]),) for z in Z for x in z[1]]; D = lambda q: [x[1] - x[0] for x in q]; pc = lambda v: (sorted(v)[len(v) // 10], sorted(v)[-len(v) // 10])
    print(f'   {len(T)} steady spells in {sum(bool(z[1]) for z in Z)} logs; wideband minus front sensor, by front sensor reading:'); S = {}
    for a, b in ((11, 11.2), (11.2, 11.6), (11.6, 12), (12, 12.5), (12.5, 13), (13, 13.5), (13.5, 14), (14, 14.4), (14.4, 15), (15, 15.6)):
        q = D([x for x in T if a <= x[0] < b])
        if len(q) > 15: S[a] = md(q); print(f'     {a} to {b}: {md(q):+.2f} (8 in 10 from {pc(q)[0]:+.2f} to {pc(q)[1]:+.2f}), {len(q)}')
    say('L1', abs(S[14.4]) < .3, f'near 14.7 they agree within {abs(S[14.4]):.2f} in the middle'); M = {}
    print('   by month: near 14.7 / 12 to 13')
    for m in sorted({x[4] for x in T}):
        a, b = (D([x for x in T if x[4] == m and u <= x[0] < v]) for u, v in ((14.4, 15), (12, 13))); M[m] = md(a) if len(a) > 15 else None, md(b) if len(b) > 15 else None; print(f'     {m:2}: ' + ' / '.join(f'{md(q):+.2f} ({len(q)})' if len(q) > 15 else f'too few ({len(q)})' for q in (a, b)))
    v = [x[0] for x in M.values() if x[0] is not None]; say('L2', max(v) - min(v) < .25, f'near 14.7 the months lie within {max(v) - min(v):.2f} of each other')
    G = [x for z in Z for x in z[2]]; print('   wideband later by, middle: ' + ', '.join(f'{a} to {b} g/s {md(q) * 1000:.0f} ms ({len(q)})' for a, b in ((2, 6), (6, 12), (12, 20), (20, 30), (30, 50), (50, 120)) for q in [[x[1] for x in G if a <= x[0] < b]] if len(q) > 9))
    lo, hi = md(x[1] for x in G if x[0] < 12), md(x[1] for x in G if x[0] > 20); say('L3', lo > hi >= 0, f'{lo * 1000:.0f} ms under 12 g/s, {hi * 1000:.0f} ms over 20')
    fl = sorted(v for z in Z for v in z[3]); say('L4', fl[len(fl) // 10] < 11.14 and md(fl) > 11.2, f'front sensor at its floor (11.14), {len(fl)} rows: the wideband reads {md(fl):.1f} in the middle, 8 in 10 from {fl[len(fl) // 10]:.1f} to {fl[-len(fl) // 10]:.1f}')
    print(f'   lowest readings: front sensor {min(z[4] for z in Z):.2f}, wideband {min(z[5] for z in Z):.2f}'); print('   near 14.7 by airflow: ' + ', '.join(f'{a} to {b} g/s {md(q):+.2f} ({len(q)})' for a, b in ((2, 4), (4, 8), (8, 15), (15, 25), (25, 40), (40, 80)) for q in [D([x for x in T if 14.4 <= x[0] < 15 and a <= x[2] < b])] if len(q) > 15))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
