#!/usr/bin/env python3
"""Plan row 1284, item 1284: does the clutch slip under load?

  C1  rpm / mph in 3rd, 4th and 5th gear at load 2.0 and more against load 0.3 to 1.2 in the same gear and log, steady gear for 1 s, by month; a slipping clutch lifts it, most in 5th gear where the engine pulls hardest on it for the longest      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
GE = {3: 82, 4: 62, 5: 38}


def log(f):
    R = []; S = collections.defaultdict(lambda: ([], [])); run = 0; g0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('RPM', 'MPH', 'MAF', 'Accelerator')])
        except (KeyError, TypeError, ValueError): pass
    for i, (r, v, m, a) in enumerate(R):
        g = next((k for k, z in GE.items() if v > 15 and abs(r / v / z - 1) < .08), None); run = run + 1 if g and g == g0 else 0; g0 = g; L = m * 60 / max(r, 1)
        if run > 25 and a > 5 and abs(r - R[i - 12][0]) < 900:
            if L >= 2: S[g][1].append(r / v)
            elif .3 < L < 1.2 and v > 30: S[g][0].append(r / v)
    return os.path.basename(os.path.dirname(f)), {g: (100 * (st.median(b) / st.median(a) - 1), len(b)) for g, (a, b) in S.items() if len(a) > 200 and len(b) > 25}


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/log[0-9]*.csv'))) if '_stale' not in f], 2)
    top = 0
    for g in GE:
        D = collections.defaultdict(list); [D[int(d.split('-')[0])].append(s[g]) for d, s in Z if g in s and d.split('-')[0].isdigit()]; top = max([top] + [st.median(x[0] for x in v) for v in D.values()])
        print(f'     gear {g}, rpm per mph at high load over low load, by month: ' + ', '.join(f'{m}: {st.median(x[0] for x in v):+.1f} % ({len(v)} logs, {sum(x[1] for x in v) * .04:.0f} s)' for m, v in sorted(D.items())))
    ok = top < 2; print('C1', 'PASS' if ok else 'FAIL', f'highest month {top:.1f} %; a slipping clutch would show several percent, and more with time'); print('ALL PASS' if ok else 'FAIL', 1); sys.exit(not ok)
