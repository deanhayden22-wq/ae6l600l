#!/usr/bin/env python3
"""Plan row 753, item 953: how steady is the warm idle over the year?

  Idle = standing, pedal 0, rpm 600 to 1000, coolant 176 F and more (May logs have no coolant: 10 min after the start of the log instead), 20 s pieces, the first 10 s of a stand left out.
  In each piece: spread (standard deviation) of rpm, its middle, manifold pressure, airflow, injector time; and the quick part: rpm change from one log row to the next.
  W1  by day      W2  drift of the spread over the year      W3  air the idle needs, by rpm step (the compressor lifts the target)      W4  dips of 75 rpm and more per hour of idle      W5  a planted miss (one 40 rpm drop a second on the last day) is found      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(a):
    f, plant = a; R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'MAP', 'MAF', 'IPW')] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    o = []; s = 0; d = f[len(L):].split('/')[0].split()[0]
    while s < len(R):
        if R[s][2] >= .5 or R[s][3] > 0: s += 1; continue
        e = s
        while e < len(R) and R[e][2] < .5 and R[e][3] == 0 and (e == s or R[e][0] - R[e - 1][0] < .2): e += 1
        for i in range(s + 250, e - 500, 500):
            w = R[i:i + 500]; hot = md(x[7] for x in w) >= 176 if w[0][7] == w[0][7] else w[0][0] - R[0][0] > 600; v = [x[1] - (40 if plant and k % 25 < 2 else 0) for k, x in enumerate(w)]; m = md(v)
            if hot and 600 < m < 1000 and 500 < min(v) and max(v) < 1300: o.append((d, m, st.pstdev(v), st.pstdev(b - a for a, b in zip(v, v[1:])), md(x[4] for x in w), st.fmean(x[5] for x in w), md(x[6] for x in w), m - min(v)))
        s = max(e, s + 1)
    return o


key = lambda d: int(d.split('-')[0]) + int(d.split('-')[1]) / 31
if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(6) as p:
        A = [x for o in p.map(log, [(f, 0) for f in fs], 1) for x in o]; D = collections.defaultdict(list); [D[x[0]].append(x) for x in A]; D = {d: v for d, v in D.items() if len(v) >= 6}; last = max(D, key=key); W = [x for o in p.map(log, [(f, 1) for f in fs if f[len(L):].startswith(last + ' ')], 1) for x in o]
    print('   day: pieces of 20 s, rpm, spread, row to row, MAP psi, airflow g/s, injector ms')
    for d in sorted(D, key=key): print(f'     {d:6} {len(D[d]):4}  {md(x[1] for x in D[d]):.0f}  {md(x[2] for x in D[d]):5.1f}  {md(x[3] for x in D[d]):5.1f}  {md(x[4] for x in D[d]):.2f}  {md(x[5] for x in D[d]):.2f}  {md(x[6] for x in D[d]):.2f}')
    s = {d: md(x[2] for x in v) for d, v in D.items()}; q = {d: md(x[3] for x in v) for d, v in D.items()}; say('W1', max(s.values()) < 30, f'{len(A)} pieces, {len(A) / 180:.1f} h; spread of the days {min(s.values()):.0f} to {max(s.values()):.0f} rpm')
    a = md(v for d, v in s.items() if key(d) < 7.5); b = md(v for d, v in s.items() if key(d) > 11); say('W2', b < 1.5 * a, f'spread May to mid July {a:.1f} rpm, November and December {b:.1f}; row to row {md(v for d, v in q.items() if key(d) < 7.5):.1f} and {md(v for d, v in q.items() if key(d) > 11):.1f}')
    T = []; print('   rpm step: airflow g/s, MAP psi: before mid July / mid July to August / November on')
    for r in (700, 750, 800, 850): c = [[x for x in A if abs(x[1] - r) < 15 and lo <= key(x[0]) < hi] for lo, hi in ((0, 7.5), (7.5, 10), (10, 13))]; print(f'     {r}: ' + ' / '.join(f'{md(x[5] for x in v):.2f} {md(x[4] for x in v):.2f} ({len(v)})' if len(v) > 5 else '-' for v in c)); T += [md(x[5] for x in c[2]) / md(x[5] for x in c[0])] if len(c[0]) > 5 and len(c[2]) > 5 else []
    say('W3', all(.8 < x < 1.25 for x in T) and T, f'airflow at the same rpm, November on against before mid July: {", ".join(f"{100 * (x - 1):+.0f} %" for x in T)}')
    dip = {n: sum(x[7] >= 75 for x in v) / (len(v) / 180) for n, v in (('before mid July', [x for x in A if key(x[0]) < 7.5]), ('mid July to August', [x for x in A if 7.5 <= key(x[0]) < 10]), ('November on', [x for x in A if key(x[0]) > 10]))}; say('W4', dip['November on'] < 2 * max(dip['before mid July'], 5), 'pieces with a dip of 75 rpm or more, per hour: ' + ', '.join(f'{k} {v:.0f}' for k, v in dip.items()))
    say('W5', md(x[3] for x in W) > 1.5 * q[last], f'planted miss on {last}: row to row {q[last]:.1f} becomes {md(x[3] for x in W):.1f}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
