#!/usr/bin/env python3
"""Plan row 737, item 937: what the log column EGT (front sensor resistance in ohms, items 252 and 610) still says about heat, over all logs of the year.

  L1  values over the year      L2  the dip after a pull against the grams of air of the pull      L3  what else makes it dip: the state in the 3 s before every dip to 28 or lower
  L4  how long the sensor takes from over 200 to under 40 ohm after a start, by month and coolant (a tiring heater would take longer)      L5  control: the same dip test at times picked 30 s before each pull
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    c = collections.Counter(); R = []; P = []; W = []; D = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in ('time', 'EGT', 'RPM', 'MAF', 'IPW', 'AFR')] + [float(q.get('ECT') or 'nan')]
        except Exception: continue
        if not R or v != R[-1]: R.append(v); c[v[1]] += 1
    g = 0.; t0 = None; i = 0
    def low(t, a, b):
        k = [x[1] for x in R[max(0, j0(t) - 5):j0(t) + 500] if a <= x[0] - t < b]; return min(k) if len(k) > 20 else None
    T = [x[0] for x in R]
    import bisect
    j0 = lambda t: bisect.bisect_left(T, t) if all(T[k] <= T[k + 1] for k in (0,)) else 0
    for i in range(1, len(R)):
        x = R[i]; dt = x[0] - R[i - 1][0]
        if not 0 < dt < .5: t0 = None; g = 0.; continue
        if x[3] > 100:
            if t0 is None: t0 = x[0]; g = 0.
            g += x[3] * dt
        elif t0 is not None:
            if x[0] - t0 > .8: a, b = low(x[0], 0, 8), low(t0 - 30, 0, 8); P.append((g, x[0] - t0, a, b)) if a and b and b < 60 else None
            t0 = None
        if x[1] <= 28 and R[i - 1][1] > 28 and (not D or x[0] - D[-1][0] > 10):
            w = [y for y in R[max(0, i - 90):i] if x[0] - y[0] < 3]; D.append((x[0], 'after a pull' if max(y[3] for y in w) > 100 else 'after 50 to 100 g/s' if max(y[3] for y in w) > 50 else 'after a fuel cut' if any(y[4] <= 0 for y in w) else 'other'))
    up = None; go = None
    for x in R:
        if x[1] > 200 and x[2] > 400 and up is None: up = x[0]; e = x[6]
        elif up is not None and x[1] < 40:
            if x[0] - up < 120: W.append((x[0] - up, e))
            up = None
        elif x[2] < 100: up = None
    return f[len(LOGS):], c, P, W, [d[1] for d in D]


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, [f for f in sorted(glob.glob(LOGS + '*-*/log*.csv')) if not f[len(LOGS):].startswith('_')], 1)
    c = sum((z[1] for z in Z), collections.Counter()); n = sum(c.values()); warm = sum(v for k, v in c.items() if k < 60); say('L1', sum(v for k, v in c.items() if 30 <= k <= 32) > .9 * warm, f'{n} rows; of the warm ones {sum(v for k, v in c.items() if 30 <= k <= 32) / warm:.1%} at 30 to 32 ohm, {sum(v for k, v in c.items() if k <= 28) / warm:.2%} at 28 or lower; lowest {min(c):g}')
    P = [x for z in Z for x in z[2]]; r = {}
    print('   lowest in the 8 s after a spell over 100 g/s, by grams of air; and 30 s before it:')
    for a, b in ((80, 200), (200, 400), (400, 700), (700, 1200), (1200, 9999)):
        q = [x for x in P if a <= x[0] < b]
        if len(q) > 5: r[a] = md(x[2] for x in q); print(f'     {a} to {b} g: {r[a]:g} (lowest {min(x[2] for x in q):g}), before {md(x[3] for x in q):g}, {len(q)} spells')
    say('L2', min(r.values()) <= max(r.values()) - 1, 'more air, deeper dip'); say('L5', md(x[3] for x in P) - md(x[2] for x in P) >= 1, f'middle {md(x[2] for x in P):g} after, {md(x[3] for x in P):g} before')
    d = collections.Counter(v for z in Z for v in z[4]); print('   dips to 28 or lower start', dict(d.most_common()))
    M = collections.defaultdict(list); [M[int(z[0].split('-')[0]), 'cold' if e < 120 else 'warm' if e == e else 'no coolant column'].append(t) for z in Z for t, e in z[3]]; print('   seconds from start to under 40 ohm, by month: ' + ', '.join(f'{k[0]} {k[1]} {md(v):.0f} ({len(v)})' for k, v in sorted(M.items())))
    q = [md(v) for k, v in M.items() if k[1] == 'warm' and len(v) >= 5]; say('L4', len(q) > 1 and max(q) - min(q) < 6, f'warm starts: {min(q):.0f} to {max(q):.0f} s in all months')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
