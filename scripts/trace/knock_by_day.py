#!/usr/bin/env python3
"""Plan row 1203, item 1203: do some days or tanks knock more than others, beyond chance?

  Event = first FBKC step after 3 s without one, load 1.0 and more, 2200 to 5000 rpm.  Expected for a drive = its seconds in each box of rpm (400) and load (0.2) x the rate of its tune group there (older than 20.18, 20.18, 20.18a to 20.19b, 20.19c, 20.19e and f).
  Y1  days with events and expected      Y2  spread of events against expected over logs and days: chi square against 2,000 draws by chance      Y3  how much a day can differ: the spread left after chance      Y4  days with too many, one by one: chance of that many      Logs are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; random.seed(4)
GR = {'20.18': 1, '20.18a': 2, '20.19': 2, '20.19b': 2, '20.19c': 3, '20.19e': 4, '20.19f': 4}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    c = collections.defaultdict(lambda: [0, 0]); p = None; last = -9; d = os.path.basename(os.path.dirname(f)); t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, fb = (float(q[k]) for k in ('time', 'RPM', 'MAF', 'FBKC'))
        except Exception: continue
        if p is not None and t < last - 1: last = -9
        ev = p is not None and fb - p < -.9; new = ev and t - last > 3; last = t if ev else last; p = fb; l = a * 60 / max(n, 1)
        if 2200 <= n < 5000 and 1 <= l < 3.4: b = c[int(n // 400), min(int(l / .2), 12)]; b[0] += 1; b[1] += new
    return d.split()[0], GR.get(d.split()[-1], 0), {k: tuple(v) for k, v in c.items()}, os.path.basename(f)


def draw(m):
    if m > 30: return max(0, round(random.gauss(m, math.sqrt(m))))
    k, p, e = 0, random.random(), math.exp(-m)
    while p > e: k += 1; p *= random.random()
    return k


if __name__ == '__main__':
    with Pool(4) as p: R = [r for r in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2) if r[2]]
    T = collections.defaultdict(lambda: [0, 0])
    for d, g, c, f in R:
        for k, (a, b) in c.items(): T[g, k][0] += a; T[g, k][1] += b
    def table(key):
        o = collections.defaultdict(lambda: [0, 0., 0.])
        for r in R:
            x = o[key(r)]
            for k, (a, b) in r[2].items(): x[0] += b; x[1] += a * T[r[1], k][1] / T[r[1], k][0]; x[2] += a * .04 / 60
        return o
    chi = lambda v: sum((a - e) ** 2 / e for a, e in v if e > .3); dy = table(lambda r: (r[0], r[1])); lg = table(lambda r: (r[0] + ' ' + r[3], r[1])); say('Y1', sum(v[0] for v in dy.values()) > 100, f'{sum(v[0] for v in dy.values())} events, {len(R)} logs, {len(dy)} days')
    for (d, g), v in sorted(dy.items(), key=lambda x: (x[0][1], [int(y) if y.isdigit() else 0 for y in x[0][0].split('-')])): P = 1 - sum(math.exp(-v[1]) * v[1] ** i / math.factorial(i) for i in range(v[0])); print(f'     {d:6} group {g}: {v[0]:3} events, {v[1]:5.1f} expected, {v[2]:5.1f} min' + (f'   chance of so many {P:.3f}' if P < .05 else ''))
    for n, t in (('days', dy), ('logs', lg), ('days from 20.18 on', {k: x for k, x in dy.items() if k[1]}), ('logs from 20.18 on', {k: x for k, x in lg.items() if k[1]}), ('days from 20.18 on without 8-8', {k: x for k, x in dy.items() if k[1] and k[0] != '8-8'})):
        v = [(x[0], x[1]) for x in t.values()]; c = chi(v); k = sum(e > .3 for a, e in v); z = sorted(chi([(draw(e), e) for a, e in v]) for _ in range(2000)); s2 = max(0, sum((a - e) ** 2 - e for a, e in v) / sum(e * e for a, e in v)); say('Y2 ' + n, k > 10, f'chi square {c:.0f} over {k}, by chance {z[100]:.0f} to {z[1899]:.0f}; chance of more {sum(x >= c for x in z) / 2000:.3f}; spread left after chance: +-{math.sqrt(s2):.0%} of the rate')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
