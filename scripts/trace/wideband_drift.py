#!/usr/bin/env python3
"""Plan row 783, item 983: has the wideband drifted?

  In a long fuel cut the exhaust is plain air, whatever the tune.  A wideband that ages reads something else there.  Front sensor and `wbo2` in cuts of 2 s and more, rows from 1.5 s on, warm, 60 s after a start.
  D1  what both read in air, by month      D2  does it depend on speed or air temperature      D3  how fast it gets there: seconds from the cut to half way, by month (a dirty sensor is slow)      D4  the other end: wideband against the front sensor at 14.7 in closed loop, by month
  D5  how far the reading may be off at 11 to 15 AFR, from D1 and D4      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; c = []; d = os.path.basename(os.path.dirname(f)); m = int(d.split('-')[0]); t0 = None; s = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'wbo2', 'AFR', 'IPW', 'AFC', 'IAT', 'MAF')])
        except Exception: pass
    for i in range(30, len(R)):
        x = R[i]
        if x[1] < 260: t0 = x[0]
        if t0 is not None and x[0] - t0 < 60: s = None; continue
        if x[5] == 0:
            if s is None: s = i
        else:
            if s is not None and x[0] - R[s][0] > 2 and R[s][1] > 900:
                w = [y for y in R[s:i] if y[0] - R[s][0] > 1.5]; a = R[s - 1][3]; e = md(y[3] for y in w); h = next((y[0] - R[s][0] for y in R[s:i] if y[3] > (a + e) / 2), None)
                if a < 16: o.append((m, d, e, md(y[4] for y in w), h, x[2], x[7]))
            s = None
            if x[6] and i % 25 == 0 and abs(x[4] - 14.7) < .12 and x[2] > 10 and max(y[8] for y in R[i - 12:i]) < 1.06 * min(y[8] for y in R[i - 12:i]): c.append((m, x[3], x[8]))
    return o, c


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    E = [e for o, c in Z for e in o]; C = [e for o, c in Z for e in c]; M = sorted({e[0] for e in E}); g = {m: [e for e in E if e[0] == m] for m in M}; a = {m: md(e[2] for e in v) for m, v in g.items()}; q = lambda v, k: sorted(v)[int(len(v) * k)]
    say('D1', len(E) > 200, 'in air, wideband (front sensor) by month: ' + ', '.join(f'{m} {a[m]:.2f} [{q([e[2] for e in v], .1):.2f} to {q([e[2] for e in v], .9):.2f}] ({md(e[3] for e in v):.2f}; {len(v)})' for m, v in g.items())); h = lambda j, n: n + ' ' + ', '.join(f'{md(e[j] for e in w):.0f}: {md(e[2] for e in w):.2f}' for w in (lambda z: (z[:len(z) // 3], z[len(z) // 3:-len(z) // 3], z[-len(z) // 3:]))(sorted(E, key=lambda e: e[j])))
    say('D2', len(E) > 200, '; '.join((h(5, 'mph'), h(6, 'air F')))); t = {m: md(e[4] for e in v if e[4] is not None) for m, v in g.items()}; say('D3', max(t.values()) < .8, 'half way after, s: ' + ', '.join(f'{m} {v:.2f}' for m, v in t.items())); w = {m: [e[1] for e in C if e[0] == m] for m in M}; say('D4', len(C) > 500, 'wideband where the front sensor reads 14.7: ' + ', '.join(f'{m} {md(v):.2f} ({len(v)})' for m, v in w.items() if len(v) > 20))
    d = {m: (a[m] - a[M[0]], md(w[m]) - md(w[M[0]])) for m in M if len(w[m]) > 20}; say('D5', max(abs(v) for x in d.values() for v in x) < .25, 'change since the first month, in air and at 14.7: ' + ', '.join(f'{m} {x:+.2f} {y:+.2f}' for m, (x, y) in d.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
