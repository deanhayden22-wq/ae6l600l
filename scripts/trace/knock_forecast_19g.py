#!/usr/bin/env python3
"""Plan row 1232, item 1232: how much more knock an hour should 20.19g give, if knock goes with the rise of load as in item 1228?

  Rows at load 1.0 and more from 20.18a on, pedal open 0.52 s and more, where the new mid pedal acts: pedal 37 to 66 %, 2600 to 5000 rpm.  Knocks a minute by rise are taken from those rows (FBKC steps; over load 1.25 FBKC answers only while load moves, so this forecasts what the log will show, not what the engine does); then the rise of every row is made 5, 10 and 20 % larger (item 998: 4.4 % more load, 5 % forecast) and the rates are added up again.
  F1  the forecast: knocks in those rows now and with the larger rise      F2  how many hours of driving it takes to see such a change (two counts, 2 standard deviations)      Logs are only read.
"""
import csv, glob, os, sys
from multiprocessing import Pool
OK = []; TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); E = (.02, .05, .1, .2)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC')])
        except Exception: pass
    low = last = -99; L = [x[2] * 60 / max(x[1], 1) for x in R]
    for i in range(1, len(R)):
        b = R[i]; step = b[4] - R[i - 1][4] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last; low = b[0] if b[3] < .5 else low
        if i < 8 or b[0] - low < .52 or not 1 <= L[i] or not 1800 <= b[1] < 5000: continue
        o.append((L[i - 1] - L[i - 8], 37 <= b[3] <= 66 and b[1] >= 2600, ev))
    return o, len(R) * .04 / 3600


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    R = [r for o, _ in Z for r in o]; h = sum(x for _, x in Z); k = lambda d: sum(d >= e for e in E); n = [0] * 5; t = [0.] * 5
    for d, m, ev in R:
        if m: n[k(d)] += ev; t[k(d)] += .04 / 60
    rate = [a / b for a, b in zip(n, t)]; M = [d for d, m, _ in R if m]; ex = lambda g: sum(rate[k(d * g)] for d in M) * .04 / 60; now = ex(1); print('     knocks a minute by rise since 20.18a: ' + ', '.join(f'{a} in {b:.1f} min = {r:.2f}' for a, b, r in zip(n, t, rate)))
    f = {g: ex(g) / now for g in (1.05, 1.1, 1.2)}; say('F1', now > 0, f'{len(M) * .04 / 60:.1f} min of such rows in {h:.1f} h, {sum(ev for _, m, ev in R if m)} knocks seen, {now:.1f} by the rates; with the rise larger by 5, 10, 20 %: ' + ', '.join(f'x {v:.3f}' for v in f.values()))
    a = now / h; need = lambda v: 4 * (a + a * v) / (a * v - a) ** 2 if v > 1 else 1e9; say('F2', True, f'{a:.2f} an hour now; hours of driving with each tune to see the change: ' + ', '.join(f'{need(v):.0f}' for v in f.values())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
