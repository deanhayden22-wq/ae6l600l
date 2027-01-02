#!/usr/bin/env python3
"""Plan row 744, item 944: why fuel use jumps at 80 mph.  5 s windows, warm, 5th gear, speed steady within 1.9 mph, all logs with a tune number.

  fuel g/mile = airflow / mixture per mile; the part for the work = airflow / 14.7; the part for rich running = the rest.
  L1  both parts by speed      L2  the work part against one smooth line a + b x speed squared      L3  the same step inside single logs (same day, road and wind)
  L4  what the drag of the air and the tyres asks for, from rough car data      L5  the rich part at 75 to 95 mph with the open loop map of 20.19g in place of the one driven      Logs are only read.
"""
import csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
from lean_step_on_car import G
from open_loop_light_load import MAP, TH
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; av = st.fmean; W = 125; GAL = 2820.
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'wbo2', 'MPH')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; S = []; n = re.search(r'20\.\d+[a-g]?', f).group()
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) if k != 'ECT' else float(q.get(k) or 180) for k in K])
        except Exception: pass
    mix = lambda x: x[8] if x[4] < 11.3 and 9 < x[8] < 12.5 else min(x[4], 16.5)
    for i in range(0, len(R) - W, W):
        w = R[i:i + W]; v = [x[9] for x in w]
        if w[-1][0] - w[0][0] > 5.6 or max(v) - min(v) > 1.9 or min(v) < 55 or w[0][3] < 165 or not 38 < av(x[1] for x in w) / av(v) < 42: continue
        on = [x for x in w if x[2] > 0]; h = 3600 / av(v) / W; e = lambda m: h * sum(x[6] / 14.7 * g for x in on for z in [MAP[m](60 * x[6] / x[1] * G(x[7] / .01933677, x[1]), x[1])] for g in [z if z >= TH[m] else 0])
        S.append((av(v), h * sum(x[6] / 14.7 for x in on), h * sum(x[6] / mix(x) for x in on), sum(x[5] != 8 for x in w) / W, e(n), e('20.19g')))
    return f[len(LOGS):], S


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.*/log*.csv')), 1)
    T = [r for _, s in Z for r in s]; E = range(60, 95, 5); B = {a: [r for r in T if a <= r[0] < a + 5] for a in E}; c = lambda q, k: av(r[k] for r in q)
    print('   mph: g/mile for the work, for rich running, mpg, share of time in open loop, windows'); [print(f'     {a}-{a + 5}: {c(q, 1):5.1f} {c(q, 2) - c(q, 1):+5.1f}  {GAL / c(q, 2):4.1f}  {c(q, 3):4.0%}  {len(q)}') for a, q in B.items()]
    w, r = c(B[80], 1) - c(B[75], 1), c(B[80], 2) - c(B[80], 1) - c(B[75], 2) + c(B[75], 1); say('L1', w > 3 * r > 0, f'from 75-80 to 80-85 mph: {w + r:+.1f} g/mile, {w:.1f} for the work and {r:.1f} for rich running')
    P = [(c(q, 0) ** 2, c(q, 1), len(q)) for a, q in B.items() if a >= 65]; X, Y = [x[0] for x in P], [x[1] for x in P]; b, a = st.linear_regression(X, Y); res = [y / (a + b * x) - 1 for x, y in zip(X, Y)]
    say('L2', max(map(abs, res)) < .04, f'one line {a:.0f} + {b * 1e4:.1f} x (mph / 100) squared fits within {max(map(abs, res)):.1%}: ' + ' '.join(f'{x:+.1%}' for x in res) + ' from 65 mph on')
    o = []
    for f, s in Z:
        u, v = [[x for x in s if k <= x[0] < k + 5] for k in (75, 80)]
        if min(len(u), len(v)) >= 8: o.append((c(v, 1) / c(u, 1) - 1, min(len(u), len(v))))
    m = sum(x * n for x, n in o) / sum(n for _, n in o); say('L3', 0 < m < .13, f'same log, {len(o)} logs: work per mile {m:+.1%} (middle {st.median(x for x, _ in o):+.1%}), single logs {min(o)[0]:+.0%} to {max(o)[0]:+.0%}')
    F = lambda mph: .5 * 1.2 * .8 * (mph * .44704) ** 2 + .011 * 1550 * 9.81; lo, hi = c(B[75], 0), c(B[80], 0); d = F(hi) / F(lo) - 1; say('L4', .05 < d < .13, f'drag area 0.8 m2, 1550 kg, rolling 0.011 (assumed): force {d:+.1%}; with a third of the fuel for the engine itself {d * .67:+.1%}')
    q = [r for r in T if r[0] >= 75]; n, g = c(q, 4) / c(q, 1), c(q, 5) / c(q, 1); say('L5', g < n, f'75 mph and up: the maps driven ask for {n:.1%} extra fuel, the map of 20.19g for {g:.1%}, measured {c(q, 2) / c(q, 1) - 1:.1%}: {GAL / c(q, 2):.1f} mpg would be about {GAL / (c(q, 2) - c(q, 4) + c(q, 5)):.1f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
