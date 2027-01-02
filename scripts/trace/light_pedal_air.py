#!/usr/bin/env python3
"""Item 958, second part: does the same light pedal give more air since November?

  Warm, gear in, pedal still for 1 s (within 0.5), 3 to 16 %, rpm within 60.  Cells of one pedal step x 250 rpm.  20.19c only, before and after the change (to 8-22 against 11-20), so the maps are the same; then 20.19e.
  A1  plate at the same pedal and rpm      A2  air at the same pedal and rpm      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'Throttle', 'MAF', 'ECT')])
        except Exception: pass
    for i in range(25, len(R), 5):
        w = R[i - 25:i + 1]; x = R[i]
        if 3 < x[3] < 16 and x[2] > 10 and x[6] > 170 and max(y[3] for y in w) - min(y[3] for y in w) < .5 and max(y[1] for y in w) - min(y[1] for y in w) < 60 and w[-1][0] - w[0][0] < 1.3: o.append((round(x[3] / .392), int(x[1] // 250), x[4], x[5]))
    return o


if __name__ == '__main__':
    S = {'20.19c to 8-22': ['7-29 20.19c', '8-*20.19c'], '20.19c on 11-20': ['11-20 20.19c'], '20.19e': ['11-2* 20.19e', '12-9 20.19e']}; C = {}
    with Pool(6) as p:
        for n, g in S.items():
            C[n] = collections.defaultdict(list); [C[n][a, b].append((t, m)) for o in p.map(log, [f for x in g for f in glob.glob(L + x + '/log[0-9]*.csv')], 1) for a, b, t, m in o]
    b = C['20.19c to 8-22']; r = {}
    for n in list(S)[1:]:
        ks = [k for k in C[n] if len(C[n][k]) >= 10 and len(b.get(k, ())) >= 10]; dt = [md(x[0] for x in C[n][k]) - md(x[0] for x in b[k]) for k in ks]; dm = [100 * (md(x[1] for x in C[n][k]) / md(x[1] for x in b[k]) - 1) for k in ks]; r[n] = md(dt), md(dm); print(f'   {n}: {len(ks)} cells, plate {md(dt):+.1f} points, air {md(dm):+.1f} % (middle half {sorted(dm)[len(dm) // 4]:+.0f} to {sorted(dm)[3 * len(dm) // 4]:+.0f})')
    say('A1', all(v[0] < 0 for v in r.values()), 'plate at the same pedal and rpm: ' + ', '.join(f'{n} {v[0]:+.1f} points' for n, v in r.items())); say('A2', all(abs(v[1]) < 25 for v in r.values()), 'air at the same pedal and rpm: ' + ', '.join(f'{n} {v[1]:+.1f} %' for n, v in r.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
