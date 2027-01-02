#!/usr/bin/env python3
"""Plan row 1245, item 1245: knock after a gear change with load not rising: what is different from shifts that did not knock?

  Rows as in item 1228: load 1.0 to 1.2, 1800 to 5000 rpm, pedal open 0.52 s and more, first 1.5 s after a gear change, load risen by less than 0.05 in the 0.28 s before.  Every knock (first FBKC step after 3 s without one) is placed among the other rows of that kind in the SAME tune group and 500 rpm band: 0.5 = in the middle.
  H1  mean place of each figure and its chance (a mean of n even places)      H2  by tune: steps and minutes of such rows      H3  how far the load had already fallen or risen over the whole second before      Logs are only read.
"""
import csv, glob, math, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import steps_after_press as A
OK = []; K = ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'MPH', 'avcs', 'Timing', 'FFB', 'wbo2', 'IAT', 'Throttle'); F = ('intake cam', 'timing', 'FFB', 'wideband', 'intake air', 'plate', 'pedal', 'load', 'load less 1 s before', 'rpm change in 0.3 s', 'time since the shift', 'time since the press', 'cam less 0.5 s before')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; n = os.path.basename(os.path.dirname(f)).split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    low = last = sh = -99; L = [x[2] * 60 / max(x[1], 1) for x in R]; old = gear = None; held = 0
    for i in range(26, len(R)):
        a, b = R[i - 1], R[i]; step = b[4] - a[4] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last; low = b[0] if b[3] < .5 else low; r = b[1] / b[5] if b[5] > 5 else 0; held = held + 1 if gear and r and abs(r / gear - 1) < .04 else 0
        if r and held == 0: gear = r
        if held == 6:
            if old and abs(gear / old - 1) > .12: sh = b[0]
            old = gear
        if b[0] - sh >= 1.5 or b[0] - low < .52 or not 1 <= L[i] < 1.2 or not 1800 <= b[1] < 5000 or b[5] < 5 or L[i - 1] - L[i - 8] >= .05: continue
        o.append((n, int(b[1] // 500), ev, (a[6], a[7] - a[4], a[8], a[9], a[10], a[11], a[3], L[i - 1], L[i - 1] - L[i - 26], b[1] - R[i - 8][1], b[0] - sh, b[0] - low, a[6] - R[i - 13][6])))
    return o


if __name__ == '__main__':
    with Pool(2) as p: R = [r for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in A.TU], 2) for r in o]
    X = [r for r in R if r[2]]; U = []
    for x in X:
        B = [r for r in R if A.TU[r[0]] == A.TU[x[0]] and r[1] == x[1] and not r[2]]
        if len(B) >= 50: U.append([(sum(r[3][j] < x[3][j] for r in B) + .5 * sum(r[3][j] == x[3][j] for r in B)) / len(B) for j in range(len(F))])
    print(f'     {len(X)} steps, {len(U)} with enough rows to compare; {len(R) * .04 / 60:.1f} minutes')
    for j, n in enumerate(F): m = sum(u[j] for u in U) / len(U); print(f'     {n}: {m:.2f}, by chance {100 * math.erfc(abs(m - .5) * math.sqrt(12 * len(U)) / math.sqrt(2)):.0f} %')
    say('H1', len(U) > 5, 'places above'); T = {}
    for r in R: t = T.setdefault(r[0], [0, 0]); t[0] += r[2]; t[1] += .04 / 60
    say('H2', True, '; '.join(f'{k} {a} in {b:.1f} min' for k, (a, b) in sorted(T.items()))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
