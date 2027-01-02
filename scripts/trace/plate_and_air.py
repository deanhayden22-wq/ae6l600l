#!/usr/bin/env python3
"""Plan row 799, item 998: does more plate at half pedal bring more air?

  20.19g opens the plate 2 to 7 points more at 37 to 64 % pedal.  Asked of the logs:
  A2  pairs of moments from different presses: same rpm (100), same seconds since the press (0.25); plate 4 to 12 points apart, air within 15 F: load apart by how much      A3  the same by plate      A4  the share of the boost target reached 1 to 3 s after the press by plate      Logs are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; random.seed(2)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; low = lowm = None; k = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, p, pl, mp, tg, atm, du, mph, iat = (float(q[c]) for c in ('time', 'RPM', 'MAF', 'Accelerator', 'Throttle', 'MAP', 'Trgt_Boost', 'ATM(psi)', 'wgdc', 'MPH', 'IAT'))
        except Exception: continue
        if p < 15: low = t; continue
        if low is None or not .4 <= t - low < 3 or not 2400 <= n < 4800 or mph < 8 or not 18 <= pl < 90: continue
        k += 1
        if k % 3 == 0: o.append((n, t - low, du, pl, a * 60 / n, mp, tg + atm, (f, low), iat))
    return o


if __name__ == '__main__':
    with Pool(4) as p: R = [r for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.1*/log[0-9]*.csv')) if '_stale' not in f and not os.path.basename(os.path.dirname(f)).startswith(('4-', '5-'))], 2) for r in o]
    C = collections.defaultdict(list); [C[int(r[0] // 100), int(r[1] / .25)].append(r) for r in R]; B = ((18, 30), (30, 40), (40, 50), (50, 60), (60, 90)); D = collections.defaultdict(list)
    for v in C.values():
        for _ in range(min(4000, len(v) ** 2 // 4)):
            a, b = random.choice(v), random.choice(v)
            if a[7] == b[7] or b[3] - a[3] < 4 or b[3] - a[3] > 12 or abs(a[8] - b[8]) > 15: continue
            m = (a[3] + b[3]) / 2; i = next((i for i, (x, y) in enumerate(B) if x <= m < y), None)
            if i is not None: D[i].append(((b[4] - a[4]) / (b[3] - a[3]) * 5 / a[4] * 100, (b[5] - a[5]) / (b[3] - a[3]) * 5, a[7]))
    print(len(R), 'rows,', len({r[7] for r in R}), 'presses')
    res = {}
    for i, v in sorted(D.items()):
        if len(v) < 40: continue
        P = collections.defaultdict(list); [P[x[2]].append(x) for x in v]; ks = list(P); bs = sorted(md(x[0] for k in random.choices(ks, k=len(ks)) for x in P[k]) for _ in range(200)); res[i] = md(x[0] for x in v), bs[10], bs[189]; print(f'     plate {B[i][0]} to {B[i][1]}: 5 points more go with {res[i][0]:+.1f} % load ({bs[10]:+.1f} to {bs[189]:+.1f}), {md(x[1] for x in v):+.2f} psi ({len(v)} pairs, {len(P)} presses)')
    say('A2', res[0][0] > res[2][0], f'the plate counts for less the further it is open: {res[0][0]:+.1f} % at 18 to 30, {res[2][0]:+.1f} % at 40 to 50'); N = [r for r in R if 2600 <= r[0] and r[1] >= 1 and 41 <= r[3] < 56]; say('A3', len(N) > 300, f'1 to 3 s after the press with 41 to 56 % plate the pressure is {md(r[5] - r[6] for r in N):+.1f} psi against the target, {sum(r[5] > r[6] - 1 for r in N) / len(N):.0%} of the rows within 1 psi of it')
    for lo, hi in B:
        v = [r for r in R if lo <= r[3] < hi and 1 <= r[1]]; 
        if len(v) > 100: print(f'     plate {lo} to {hi}, 1 to 3 s after the press: load {md(r[4] for r in v):.2f}, {md(r[5] - r[6] for r in v):+.1f} psi against the target, duty {md(r[2] for r in v):.0f}, rpm {md(r[0] for r in v):.0f} ({len(v)})')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
