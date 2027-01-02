#!/usr/bin/env python3
"""Plan row 1237, item 1237: why is the mixture lean while load rises: does the injected fuel come late, or does it not all reach the cylinder?

  Rows as in item 1229 (over 50 mph, pedal open 3 s, 2000 to 4000 rpm, 20.18a to 20.19f).  Rising rows are held against steady rows of the same log at the same rpm (100) and the same MANIFOLD PRESSURE (0.5 psi), which is what fills the cylinder.  Fuel per intake stroke = injector time without its dead time (1.0 ms taken off) x FFB, so a richer request does not count as more air.
  W1  logged MAF load and injected fuel at equal rpm and pressure, rising less steady, in %      W2  the same with pressure 0.04 and 0.08 s earlier and later (the pressure sensor may be slow)      W3  wideband against FFB around the row, same rows      W4  the three sums side by side by speed of the rise      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; md = st.median; K = ('time', 'RPM', 'MAF', 'Accelerator', 'IPW', 'FFB', 'wbo2', 'MAP', 'MPH', 'AFC', 'AFL'); SH = (-2, -1, 0, 1, 2); DL = (-3, 0, 3); DEAD = 1.0


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    L = [x[2] * 60 / max(x[1], 1) for x in R]; low = -99; S = {j: collections.defaultdict(list) for j in SH}; D = []
    for i in range(16, len(R) - 12):
        x = R[i]; low = x[0] if x[3] < .5 else low
        if x[8] < 50 or x[0] - low < 3 or not .9 <= L[i] < 1.6 or not 2000 <= x[1] < 4000 or x[9] != 0 or x[4] < 2: continue
        v = (L[i], (x[4] - DEAD) * x[5], *[100 * (R[i + j][6] / x[5] - 1) for j in DL]); d = L[i] - L[i - 7]; b = {j: (int(x[1] // 100), int(R[i + j][7] / .5)) for j in SH}
        if max(L[i - 15:i + 1]) - min(L[i - 15:i + 1]) < .02: [S[j][b[j]].append(v) for j in SH]
        elif d >= .02: D.append((b, 0 if d < .05 else 1 if d < .1 else 2, v))
    for b, k, v in D:
        r = {}
        for j in SH:
            T = S[j][b[j]]
            if len(T) >= 5: m = [md(c[i] for c in T) for i in range(5)]; r[j] = (100 * (v[0] / m[0] - 1), 100 * (v[1] / m[1] - 1), v[2] - m[2], v[3] - m[3], v[4] - m[4])
        if len(r) == 5: o.append((k, r))
    return o


if __name__ == '__main__':
    with Pool(3) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if o]
    R = [x for o in Z for x in o]; say('W1', len(R) > 500, f'{len(R)} rising rows with steady ones to compare, {len(Z)} logs')
    for k, n in enumerate(('0.02 to 0.05', '0.05 to 0.1', 'over 0.1')):
        V = [r for a, r in R if a == k]; m = lambda j, i: md(r[j][i] for r in V); print(f'     load rising {n} in 0.28 s, {len(V)} rows, against steady rows at equal rpm and pressure:')
        for j in SH: print(f'        pressure {j * .04:+.2f} s: MAF load {m(j, 0):+.1f} %, injected fuel (without what FFB asks for) {m(j, 1):+.1f} %')
        print('        wideband leaner than FFB, %: ' + ', '.join(f'{a * .04:+.2f} s {m(0, 2 + i):+.1f}' for i, a in enumerate(DL)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
