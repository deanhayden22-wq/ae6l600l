#!/usr/bin/env python3
"""Plan row 750, item 950: does the clutch hold?

  ratio = rpm / mph.  In one gear it is a fixed number; a slipping clutch lifts it.  The speed reading comes late, so the ratio is also lifted while the car gains speed: that part is lag x (rate at which rpm grows), fitted on rows without boost and taken off.
  Gears by ratio: 5th 36-44, 4th 56-68, 3rd 76-90, 2nd 94-110 (item 484).  A row counts when the ratio has stayed in its gear for 0.6 s before and after.
  C1  lag of the speed reading      C2  what is left in rows over 24 psi absolute, by gear: middle and 99 % point      C3  the same by month      C4  the same by airflow per rpm (torque)
  C5  longest run of rows more than 2 % high, with boost      C6  a planted slip of 3 % in the pulls of one month is found      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; GEAR = {5: (36, 44), 4: (56, 68), 3: (76, 90), 2: (94, 110)}
MON = {'April': 4}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'MAP', 'MAF')])
        except Exception: pass
    o = []; m = f[len(L):].split('/')[0]; m = MON.get(m) or int(m.split('-')[0]); g = [0] * len(R)
    for i, x in enumerate(R):
        if x[2] > 12 and x[1] > 1400: g[i] = next((k for k, (a, b) in GEAR.items() if a <= x[1] / x[2] <= b), 0)
    run = [0] * len(R)
    for i in range(1, len(R)): run[i] = run[i - 1] + 1 if g[i] and g[i] == g[i - 1] and R[i][0] - R[i - 1][0] < .1 else 0
    for i in range(20, len(R) - 20):
        if run[i] > 15 and run[i + 15] == run[i] + 15 and (R[i][3] > 24 or i % 5 == 0):
            a, b = R[i - 12], R[i + 12]; o.append((m, g[i], R[i][1] / R[i][2], (b[1] - a[1]) / (b[0] - a[0]) / R[i][1], R[i][3], 60 * R[i][4] / R[i][1], R[i][0], R[i][1]))
    return f[len(L):], o


def fit(P):
    """ratio = c (1 + lag * growth): least squares"""
    n = len(P); mx = sum(p[3] for p in P) / n; my = sum(p[2] for p in P) / n; b = sum((p[3] - mx) * (p[2] - my) for p in P) / sum((p[3] - mx) ** 2 for p in P); return my - b * mx, b / (my - b * mx)


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) + sorted(glob.glob(L + 'April/**/log[0-9]*.csv', recursive=True)) if '_stale' not in f]
    with Pool(6) as p: Z = p.map(log, fs, 1)
    A = [(f, *r) for f, o in Z for r in o]; by = collections.defaultdict(list); [by[r[2], r[1]].append(r[1:]) for r in A if r[5] < 15]; C = {}; lag = []
    for g in GEAR:
        for m in range(4, 13):
            q = by.get((g, m), [])
            if len(q) > 400: C[g, m] = fit(q)
        v = [C[k][1] for k in C if k[0] == g]; lag.append(md(v)); print(f'   gear {g}: rpm per mph {min(C[k][0] for k in C if k[0] == g):.2f} to {max(C[k][0] for k in C if k[0] == g):.2f} between the months, lag {md(v):.2f} s')
    say('C1', max(lag) < 1, 'speed reading late by ' + ', '.join(f'{x:.2f}' for x in lag) + ' s in gears 5, 4, 3, 2')
    B = [(r[0], r[1], r[2], r[6], r[7], 100 * (r[3] / (C[r[2], r[1]][0] * (1 + C[r[2], r[1]][1] * r[4])) - 1), r[8]) for r in A if r[5] > 24 and (r[2], r[1]) in C]; q = lambda v, f: sorted(v)[int(f * (len(v) - 1))]
    print('   rows over 24 psi absolute: gear, rows, % over the gear ratio: middle, 99 % point, highest'); ok = []
    for g in GEAR: v = [b[5] for b in B if b[2] == g]; ok.append(abs(md(v)) < 1); print(f'     {g}: {len(v):5}  {md(v):+.2f}  {q(v, .99):+.2f}  {max(v):+.2f}')
    say('C2', all(ok), 'middle within 1 % of the ratio of light driving in every gear'); M = {}
    for m in range(4, 13): v = [b[5] for b in B if b[1] == m and b[2] > 2]; M.update({m: md(v)} if len(v) > 60 else {})
    say('C3', len(M) > 3 and max(M.values()) - min(M.values()) < 1, 'by month, gears 3 to 5: ' + ', '.join(f'{m}: {v:+.2f} %' for m, v in M.items()))
    T = []; print('   air per turn (g/rev x 60/rpm units of load), gears 3 to 5: rows, middle, 99 %')
    for a, b in ((1.5, 2.5), (2.5, 3), (3, 3.5), (3.5, 5)):
        v = [x[5] for x in B if a <= x[3] < b and x[2] > 2]
        if len(v) > 40: T.append(md(v)); print(f'     {a}-{b}: {len(v):5}  {md(v):+.2f}  {q(v, .99):+.2f}')
    say('C4', max(T) - min(T) < 1, f'from the lowest to the highest torque the middle moves by {T[-1] - T[0]:+.2f} %')
    def longest(B):
        best = (0,); s = None; last = None
        for b in B:
            if b[5] > 2 and b[2] > 2:
                if s and last and b[0] == last[0] and b[4] - last[4] < .1: pass
                else: s = b
                last = b; best = max(best, (round(b[4] - s[4], 2), b[0], b[2], round(b[6])))
        return best
    w = longest(B); say('C5', w[0] < .5, f'longest time over 2 %: {w}')
    mm = max(M); v = md([b[5] + 3 for b in B if b[1] == mm and b[2] > 2]); w = longest([(*b[:5], b[5] + 3, b[6]) if b[1] == mm else b for b in B]); say('C6', v - md(list(M.values())) > 1 and w[0] >= .5, f'planted 3 % in month {mm}: middle {v:+.2f} %, longest {w[0]} s')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
