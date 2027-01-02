#!/usr/bin/env python3
"""Plan row 776, item 976: how long does rpm hang after a lift for a gear change?

  A lift with the clutch in: pedal to 0 over 12 mph, then rpm per mph leaves every gear line.  The fall is looked at from the moment rpm leaves its gear (3 % off) until the pedal goes down again or 1.2 s.  No clutch switch is logged.
  R1  how many, and the fall in rpm per second      R2  by rpm at the lift      R3  by tune      R4  what holds it: fuel (injector time), air (airflow per rpm), plate during the fall      R5  the tunes apart: fuel off all through the fall, and not
  R6  what the next gear asks: fall needed for 1-2, 2-3, 3-4 at the usual shift rpm, and the time it takes      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; G = {1: 187, 2: 101.4, 3: 82.9, 4: 61.75, 5: 39.55}; mon = lambda f: (lambda a: int(a[0]) + int(a[1].split()[0]) / 31)(os.path.basename(os.path.dirname(f)).split('-'))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; d = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'Throttle', 'MAF', 'IPW', 'MAP', 'Timing')])
        except Exception: pass
    for i in range(10, len(R) - 45):
        if R[i][3] < .5 <= R[i - 1][3] and R[i][2] > 12:
            x = R[i]; g = next((g for g, k in G.items() if abs(x[1] / x[2] / k - 1) < .04), None)
            if g is None or R[i + 40][0] - x[0] > 2: continue
            e = next((j for j in range(1, 40) if R[i + j][3] > .5), 40); off = next((j for j in range(1, e) if abs(R[i + j][1] / max(R[i + j][2], 1) / G[g] - 1) > .03), None)
            if off is None or e - off < 6 or R[i + off][1] > x[1] * 1.03 + 100: continue
            a, b = R[i + off], R[i + min(e - 1, off + 15)]; w = R[i + off:i + min(e, off + 16)]
            if b[0] - a[0] < .2 or b[1] >= a[1]: continue
            o.append((mon(f), f, g, x[1], (b[1] - a[1]) / (b[0] - a[0]), md(y[6] for y in w), md(y[5] / y[1] * 1000 for y in w), md(y[4] for y in w), a[0] - x[0], next((R[i + j][0] - x[0] for j in range(1, 40) if R[i + j][1] < x[1] - 400), None), md(y[7] for y in w), next((R[i + j][0] - x[0] for j in range(0, 40) if R[i + j][6] == 0), None), sum(y[6] == 0 for y in w) / len(w), os.path.basename(os.path.dirname(f)).split()[-1]))
    return o


if __name__ == '__main__':
    with Pool(6) as p: E = [e for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for e in o]
    q = lambda v, k: sorted(v)[int(len(v) * k)]; F = [-e[4] for e in E]; say('R1', len(E) > 300, f'{len(E)} gear changes with the clutch in; rpm falls by {md(F):.0f} a second in the middle ({q(F, .1):.0f} to {q(F, .9):.0f}); it starts {md(e[8] for e in E):.2f} s after the pedal')
    for a in range(1600, 5200, 400):
        v = [e for e in E if a <= e[3] < a + 400]
        if len(v) > 15: print(f'     from {a}: {-md(e[4] for e in v):.0f} a second, cut {sum(e[5] == 0 for e in v) / len(v):.0%}, air {md(e[6] for e in v):.1f} g/s per 1000 rpm, plate {md(e[7] for e in v):.1f} %, {md(e[10] for e in v):.1f} psi ({len(v)})')
    T = [('May, June', 5, 7), ('July to 8-2', 7, 8.1), ('8-4 to 8-22', 8.1, 9), ('November on', 11, 14)]; M = [(n, [e for e in E if a <= e[0] < b and 2000 <= e[3] < 3600]) for n, a, b in T]; say('R3', all(len(v) > 20 for n, v in M), 'lifts from 2000 to 3600 rpm: ' + ', '.join(f'{n} {-md(e[4] for e in v):.0f} a second, 400 lower after {md(e[9] for e in v if e[9]):.2f} s ({len(v)})' for n, v in M))
    a, b = ([-e[4] for e in E if (e[5] == 0) == c and 2000 <= e[3] < 3600] for c in (True, False)); say('R4', len(a) > 20 and len(b) > 20, f'fuel cut {md(a):.0f} a second ({len(a)}), fuel on {md(b):.0f} ({len(b)})'); v = sorted((e for e in E if 2000 <= e[3] < 3600), key=lambda e: e[6]); n = len(v) // 4; print('     by air, quarters: ' + ', '.join(f'{md(e[6] for e in w):.1f} g/s per 1000 rpm {-md(e[4] for e in w):.0f}' for w in (v[k * n:(k + 1) * n] for k in range(4))))
    Z = [e for e in E if 2400 <= e[3] < 3600]; g = lambda v: f'{-md(e[4] for e in v):.0f} ({len(v)})'; print('     lifts from 2400 to 3600 rpm by tune: fall a second with fuel off all through, with fuel on for a part; wait for the cut; air')
    for t in ('20.14', '20.15', '20.17a', '20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'):
        v = [e for e in Z if e[13] == t]; a, b = [e for e in v if e[12] > .95], [e for e in v if e[12] <= .95]
        if len(v) > 12: print(f'       {t:7} {g(a) if a else "-"}, {g(b) if len(b) > 4 else "-"}; {md(e[11] for e in v if e[11] is not None):.2f} s; {md(e[6] for e in v):.1f} g/s per 1000 rpm')
    c = [[e for e in Z if x <= e[0] < y and e[12] > .95] for x, y in ((7, 9), (11, 14))]; say('R5', min(map(len, c)) > 20, f'fuel off all through: July and August {g(c[0])}, November on {g(c[1])}; share of lifts with fuel off all through {len(c[0]) / sum(7 <= e[0] < 9 for e in Z):.0%} and {len(c[1]) / sum(e[0] >= 11 for e in Z):.0%}')
    r = []
    for g in (1, 2, 3, 4): u = [e for e in E if e[2] == g]; r += [f'{g}-{g + 1} from {md(e[3] for e in u):.0f}: {md(e[3] for e in u) * (1 - G[g + 1] / G[g]):.0f} rpm, {md(e[3] * (1 - G[g + 1] / G[g]) / -e[4] + e[8] for e in u):.2f} s ({len(u)})'] if len(u) > 15 else []
    say('R6', len(r) > 2, 'fall needed: ' + ', '.join(r)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
