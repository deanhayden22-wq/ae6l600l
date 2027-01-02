#!/usr/bin/env python3
"""Plan row 777, item 977: which gear passes best from 50 to 70 and from 60 to 80 mph?

  A pass: the pedal goes up by 8 points or more within 0.4 s in 3rd, 4th or 5th at 45 to 75 mph, and the gear is kept until 10 mph are gained.  Time runs from the press.  Speed from rpm / ratio.
  J1  passes by gear      J2  seconds for 10 mph, by gear and by the pedal held      J3  how long until the pressure is there (20 psi absolute)      J4  fastest five of each gear      J5  knock in them      J6  the sum: what each gear can do at 60 mph, from the strongest gain seen      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; G = {3: 82.9, 4: 61.75, 5: 39.55}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; busy = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'MAP', 'FBKC')])
        except Exception: pass
    for i in range(12, len(R) - 20):
        x = R[i]
        if x[0] < busy or not 45 <= x[2] <= 75 or R[i + 10][3] - x[3] < 8 or x[3] > 30: continue
        g = next((g for g, k in G.items() if abs(x[1] / x[2] / k - 1) < .04), None)
        if g is None or R[i - 10][1] / max(R[i - 10][2], 1) / G[g] < .95: continue
        v = x[1] / G[g]; t20 = None
        for j in range(i, min(i + 500, len(R))):
            y = R[j]
            if y[3] < 5 or abs(y[1] / max(y[2], 1) / G[g] - 1) > .06 or y[0] - x[0] > 20: break
            if t20 is None and y[4] >= 20: t20 = y[0] - x[0]
            if y[1] / G[g] - v >= 10: w = R[i + 10:j + 1]; o.append((g, v, y[0] - x[0], md(z[3] for z in w), t20, min(z[5] for z in w), max(z[4] for z in w), max((R[k + 12][1] - R[k][1]) / (R[k + 12][0] - R[k][0]) / G[g] for k in range(i, j - 12)) if j - i > 24 else None, os.path.basename(os.path.dirname(f)))); busy = y[0]; break
    return o


if __name__ == '__main__':
    with Pool(6) as p: E = [e for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for e in o]
    say('J1', len(E) > 60, f'{len(E)} passes of 10 mph: ' + ', '.join(f'{g}. gear {sum(e[0] == g for e in E)}' for g in G)); D = {}
    for a, b in ((10, 25), (25, 35), (35, 50), (50, 101)): D[a] = {g: [e[2] for e in E if e[0] == g and a <= e[3] < b] for g in G}; print(f'     pedal {a} to {b}: ' + ', '.join(f'{g}. gear {md(v):.1f} s ({min(v):.1f} at best, {len(v)})' for g, v in D[a].items() if len(v) > 2))
    say('J2', all(md(D[a][4]) < md(D[a][5]) for a in D if len(D[a][4]) > 2 and len(D[a][5]) > 2), '4th is faster than 5th at every pedal where both were driven'); say('J3', len(E) > 60, 'seconds to 20 psi: ' + ', '.join(f'{g}. gear {md(v):.1f} ({len(v)} of {n})' for g, v, n in ((g, [e[4] for e in E if e[0] == g and e[4] is not None and e[3] >= 25], sum(e[0] == g and e[3] >= 25 for e in E)) for g in G) if v))
    say('J4', all(sum(e[0] == g for e in E) > 5 for g in G), 'fastest: ' + '; '.join(f'{g}. gear ' + ', '.join(f'{e[2]:.1f} s from {e[1]:.0f} mph with {e[3]:.0f} % pedal, {e[6]:.0f} psi' for e in sorted((e for e in E if e[0] == g), key=lambda e: e[2])[:3]) for g in G)); say('J5', len(E) > 60, 'passes with a knock step: ' + ', '.join(f'{g}. gear {sum(e[5] < -.9 for e in E if e[0] == g)} of {sum(e[0] == g for e in E)}' for g in G))
    s = {g: sorted((e[7] for e in E if e[0] == g and e[7]), reverse=True)[:5] for g in G}; say('J6', md(s[3]) > md(s[4]) > md(s[5]), 'strongest gain, middle of the best five, mph a second: ' + ', '.join(f'{g}. gear {md(v):.1f}' for g, v in s.items() if v)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
