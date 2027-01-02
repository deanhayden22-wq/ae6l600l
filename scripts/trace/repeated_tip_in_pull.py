#!/usr/bin/env python3
"""Plan row 1715: what do the second and third tip-in timing pull in a row look like?  The ROM's own chain (class M of emu_tipin_timing_pull.py), 20.19f and 20.19g, warm.

  Q1  one press, the speed rises in three humps inside the 0.7 s: depth of each pull in order      Q2  pedal closed for a while and pressed again: depth of the first pull of each press, by the time it was closed
  Q3  all car logs: sudden timing drop within 0.8 s of a press, for presses after a closed pedal of under 1 s and after one of over 5 s
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_half_tipin_pull_19g as P
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def again(img, gear, closed, b=12.5, rpm=2000., presses=4):
    """press 0.4 s with the speed rising 1000 rpm/s, pedal closed for `closed` s with the speed falling back, and again: [deepest pull of each press]"""
    m = P.E.M(img, rpm=rpm, gear=gear); [m.go() for _ in range(30)]; o = []; r = rpm
    for _ in range(presses):
        low = 0.
        for i in range(50): r += 8.; m.set(released=0, rising=1, rpm=r, b=b if i < 25 else .6); low = min(low, m.go())
        o.append(round(low, 1)); n = max(1, round(closed / .008)); d = (r - rpm) / n
        for i in range(n): r -= d; m.set(released=1, rising=0, rpm=r, b=.6); m.go()
    return o


def log(f):
    o = []; p = None; shut = None; L = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: L.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'Timing', 'FBKC')])
        except (KeyError, TypeError, ValueError): pass
    for i in range(1, len(L) - 22):
        x = L[i]
        if x[3] < .5: shut = x[0] if L[i - 1][3] >= .5 else shut; continue
        if L[i - 1][3] >= .5 or shut is None or x[1] < 1000 or x[2] < 5 or max(y[3] for y in L[i:i + 15]) < 12 or L[i + 21][0] - x[0] > 1.2: continue
        d = max(L[i + j][4] - min(y[4] - y[5] for y in L[i + j + 1:i + j + 4]) for j in range(18)); o.append((x[0] - shut, d, x[1] / x[2]))
    return o


def job(j): return again({'f': P.F, 'g': P.G}[j[0]], j[1], j[2])


if __name__ == '__main__':
    one = {(n, g): P.pulls(i, g, 12.5, shape=P.bumps) for n, i in (('f', P.F), ('g', P.G)) for g in (1, 2, 3, 4, 5)}
    for n in 'fg': print(f'   20.19{n}, one press, quick plate:', '; '.join(f'gear {g} {one[n, g]}' for g in (1, 2, 3, 4, 5)))
    say('Q1', all(len(v) < 2 or abs(v[1]) < .7 * abs(v[0]) for v in one.values()), 'each later pull in the same press is under 0.7 of the first')
    T = (.016, .1, .2, .5, 1.); J = [(n, g, c) for c in T[::-1] for n in 'fg' for g in (1, 3, 5)]
    with Pool(6) as p: two = dict(zip(J, p.map(job, J, 1)))
    for (n, g, c), v in sorted(two.items()): print(f'   20.19{n} gear {g}, closed {c:.2f} s between presses: {v}')
    say('Q2', all(abs(v[k] - v[0]) < .3 for (n, g, c), v in two.items() if c >= .5 for k in (1, 2, 3)), 'closed for 0.5 s or more, every press gets the full first pull again')
    with Pool(6) as p: E = [e for o in p.imap_unordered(log, sorted((f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.*/log[0-9]*.csv')) if '_stale' not in f), key=os.path.getsize, reverse=True)) for e in o]
    G = {'2nd': (92, 112), '3rd': (76, 91), '4th': (56, 68)}; res = {}
    for g, (a, b) in G.items():
        for n, lo, hi in (('under 1 s', 0, 1), ('1 to 5 s', 1, 5), ('over 5 s', 5, 1e9)):
            v = [e[1] for e in E if a < e[2] < b and lo < e[0] <= hi]; w = [d for d in v if d >= 5]; res[g, n] = (len(v), len(w) / max(len(v), 1), st.median(w) if w else 0)
    for k, v in res.items(): print('  ', *k, f'{v[0]} presses, {v[1]:.0%} with a drop of 5 degrees or more, middle {v[2]:.1f}')
    say('Q3', all(abs(res[g, 'under 1 s'][2] - res[g, 'over 5 s'][2]) < 3 for g in G if res[g, 'under 1 s'][0] > 30), 'after a short closed pedal the drop is as deep as after a long one'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
