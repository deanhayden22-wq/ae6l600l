#!/usr/bin/env python3
"""Plan row 1236, item 1236: does the knock at load 1.0 to 1.2 come while the ECU still asks for 14.7, or also when it has gone richer?

  Rows as in item 1228 (load 1.0 to 1.2, 1800 to 5000 rpm, pedal open 0.52 s and more, over 5 mph), 20.18a to 20.19f.  Event = first FBKC step after 3 s without one; FFB is taken 0.12 s before.
  M1  knocks a minute by what is asked for: FFB 14.3 and more, 13 to 14.3, under 13      M2  the same at equal rise, rpm and tune (rate ratio of Mantel and Haenszel, range from 400 draws of whole logs)      M3  how the three kinds of rows differ otherwise: rpm, load, pedal, timing, boost      Logs are only read.
"""
import csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import steps_after_press as A
OK = []; random.seed(7); TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); N = ('14.3 and more', '13 to 14.3', 'under 13')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; g = A.TU[os.path.basename(os.path.dirname(f)).split()[-1]]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'MPH', 'FFB', 'Timing', 'wbo2', 'MAP')])
        except Exception: pass
    low = last = -99; L = [x[2] * 60 / max(x[1], 1) for x in R]
    for i in range(1, len(R)):
        b = R[i]; step = b[4] - R[i - 1][4] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last; low = b[0] if b[3] < .5 else low
        if i < 8 or b[0] - low < .52 or not 1 <= L[i] < 1.2 or not 1800 <= b[1] < 5000 or b[5] < 5: continue
        d = L[i - 1] - L[i - 8]; f0 = R[i - 3][6]; o.append((g, 0 if f0 >= 14.3 else 1 if f0 >= 13 else 2, 0 if d < .02 else 1 if d < .1 else 2, b[1], ev, (b[1], L[i], b[3], b[7] - b[4], b[8], b[9], f0)))
    return o


if __name__ == '__main__':
    with Pool(3) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if o]
    R = [r for o in Z for r in o]
    for j, n in enumerate(N):
        V = [r for r in R if r[1] == j]; t = len(V) * .04 / 60; e = sum(r[4] for r in V); print(f'     asked for {n}: {e} in {t:.1f} min = {e / max(t, .01):.2f} a minute; by rise ' + ', '.join(f'{sum(r[4] for r in V if r[2] == k)} in {sum(r[2] == k for r in V) * .04 / 60:.1f}' for k in range(3)) + '; middle rpm %.0f, load %.2f, pedal %.0f, timing %.1f, wideband %.1f, MAP %.1f, FFB %.1f' % tuple(st.median(r[5][k] for r in V) for k in range(7)))
    say('M1', len(R) > 1e5, f'{sum(r[4] for r in R)} events in {len(R) * .04 / 60:.0f} minutes, {len(Z)} logs')
    for n, sel in (('14.3 and more against under 14.3', lambda r: True), ('14.3 and more against 13 to 14.3', lambda r: r[1] < 2)):
        box = lambda r: (r[0], r[2], r[3] // 500); hi = lambda r: r[1] == 0; V = [r for r in R if sel(r)]; x = A.mh(V, hi, box); q = A.rng(Z, sel, hi, box); print(f'     {n}, equal rise, rpm, tune: x {x[0]:.2f} ({q[0]:.2f} to {q[1]:.2f}), {x[1]} against {x[2]} events')
    say('M2', True, 'table above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
