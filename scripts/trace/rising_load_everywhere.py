#!/usr/bin/env python3
"""Plan rows 1228 and 1233, item 1228: is rising load the one reason behind knock after presses, after gear changes and on the highway?

  Rows: load 1.0 to 1.2 by the log, 1800 to 5000 rpm, pedal open 0.52 s and more, over 5 mph.  In this band FBKC answers whether load moves or not; over about 1.25 it answers only while load moves, which would fake the result.  Event = first FBKC step after 3 s without one.
  Rise = load now less load 0.28 s before (the row before the event; rows with the pedal closed inside the 0.28 s count as rising from there).
  R1  knocks a minute by rise, for three places: first 1.5 s after a press, first 1.5 s after a gear change, all other driving      R2  place against place at equal rise, rpm and tune; rise against no rise at equal place, rpm and tune (rate ratio of Mantel and Haenszel, range from 400 draws of whole logs)      R3  20.18 against 20.18a to b with load rising and not rising      Logs are only read.
"""
import csv, glob, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import steps_after_press as A
OK = []; random.seed(7); PL = ('first 1.5 s after a press', 'first 1.5 s after a gear change', 'other driving'); RI = ('not rising', 'rising 0.02 to 0.05', 'rising 0.05 to 0.1', 'rising over 0.1')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    """rows (tune group, place, rise class, rpm, event)"""
    R = []; o = []; g = A.TU[os.path.basename(os.path.dirname(f)).split()[-1]]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'MPH')])
        except Exception: pass
    low = last = sh = -99; gear = None; L = [x[2] * 60 / max(x[1], 1) for x in R]; old = None; held = 0
    for i in range(1, len(R)):
        a, b = R[i - 1], R[i]; step = b[4] - a[4] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last
        if b[3] < .5: low = b[0]
        r = b[1] / b[5] if b[5] > 5 else 0; held = held + 1 if gear and abs(r / gear - 1) < .04 else 0
        if r and (gear is None or held == 0): gear = r
        if held == 6:
            if old and abs(gear / old - 1) > .12: sh = b[0]
            old = gear
        if i < 8 or b[0] - low < .52 or not 1 <= L[i] < 1.2 or not 1800 <= b[1] < 5000 or b[5] < 5: continue
        d = L[i - 1] - L[i - 8]; k = 0 if d < .02 else 1 if d < .05 else 2 if d < .1 else 3; o.append((g, 1 if b[0] - sh < 1.5 else 0 if b[0] - low < 1.5 else 2, k, b[1], ev))
    return o


if __name__ == '__main__':
    with Pool(4) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in A.TU], 2) if o]
    R = [r for o in Z for r in o]; rate = lambda v: f'{sum(r[4] for r in v)} in {len(v) * .04 / 60:.1f} min = {sum(r[4] for r in v) / max(len(v) * .04 / 60, .01):.2f}'
    for j, n in enumerate(PL): print(f'     {n}: ' + '; '.join(f'{RI[k]} {rate([r for r in R if r[1] == j and r[2] == k])}' for k in range(4)))
    print('     all: ' + '; '.join(f'{RI[k]} {rate([r for r in R if r[2] == k])}' for k in range(4))); say('R1', len(R) > 1e5, f'{sum(r[4] for r in R)} events in {len(R) * .04 / 60:.0f} minutes')
    def cmp(n, sel, hi, box): V = [r for r in R if sel(r)]; x = A.mh(V, hi, box); q = A.rng(Z, sel, hi, box); print(f'     {n}: x {x[0]:.2f} ({q[0]:.2f} to {q[1]:.2f}), {x[1]} against {x[2]} events'); return x, q
    al = lambda r: True; a = cmp('rising over 0.05 against not rising, equal place, rpm, tune', lambda r: r[2] != 1, lambda r: r[2] > 1, lambda r: (r[0], r[1], r[3] // 500)); cmp('   the same in other driving alone', lambda r: r[2] != 1 and r[1] == 2, lambda r: r[2] > 1, lambda r: (r[0], r[3] // 500)); cmp('   the same since 20.18a', lambda r: r[2] != 1 and r[0] > 1, lambda r: r[2] > 1, lambda r: (r[0], r[1], r[3] // 500))
    cmp('after a press against other driving, equal rise, rpm, tune', lambda r: r[1] != 1, lambda r: r[1] == 0, lambda r: (r[0], r[2], r[3] // 500)); cmp('   without looking at the rise', lambda r: r[1] != 1, lambda r: r[1] == 0, lambda r: (r[0], r[3] // 500)); cmp('after a gear change against other driving, equal rise, rpm, tune', lambda r: r[1] != 0, lambda r: r[1] == 1, lambda r: (r[0], r[2], r[3] // 500)); cmp('   without looking at the rise', lambda r: r[1] != 0, lambda r: r[1] == 1, lambda r: (r[0], r[3] // 500)); say('R2', a[1][0] > 1, 'rising load knocks more at equal place, rpm and tune')
    for n, w in (('20.18 against 20.18a to c, load rising over 0.02', lambda r: r[2] > 0), ('   load not rising', lambda r: r[2] == 0)): cmp(n, lambda r, w=w: r[0] in (1, 2) and w(r), lambda r: r[0] == 1, lambda r: (r[1], r[2], r[3] // 500))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
