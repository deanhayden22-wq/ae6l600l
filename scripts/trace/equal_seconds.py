#!/usr/bin/env python3
"""Plan row 1213, item 1213: do the cam and tune results hold when knock is compared at equal seconds after the press?

  Rows and boxes as in scripts/trace/steps_after_press.py; event = first FBKC step after 3 s without one.  Rate ratio inside boxes of seconds after the press, rpm (500) and load (0.25); range from 400 draws of whole logs.
  Q1  20.18 against 20.18a to 20.19b (only the cam maps differ from 20.18 to 20.18a, item 968)      Q2  the same, first 2.5 s after the press alone and later driving alone      Q3  20.19e and f against 20.18a to 20.19b and against 20.19c      Q4  the same ratios without the seconds, to see what that changes      Logs are only read.
"""
import csv, glob, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import steps_after_press as A
OK = []; A.TU.update({'20.19c': 4}); random.seed(5)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


if __name__ == '__main__':
    with Pool(4) as p: Z = [o for o in p.map(A.log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in A.TU], 2) if o]
    full = lambda r: (r[1], r[3] // 500, r[2] // .25); flat = lambda r: full(r)[1:]; R = [r for o in Z for r in o]; X = {}
    def cmp(name, a, b, when=lambda r: True):
        sel = lambda r: r[0] in (a | b) and when(r); hi = lambda r: r[0] in a; V = [r for r in R if sel(r)]; x = A.mh(V, hi, full); q = A.rng(Z, sel, hi, full); y = A.mh(V, hi, flat); X[name] = (x[0], *q); print(f'     {name}: x {x[0]:.2f} ({q[0]:.2f} to {q[1]:.2f}), {x[1]} against {x[2]} events; without the seconds x {y[0]:.2f}')
    cmp('20.18 against 20.18a to b', {1}, {2}); cmp('   first 2.5 s', {1}, {2}, lambda r: r[1] < 5); cmp('   later', {1}, {2}, lambda r: r[1] >= 5); cmp('20.19c against 20.18a to b', {4}, {2}); cmp('20.19e, f against 20.18a to b', {3}, {2}); cmp('20.19e, f against 20.19c', {3}, {4}); cmp('20.17 against 20.18', {0}, {1})
    a = X['20.18 against 20.18a to b']; say('Q1', a[0] > 1, f'20.18 knocks x {a[0]:.1f} as often ({a[1]:.1f} to {a[2]:.1f})'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
