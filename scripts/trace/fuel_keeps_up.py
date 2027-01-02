#!/usr/bin/env python3
"""Plan row 743, item 943: does the fuel supply keep up at full load?

  k = fuel that burned per ms of injector opening = airflow / wideband / ((IPW - dead time) x rpm).   Airflow = logged MAF volts through ONE curve (20.19c), so a change of tune does not count.
  Rows: open loop, AFC 0, over 50 g/s, injector time steady within 6 % for 5 rows, 0.6 s after the pulse passed 8 ms; the wideband is read 4 rows (0.16 s) later (item 571).
  L2 to L4: each row is put over the middle k of its own MAF volts (0.06 V cells), so bumps of the curve fall out.  That cannot show a fall with duty: the same airflow is the same duty.  So L1 uses k as it is, bumps of the curve (item 527) included.
  L1  by injector duty      L2  by manifold pressure      L3  by seconds into the pull      L4  by month, all rows and over 60 % duty      L5  would the tests see it: fuel taken away by hand over 70 % duty, over 28 psi, after 5 s      Logs are only read.
"""
import bisect, collections, csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; K = ('time', 'RPM', 'IPW', 'wbo2', 'MAF', 'MAF(V)', 'MAP', 'AFC')
VX, GY = (struct.unpack('>54f', M.ROMS['20.19c'][a:a + 216]) for a in (887748, 887964)); DEAD = .81


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    for i in range(4, len(R) - 4):
        x, y = R[i], R[i + 4]
        if x[2] <= 6: t0 = None
        if x[2] < 8 or x[7] or x[4] < 50: continue
        t0 = x[0] if t0 is None else t0; w = [v[2] for v in R[i - 4:i + 1]]
        if x[0] - t0 > .6 and max(w) < 1.06 * min(w) and y[0] - x[0] < .3 and 9.5 < y[3] < 14: o.append((air(x[5]) / y[3] / ((x[2] - DEAD) * x[1]), x[2] * x[1] / 1200, x[6], x[5], x[0] - t0))
    return f[len(LOGS):], o


def rel(T):
    c = collections.defaultdict(list); [c[round(r[4] / .06)].append(r[1]) for r in T]; c = {k: md(v) for k, v in c.items() if len(v) > 60}; return [(r, r[1] / c[round(r[4] / .06)]) for r in T if round(r[4] / .06) in c]


def table(D, key, E, name):
    o = []
    for a, b in zip(E, E[1:]):
        q = [y for r, y in D if a <= key(r) < b]
        if len(q) > 40: o.append((a, b, len(q), md(q)))
    print(f'   {name}: ' + ', '.join(f'{a:g}-{b:g} {m - 1:+.1%} ({n})' for a, b, n, m in o)); return [x[3] for x in o]


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.*/log*.csv')), 1)
    T = [(f.split('/')[0], *r) for f, o in Z for r in o]; D = rel(T); duty = lambda r: r[2]; print(f'   {len(D)} rows, duty up to {max(map(duty, T)):.0f} %, {max(r[3] for r in T):.1f} psi absolute')
    E = (20, 30, 40, 50, 60, 70, 80, 90, 100); ab = lambda T: (lambda m: [(r, r[1] / m) for r in T])(md(r[1] for r in T)); P = (16, 20, 24, 28, 32, 36); U = (.6, 1.5, 3, 5, 8, 30); late = lambda D: [d for d in D if d[0][2] > 50]; sec = lambda r: r[5]; psi = lambda r: r[3]
    a = table(ab(T), duty, E, 'injector duty %, absolute'); lo, hi = st.fmean(a[:5]), st.fmean(a[5:]); say('L1', hi / lo > .97, f'over 70 % duty {hi / lo - 1:+.1%} against 20 to 70 %')
    a = table(D, psi, P, 'psi absolute'); say('L2', max(a) - min(a) < .025, f'within {max(a) - min(a):.1%} from 16 to 36 psi absolute')
    a = table(late(D), sec, U, 'seconds into the pull, over 50 % duty'); say('L3', min(a) > max(a) - .025 and a[-1] > .98, 'no fall with time in the pull')
    mo = lambda r: int(r[0].split('-')[0]); o = {}
    for m in sorted({mo(r) for r in T}):
        q, h = [y for r, y in D if mo(r) == m], [y for r, y in D if mo(r) == m and r[2] > 60]; o[m] = md(q); print(f'     month {m:2}: {md(q) - 1:+.1%} ({len(q)})' + (f', over 60 % duty {md(h) - 1:+.1%} ({len(h)})' if len(h) > 15 else ''))
    say('L4', max(o.values()) - min(o.values()) < .07, f'between the months {max(o.values()) - min(o.values()):.1%}')
    cutt = lambda c, x: [(r[0], r[1] * (x if c(r) else 1), *r[2:]) for r in T]; print('   with fuel taken away:')
    a = table(ab(cutt(lambda r: r[2] > 70, .94)), duty, E, '6 % over 70 % duty'); x = st.fmean(a[5:]) / st.fmean(a[:5]); b = table(rel(cutt(lambda r: r[3] > 28, .95)), psi, P, '5 % over 28 psi'); c = table(late(rel(cutt(lambda r: r[5] > 5, .95))), sec, U, '5 % after 5 s')
    say('L5', x < .97 and max(b) - min(b) > .025 and not (min(c) > max(c) - .025 and c[-1] > .98), 'each test fails when its fault is put in')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
