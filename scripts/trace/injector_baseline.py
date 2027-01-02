#!/usr/bin/env python3
"""Plan row 786, item 984: what do today's injectors read before they are swapped, and how big must a change be to mean something?

    python3 scripts/trace/injector_baseline.py                          the "old values" of step 3 in docs/first-drives-after-injectors.md, with their scatter
    python3 scripts/trace/injector_baseline.py "logs/<folder>"          the same three numbers of a new folder, the change, and what the page says it means

  AFC + AFL (%), closed loop, warm (165 F), 60 s after a start, airflow still within 8 % for 0.5 s: idle = standing under 950 rpm, 10 = 8.5 to 11.5 g/s, 28 = 25 to 31 g/s moving.  Old values: all logs since 11-20 (20.19c, e, f).
  J1  each number with its scatter over logs      J2  by tune and day      J3  smallest error that shows after one log and after three (two times the scatter)      J4  test: known errors of the page written into real logs, are they named right      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = next(p for p in (os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'logs'), os.path.expanduser('~/personal/ae6l600l/logs')) if glob.glob(p + '/12-9*')) + '/'; OK = []; md = st.median; P = ('idle', '10 g/s', '28 g/s')
SHAPE = {'dead time table 0.1 ms too short': (16, 11, 5), 'dead time table 0.1 ms too long': (-16, -10, -6), 'injectors 10 % smaller than set': (13, 10, 10), 'injectors 10 % bigger than set': (-10, -8, -10), 'axes in ms not scaled': (-2, 10, -3)}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = ([], [], []); t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'MAF', 'AFC', 'AFL', 'IPW', 'ECT')])
        except Exception: pass
    for i in range(14, len(R)):
        x = R[i]
        if x[1] < 260: t0 = x[0]
        if x[7] < 165 or x[4] == 0 or x[6] < .3 or (t0 is not None and 0 <= x[0] - t0 < 60): continue
        k = 0 if x[2] < 1 and x[1] < 950 else 1 if x[2] > 8 and 8.5 <= x[3] < 11.5 else 2 if x[2] > 8 and 25 <= x[3] < 31 else None
        if k is None: continue
        w = [y[3] for y in R[i - 12:i + 1]]
        if max(w) < 1.08 * min(w) or k == 0: o[k].append(x[4] + x[5])
    return f, [md(v) if len(v) > 125 else None for v in o]


def name(c):
    """Nearest shape of the page, any size: smallest rest after scaling."""
    b = []
    for n, s in SHAPE.items():
        k = sum(a * b for a, b in zip(c, s)) / sum(b * b for b in s)
        if k > 0: b.append((sum((a - k * y) ** 2 for a, y in zip(c, s)) ** .5, n, k))
    return min(b) if b else (9, 'none of them', 0)


if __name__ == '__main__':
    old = [f for d in ('11-20 20.19c', '11-24 20.19e', '11-28 20.19e', '12-9 20.19e', '12-31 20.19f') for f in sorted(glob.glob(L + d + '/log[0-9]*.csv'))]
    with Pool(4) as p: Z = p.map(log, old, 1)
    v = [[z[1][k] for z in Z if z[1][k] is not None] for k in range(3)]; B = [md(x) for x in v]; sd = [st.pstdev(x) for x in v]
    if len(sys.argv) > 1:
        a = sys.argv[1]; a = a if os.path.isdir(a) else os.path.join(os.path.dirname(L[:-1]), a); fs = sorted(glob.glob(a + '/log[0-9]*.csv')); N = [log(f)[1] for f in fs]; n = [[x[k] for x in N if x[k] is not None] for k in range(3)]; print(f'{len(fs)} logs')
        for k in range(3): print(f'  {P[k]:7} old {B[k]:+.1f}, new ' + (f'{md(n[k]):+.1f}, change {md(n[k]) - B[k]:+.1f} (a change under {2 * sd[k] * (1 + 1 / len(n[k])) ** .5:.1f} means nothing)' if n[k] else 'too few rows'))
        if all(n): c = [md(n[k]) - B[k] for k in range(3)]; d, t, s = name(c); print('  all three inside the scatter: nothing to correct' if all(abs(c[k]) < 2 * sd[k] * (1 + 1 / len(n[k])) ** .5 for k in range(3)) else f'  nearest mistake of the page: {t}, {s:.1f} times that size (rest {d:.1f})')
        sys.exit()
    say('J1', all(len(x) > 8 for x in v), 'old values AFC + AFL, %: ' + ', '.join(f'{P[k]} {B[k]:+.1f} (scatter {sd[k]:.1f}, {len(v[k])} logs, {min(v[k]):+.1f} to {max(v[k]):+.1f})' for k in range(3)))
    D = {}; [D.setdefault(os.path.basename(os.path.dirname(f)), []).append(o) for f, o in Z]; print('     by day: ' + '; '.join(f'{d} ' + ' / '.join(f'{md(x):+.1f}' if x else '-' for x in ([z[k] for z in o if z[k] is not None] for k in range(3))) for d, o in D.items()))
    say('J3', max(sd) < 4, 'a change means something over, after 1 log: ' + ', '.join(f'{P[k]} {2 * sd[k] * (1 + 1 / len(v[k])) ** .5:.1f}' for k in range(3)) + '; after 3 logs: ' + ', '.join(f'{2 * sd[k] * (1 / 3 + 1 / len(v[k])) ** .5:.1f}' for k in range(3)) + f'.  In the words of the page, 3 logs: dead time {.1 * max(2 * sd[0] * (1 / 3 + 1 / len(v[0])) ** .5 / 16, 0):.2f} ms, flow {10 * 2 * sd[2] * (1 / 3 + 1 / len(v[2])) ** .5 / 10:.1f} %')
    F = [z[1] for z in Z if None not in z[1]]; hit = {n: sum(name([z[k] + s[k] - B[k] for k in range(3)])[1] == n for z in F) for n, s in SHAPE.items()}; say('J4', all(h > .75 * len(F) for h in hit.values()), f'mistakes written into {len(F)} single logs, named right: ' + ', '.join(f'{n} {h}' for n, h in hit.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
