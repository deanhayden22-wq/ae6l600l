#!/usr/bin/env python3
"""Plan rows 1212, 1214, 1215, 1216, item 1212: what goes with the knock steps in the first second after a pedal press?

  Rows: load 1.0 to 3.5, 1800 to 5000 rpm, all tunes from 20.17 on; event = first FBKC step after 3 s without one; seconds since the pedal was closed.
  Every comparison is made inside boxes that are equal in all the rest (rate ratio of Mantel and Haenszel, range from 400 draws of whole logs).
  S1  rate by seconds after the press      S2  load 1.5 and more against less, in boxes of seconds, tune group and rpm, and the same without the seconds      S3  early steps (0.52 to 1 s) against rpm: if the cause fades with firings, high rpm is rid of it sooner
  S4  swing of rpm in the second after the press, in presses with and without an early step      S6  firings since the pedal opened at each early step (item 1204: a threshold sunk in the cut is back after 45 at most)
  S5  2 degrees and more of timing less than the middle of its box: fewer early steps?      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
TU = {'20.17': 0, '20.17a': 0, '20.18': 1, '20.18a': 2, '20.19': 2, '20.19b': 2, '20.19c': 2, '20.19e': 3, '20.19f': 3}; OK = []; random.seed(3); md = st.median
B = (.52, .64, .76, 1, 1.5, 2.5, 5, 9999); sec = lambda d: next((i for i in range(len(B) - 1) if B[i] <= d < B[i + 1]), None)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; low = -99; last = -9; fir = 0.; g = TU[os.path.basename(os.path.dirname(f)).split()[-1]]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'Timing', 'FLKC', 'MPH')])
        except Exception: pass
    op = 0
    for i in range(1, len(R)):
        a, b = R[i - 1], R[i]; step = b[4] - a[4] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last
        fir += b[1] / 30 * max(0., min(.2, b[0] - a[0]))
        if b[3] < .5: low = b[0]; op = i; fir = 0.
        l = b[2] * 60 / max(b[1], 1); k = sec(b[0] - low)
        if k is None or not 1800 <= b[1] < 5000 or not 1 <= l < 3.5: continue
        sw = 0.
        if k < 3:
            x = [r[1] for r in R[op:min(len(R), op + 25)]]; n = len(x)
            if n > 12: t_ = [x[0] + (x[-1] - x[0]) * j / (n - 1) for j in range(n)]; e = [u - v for u, v in zip(x, t_)]; sw = max(abs(e[j + 1] - 2 * e[j] + e[j - 1]) for j in range(1, n - 1))
        o.append((g, k, l, b[1], ev, a[5] - a[4] - a[6], sw, op, fir, b[0] - low))
    return o


def count(V, high, box):
    c = collections.defaultdict(lambda: [0, 0, 0, 0])
    for r in V: h = high(r); q = c[box(r)]; q[0 if h else 2] += r[4]; q[1 if h else 3] += 1
    return c


def ratio(c):
    a = sum(e * m / (n + m) for e, n, _, m in c.values() if n and m); b = sum(f * n / (n + m) for _, n, f, m in c.values() if n and m); return a / b if b else float('nan'), sum(q[0] for q in c.values() if q[3]), sum(q[2] for q in c.values() if q[1])


def mh(V, high, box): return ratio(count(V, high, box))


def rng(Z, sel, high, box):
    """range of the ratio when whole logs are drawn again, 400 times"""
    C = [c for c in (count([r for r in o if sel(r)], high, box) for o in Z) if c]; v = []
    for _ in range(400):
        t = collections.defaultdict(lambda: [0, 0, 0, 0])
        for c in random.choices(C, k=len(C)):
            for k, q in c.items(): u = t[k]; u[0] += q[0]; u[1] += q[1]; u[2] += q[2]; u[3] += q[3]
        x = ratio(t)[0]
        if x == x: v.append(x)
    v.sort(); return v[len(v) // 40], v[-1 - len(v) // 40]


if __name__ == '__main__':
    with Pool(4) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if o]
    R = [r for o in Z for r in o]; rate = lambda v: f'{sum(r[4] for r in v)} in {len(v) * .04:.0f} s = {sum(r[4] for r in v) / max(len(v) * .04 / 60, .01):.1f}'
    say('S1', len(R) > 1e5, 'events a minute by seconds after the press: ' + '; '.join(f'{B[k]} to {B[k + 1]}: {rate([r for r in R if r[1] == k])}' for k in range(len(B) - 1)))
    al = lambda r: True; hi = lambda r: r[2] >= 1.5; x = mh(R, hi, lambda r: (r[1], r[0], r[3] // 500)); y = mh(R, hi, lambda r: (r[0], r[3] // 500)); q = rng(Z, al, hi, lambda r: (r[1], r[0], r[3] // 500)); say('S2', x[1] > 5, f'load 1.5 and more against 1.0 to 1.5: x {x[0]:.2f} ({q[0]:.2f} to {q[1]:.2f}) at equal seconds, rpm and tune ({x[1]} and {x[2]} events); without the seconds x {y[0]:.2f}')
    early = lambda r: r[1] < 3; e = mh([r for r in R if r[1] < 3 or r[1] >= 5], early, lambda r: (r[0], r[2] // .25, r[3] // 500)); q = rng(Z, lambda r: r[1] < 3 or r[1] >= 5, early, lambda r: (r[0], r[2] // .25, r[3] // 500)); say('S2b', e[0] > 2, f'0.52 to 1 s against 2.5 s and later, at equal load, rpm and tune: x {e[0]:.1f} ({q[0]:.1f} to {q[1]:.1f}), {e[1]} and {e[2]} events')
    say('S3', True if R else False, 'early steps by rpm: ' + '; '.join(f'{a} to {b}: ' + ', '.join(f'{B[k]} to {B[k + 1]} s {rate([r for r in R if r[1] == k and a <= r[3] < b])}' for k in range(4)) for a, b in ((1800, 2500), (2500, 3200), (3200, 5000))))
    E = [r for r in R if r[1] < 3]; P = {}
    for i, o in enumerate(Z):
        for r in o:
            if r[1] < 3: u = P.setdefault((i, r[7]), [0, r[6], r[3], r[2]]); u[0] |= r[4]
    a = [u for u in P.values() if u[0]]; d = [u[1] - md(c) for u in a for c in [[w[1] for w in P.values() if not w[0] and abs(w[2] - u[2]) < 250 and abs(w[3] - u[3]) < .25]] if len(c) > 9]; say('S4', len(d) > 10, f'{len(a)} presses with an early step of {len(P)}; largest kink of rpm in the second after the press against quiet presses at the same rpm and load: {md(d):+.0f} rpm per row in the middle, more in {sum(x > 0 for x in d)} of {len(d)}')
    M = collections.defaultdict(list); bx = lambda r: (r[1], r[0], r[3] // 400, r[2] // .25); [M[bx(r)].append(r[5]) for r in E]; M = {k: md(v) for k, v in M.items()}; z = mh(E, lambda r: r[5] < M[bx(r)] - 2, bx); q = rng(Z, early, lambda r: r[5] < M[bx(r)] - 2, bx); w = sorted((round(r[8]), round(r[9], 2), round(r[3])) for r in E if r[4]); late = [x for x in w if x[0] > 45]; seen = [r for r in E]; n1, n2 = sum(r[8] <= 45 for r in seen), sum(r[8] > 45 for r in seen); say('S6', len(w) > 10, f'{len(w)} early steps, firings since the pedal opened: {[x[0] for x in w]}; over 45: {len(late)}; a minute: up to 45 firings {(len(w) - len(late)) / max(n1 * .04 / 60, .01):.1f}, over 45 {len(late) / max(n2 * .04 / 60, .01):.1f}'); say('S5', z[2] > 5, f'2 degrees and more under the middle timing of the box: x {z[0]:.2f} ({q[0]:.2f} to {q[1]:.2f}), {z[1]} and {z[2]} events'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
