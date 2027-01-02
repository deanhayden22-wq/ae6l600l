#!/usr/bin/env python3
"""Plan row 1220, item 1220: what is different in the pedal presses that end in an early knock step?

  A press = pedal leaving closed, load 1.0 reached within 1 s.  Early step = first FBKC step at 0.5 to 1.04 s.  Each press with one is held against presses without, of the same tune group, within 300 rpm and 0.1 load (again with 0.3) at the same moment, load 1.0 and more, after the press (at least 8, else left out).
  Shown: middle of the difference, share of presses above their own group, and the chance of such a share (sign test).  With 14 figures tried, one of 7 % is expected by luck, so only under 0.4 % counts.      Logs are only read.
"""
import collections, csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
TU = {'20.17': 0, '20.17a': 0, '20.18': 1, '20.18a': 2, '20.19': 2, '20.19b': 2, '20.19c': 2, '20.19e': 3, '20.19f': 3}; md = st.median; OK = []
K = ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'Timing', 'FLKC', 'wbo2', 'IPW', 'MAP', 'Throttle', 'IAT', 'avcs', 'AFC', 'MPH')
NAME = ('timing now, FBKC and FLKC taken out', 'timing gained in the last 0.2 s', 'lowest timing since the press', 'wideband AFR now', 'wideband AFR, leanest since 0.3 s', 'length of the fuel cut before', 'seconds since fuel came back', 'pressure now', 'pressure gained in the last 0.3 s', 'plate now', 'intake air', 'cam now', 'AFC now', 'rpm gained since the press')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; g = TU[os.path.basename(os.path.dirname(f)).split()[-1]]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    cs = None; ln = 0.; end = -99.
    for i in range(1, len(R) - 30):
        a, b = R[i - 1], R[i]
        if b[8] == 0 != a[8]: cs = b[0]
        if a[8] == 0 != b[8] and cs is not None: ln = b[0] - cs; end = b[0]
        if not (a[3] < .5 <= b[3]) or b[14] < 5: continue
        e = R[i:i + 27]
        if e[-1][0] - b[0] > 1.3 or max(x[2] * 60 / max(x[1], 1) for x in e) < 1: continue
        k = next((j for j in range(1, 27) if e[j][4] - e[j - 1][4] < -.9), None)
        if k is not None and e[k][0] - b[0] < .5: continue
        p = []
        for j in ([k] if k is not None else range(13, 27)):
            x = e[j]; l = x[2] * 60 / max(x[1], 1); c, d = (ln, x[0] - end) if 0 <= x[0] - end < 1.5 else (0., 1.5)
            if e[j][8] == 0 or k is None and l < 1: continue
            T = [y[5] - y[4] - y[6] for y in e]
            p.append((j, x[1], l, (T[j - 1], T[j - 1] - T[max(j - 6, 0)], min(T[:j]), x[7], max(y[7] for y in e[8:j + 1]), c, d, x[9], x[9] - e[j - 7][9], x[10], x[11], x[12], x[13], x[1] - b[1])))
        o.append((g, k is not None, p))
    return o


if __name__ == '__main__':
    with Pool(4) as p: P = [x for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) for x in o]
    H = [x for x in P if x[1] and x[2]]; Q = collections.defaultdict(list)
    for g, h, p in P:
        if not h:
            for j, r, l, v in p: Q[g, j].append((r, l, v))
    for W in (.1, .3):
        D = []
        for g, _, p in H:
            j, r, l, v = p[0]; c = [w for a, b, w in Q[g, j] if abs(a - r) < 300 and abs(b - l) < W]
            if len(c) >= 8: D.append([(v[i] - md(w[i] for w in c), sum(w[i] < v[i] for w in c) + .5 * sum(w[i] == v[i] for w in c) > len(c) / 2) for i in range(14)])
        say('D1' if W < .2 else 'D2', len(D) > 10, f'{len(H)} presses with an early step of {len(P)}; {len(D)} with at least 8 like presses within {W} load'); best = 1
        for i, n in enumerate(NAME):
            up = sum(d[i][1] for d in D); m = len(D); z = min(up, m - up); ch = min(1, 2 * sum(math.comb(m, q) for q in range(z + 1)) / 2 ** m); best = min(best, ch); print(f'     {n}: {md(d[i][0] for d in D):+.2f} in the middle, higher in {up} of {m}, chance {ch:.1%}')
        print(f'     smallest chance {best:.1%}; under 0.4 % would count')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
