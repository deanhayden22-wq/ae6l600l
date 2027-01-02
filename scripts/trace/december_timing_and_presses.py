#!/usr/bin/env python3
"""Plan row 1202, item 1202: would the timing half of the December plan reach the presses that knock?

  Plan = eight cells of the base timing maps, 3000 to 3700 rpm (docs/staged-20.19f.md, values from scripts/trace/emu_staged_19f.py).  For each knock the degrees the plan would take out at its rpm and load, read off the map.
  D1  the knocks after a press (item 995)      D2  the knocks on the highway (item 997)      D3  how the time spent is spread, for comparison: the plan must take more from knocks than from quiet rows to be aimed well      Logs and bins are only read.
"""
import collections, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import press_knock as P, heat_or_tune as Q, shift_cam_cells as S
OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def high(f):
    """heat_or_tune's rows with their own rpm and load"""
    import csv
    o = []; p = None; last = -9; rev = os.path.basename(os.path.dirname(f)).split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, mph, fb = (float(q[c]) for c in ('time', 'RPM', 'MAF', 'MPH', 'FBKC'))
        except Exception: continue
        ev = p is not None and fb - p < -.9; new = ev and t - last > 3; last = t if ev else last; p = fb; l = a * 60 / max(n, 1)
        if mph > 50 and 2200 <= n < 4000 and 1 <= l < 2.5: o.append((rev, n, l, new))
    return o


if __name__ == '__main__':
    import emu_staged_19f as F, defs
    T = {t.name: t for t in defs.load().tables}['Base Timing Primary Cruise']; rom = S.M.ROMS['20.19f']; v = T.read(rom); xs, ys = T.axes[0].read(rom), T.axes[1].read(rom); D = [[0.] * len(xs) for _ in ys]
    for (y, x), new in F.T.items(): i = min(range(len(ys)), key=lambda k: abs(ys[k] - y)); j = min(range(len(xs)), key=lambda k: abs(xs[k] - x)); D[i][j] = new - v[i][j]; print(f'     {ys[i]:.0f} rpm load {xs[j]:.2f}: {D[i][j]:+.2f}')
    def at(n, l):
        def w(a, z):
            z = min(max(z, a[0]), a[-1]); k = max(i for i in range(len(a) - 1) if a[i] <= z); return k, (z - a[k]) / (a[k + 1] - a[k])
        i, f = w(ys, n); j, g = w(xs, l); return (D[i][j] * (1 - g) + D[i][j + 1] * g) * (1 - f) + (D[i + 1][j] * (1 - g) + D[i + 1][j + 1] * g) * f
    fs = [f for f in sorted(glob.glob(S.L + '*20.1*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(4) as p: A = [(r[0], r[2], r[3], r[4]) for o in p.map(P.log, [f for f in fs if os.path.basename(os.path.dirname(f)).split()[-1] in P.TU], 2) for r in o if r[1] == 'press']; B = [r for o in p.map(high, [f for f in fs if os.path.basename(os.path.dirname(f)).split()[-1] in Q.TU], 2) for r in o]
    for m, name, R in (('D1', 'after a press', A), ('D2', 'highway', B)):
        R = [r for r in R if r[0] != '20.18']; k = [at(r[1], r[2]) for r in R if r[3]]; q = [at(r[1], r[2]) for r in R if not r[3]]; h = lambda v: f'{sum(x < -.3 for x in v) / len(v):.0%} lose 0.3 and more, {sum(x < -.1 for x in v) / len(v):.0%} 0.1 and more, mean {st.fmean(v):+.2f}'
        say(m, len(k) > 20, f'{name}, without 20.18: {len(k)} knocks: {h(k)}; quiet rows: {h(q)}'); c = collections.Counter(int(r[1] // 400) * 400 for r in R if r[3]); t = collections.Counter(int(r[1] // 400) * 400 for r in R); print('     by rpm: ' + ', '.join(f'{a} {c[a]} in {t[a] * .04:.0f} s' for a in sorted(t)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
