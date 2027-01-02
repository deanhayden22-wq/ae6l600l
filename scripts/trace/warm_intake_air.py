#!/usr/bin/env python3
"""Plan row 747, item 947: what warm intake air costs in timing on the road.  Adds to items 481 (0.39 degrees per 10 F, proven in the logs) and 551.

  outside air = lowest intake air reading of that log after 5 min of driving (a stand-in: no log holds the real one; the sensor sits before the turbo).
  W1  intake air over outside air, by speed      W2  after a stand: seconds of driving until half the extra heat is gone, by mean speed
  W3  every pull (manifold pressure over 22 psi absolute, about 7.5 psi boost, over 2500 rpm, 1 s or more): "Timing Compensation A (IAT)" of 20.19e at the intake air of the pull and at outside air; the difference is the cost of heat soak
  W4  the same pulls by minutes since the last stand of 60 s      W5  change of intake air inside a pull      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import defs, emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q['time']), float(q['MPH']), float(q['IAT']), float(q['RPM']), float(q['MAP'])])
        except Exception: pass
    R = R[::5]
    if len(R) < 2000: return None
    late = [x[2] for x in R if x[0] - R[0][0] > 300 and x[1] > 30]
    if len(late) < 300: return None
    out = sorted(late)[len(late) // 100]; B = collections.defaultdict(list); cool = []; pulls = []; s = None; end = -1e9; run = []
    for i, x in enumerate(R):
        if x[0] - R[0][0] > 300 and i % 5 == 0: B[0 if x[1] < 1 else 1 if x[1] < 20 else 2 if x[1] < 45 else 3 if x[1] < 65 else 4].append(x[2] - out)
        if x[1] < 1 and x[3] > 400: s = s or x[0]
        else:
            if s and x[0] - s > 60:
                end = x[0]
                if x[2] - out > 20:
                    k = next((y for y in R[i:i + 3000] if y[2] - out <= (x[2] - out) / 2), None)
                    if k and not any(y[1] < 1 for y in R[i + 5:i + 5 + int((k[0] - x[0]) * 5)]): cool.append((k[0] - x[0], st.fmean(y[1] for y in R[i:i + max(2, int((k[0] - x[0]) * 5))]), x[2] - out))
            s = None
        if x[4] > 22 and x[3] > 2500: run.append(x)
        else:
            if run and run[-1][0] - run[0][0] >= 1: pulls.append((run[0][2], run[-1][2] - run[0][2], out, run[0][0] - end))
            run = []
    return f[len(LOGS):], out, {k: (len(v), sum(v)) for k, v in B.items()}, {k: sorted(v)[int(.95 * len(v))] for k, v in B.items()}, cool, pulls


if __name__ == '__main__':
    t = next(t for t in defs.load().tables if t.name == 'Timing Compensation A (IAT)'); r = M.ROMS['20.19e']; V = t.read(r); X = t.axes[0].read(r); print('   table, F: degrees ', '  '.join(f'{a:.0f}: {b:.1f}' for a, b in zip(X, V)))
    def deg(f): i = max(0, min(len(X) - 2, sum(a <= f for a in X) - 1)); return V[i] + max(0, min(1, (f - X[i]) / (X[i + 1] - X[i]))) * (V[i + 1] - V[i])
    with Pool(4) as p: Z = [z for z in p.map(log, sorted(glob.glob(LOGS + '*20.*/log*.csv')), 1) if z]
    m = []; print('   intake air over outside air, F: mean (95 % point, middle of the logs)')
    for k, n in enumerate(('standing', '1-20 mph', '20-45', '45-65', 'over 65')): a = [z[2][k] for z in Z if k in z[2]]; m.append(sum(x[1] for x in a) / sum(x[0] for x in a)); print(f'     {n:9} {m[-1]:5.1f}  ({md(z[3][k] for z in Z if k in z[3]):.0f})')
    say('W1', m[0] > m[2] > m[4], f'{m[0]:.0f} F over outside air standing, {m[4]:.0f} at highway speed ({len(Z)} logs)')
    c = [x for z in Z for x in z[4]]; a = [x[0] for x in c if x[1] < 25]; b = [x[0] for x in c if x[1] >= 25]; say('W2', len(a) > 5 and len(b) > 5 and max(md(a), md(b)) < 90, f'half of the extra heat is gone after {md(b):.0f} s at 25 mph and more ({len(b)}), {md(a):.0f} s slower ({len(a)})')
    P = [(*x, z[0]) for z in Z for x in z[5]]; co = sorted(deg(x[2]) - deg(x[0]) for x in P); al = sorted(-deg(x[0]) for x in P); q = lambda v, f: v[int(f * (len(v) - 1))]
    say('W3', len(P) > 50, f'{len(P)} pulls: table takes {q(al, .5):.1f} degrees in the middle, {q(al, .9):.1f} at 90 %, {al[-1]:.1f} at most; of this heat soak {q(co, .5):.1f}, {q(co, .9):.1f}, {co[-1]:.1f}'); w = []
    for lo, hi in ((0, 60), (60, 180), (180, 600), (600, 1e12)): v = [deg(x[2]) - deg(x[0]) for x in P if lo <= x[3] < hi]; w.append(st.fmean(v) if v else 0); print(f'     {lo}-{hi if hi < 1e6 else "more"} s after a stand: {len(v):3} pulls, heat soak costs {w[-1]:.1f} degrees')
    say('W4', w[0] > w[2], f'{w[0]:.1f} degrees in the first minute after a stand, {w[2]:.1f} after 3 to 10 min'); d = [x[1] for x in P]; say('W5', abs(md(d)) < 4, f'inside a pull the reading changes by {md(d):.0f} F (middle), {min(d):.0f} to {max(d):.0f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
