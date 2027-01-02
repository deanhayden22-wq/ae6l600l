#!/usr/bin/env python3
"""Plan row 796, item 995: what makes a pedal press knock?

  Press window = 0.5 to 2.5 s after the pedal was last under 20 %, load 1.0 to 3.3, 2400 to 5000 rpm (a gear change is a press too; split in P4).  Knock = first FBKC step after 3 s without one.  Tunes 20.17 and later.
  Control = rows of the same window, same tune, rpm within 200 and load within 0.15, no knock within 3 s.  Difference = knock row (one row before the step) less the middle of its controls; uncertainty by leaving out logs.
  P1  how many      P2  what the knocking presses had more or less of      P3  knocks per minute by cam over or under the map's share, by cam degrees at equal rpm and load      P4  after a gear change against pedal only      P5  steady driving as control      P6  by cam and air temperature      P7  steady driving against the rate of the presses      P8  by load      Logs are only read.
"""
import bisect, collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
L = S.L; OK = []; md = st.median; TU = ('20.17', '20.17a', '20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); Q = ('cam', 'cam less map', 'timing', 'air F', 'front AFR less FFB', 'pressure less target', 'load rise per 0.2 s', 'rpm rise per 0.2 s', 'plate', 'duty'); random.seed(1)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    rev = os.path.basename(os.path.dirname(f)).split()[-1]; g = S.grid(S.M.ROMS[rev], S.N); o = []; R = []; low = gear = last = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'Throttle', 'Timing', 'FBKC', 'IAT', 'MPH', 'avcs', 'MAP', 'Trgt_Boost', 'ATM(psi)', 'AFR', 'FFB', 'wgdc')])
        except Exception: pass
    K = [i for i in range(1, len(R)) if R[i][6] - R[i - 1][6] < -.9]; kt = [R[i][0] for i in K]; first = {i for j, i in enumerate(K) if not j or kt[j] - kt[j - 1] > 3}
    for i in range(25, len(R)):
        x = R[i]; y = R[i - 1]; z = R[i - 6]
        if x[3] < 20: low = x[0]
        if y[8] > 5 and x[8] > 5 and y[3] < 1 and abs(R[i - 20][1] / max(R[i - 20][8], 1) - x[1] / x[8]) > 8: gear = x[0]
        l = y[2] * 60 / max(y[1], 1)
        if not (2400 <= y[1] < 5000 and 1 <= l < 3.3 and x[8] > 8): continue
        if i not in first and ((k := bisect.bisect_left(kt, x[0] - 3)) < len(kt) and kt[k] < x[0] + 3): continue
        d = x[0] - low; w = 'press' if .5 <= d < 2.5 else 'steady' if d >= 5 else None
        if w is None: continue
        o.append((rev, w, y[1], l, i in first, x[0] - gear < 3, (y[9], y[9] - S.look(g, l, y[1]), y[5], y[7], y[13] - y[14], y[10] - y[11] - y[12], l - z[2] * 60 / max(z[1], 1), y[1] - z[1], y[4], y[15]), f))
    return o


if __name__ == '__main__':
    with Pool(4) as p: D = [r for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.1*/log[0-9]*.csv')) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) for r in o]
    def diff(w, sub=lambda r: True):
        V = [r for r in D if r[1] == w and sub(r)]; C = collections.defaultdict(list)
        for r in V:
            if not r[4]: C[r[0], int(r[2] // 200), int(r[3] / .15)].append(r)
        o = []
        for k in (r for r in V if r[4]):
            a, b = int(k[2] // 200), int(k[3] / .15); c = [r for i in (-1, 0, 1) for j in (-1, 0, 1) for r in C[k[0], a + i, b + j] if abs(r[2] - k[2]) < 200 and abs(r[3] - k[3]) < .15]
            if len(c) >= 40: o.append((k, [k[6][q] - st.fmean(r[6][q] for r in c) for q in range(len(Q))]))
        return V, o
    V, o = diff('press'); k = [r for r in V if r[4]]; say('P1', len(o) > 20, f'{len(k)} knocks in {len(V) * .04 / 60:.1f} minutes of press window, {len(o)} with 40 and more control rows, {len({r[7] for r in k})} logs; by tune ' + ', '.join(f'{t} {sum(r[0] == t for r in k)} in {sum(r[0] == t for r in V) * .04:.0f} s' for t in TU))
    def tab(o):
        for q, n in enumerate(Q):
            v = [d[q] for _, d in o]; m = st.fmean(v); by = collections.defaultdict(list); [by[a[7]].append(d[q] - m) for a, d in o]; u = math.sqrt(sum(sum(x) ** 2 for x in by.values())) / len(v); print(f'       {n:22} {m:+7.2f} ({u:.2f})  {m / max(u, 1e-9):+5.1f} times, more in {sum(x > 0 for x in v)} of {len(v)}')
    tab(o); V5, o5 = diff('steady'); print(f'P5   steady: {sum(r[4] for r in V5)} knocks in {len(V5) * .04 / 60:.0f} minutes'); tab(o5)
    for n, s in (('after a gear change', lambda r: r[5]), ('pedal only', lambda r: not r[5])): a, b = diff('press', s); print(f'P4   {n}: {sum(r[4] for r in a)} knocks in {len(a) * .04 / 60:.1f} min'); tab(b) if len(b) > 8 else None
    for w, X in (('press', V), ('steady', V5)):
        for n, q, B in (('cam', 0, (0, 10, 15, 20, 25, 40)), ('air', 3, (0, 60, 75, 85, 95, 110, 200))): print(f'     {w} by {n}: ' + ', '.join(f'{a} to {b} {60 * sum(r[4] for r in v) / (len(v) * .04):.1f} a min ({sum(r[4] for r in v)})' for a, b in zip(B, B[1:]) for v in [[r for r in X if a <= r[6][q] < b]] if len(v) > 300))
    def strat(X, lim, n):
        L_ = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0, 0, 0]))
        for r in X: h = r[6][0] >= lim; q = L_[r[7]][int(r[2] // 300), int(r[3] / .25)]; q[h] += 1; q[2 + h] += r[4]
        def rr(ks):
            c = collections.defaultdict(lambda: [0, 0, 0, 0])
            for k in ks:
                for a, v in L_[k].items(): c[a] = [x + y for x, y in zip(c[a], v)]
            v = [x for x in c.values() if x[0] > 50 and x[1] > 50]; a = sum(x[3] * x[0] / (x[0] + x[1]) for x in v); b = sum(x[2] * x[1] / (x[0] + x[1]) for x in v); return a / b if b else 99, sum(x[3] for x in v), sum(x[2] for x in v)
        ks = list(L_); m = rr(ks); bs = sorted(rr(random.choices(ks, k=len(ks)))[0] for _ in range(200)); print(f'P3   {n}: cam {lim} and more against less, same rpm and load: x {m[0]:.1f} ({bs[10]:.1f} to {bs[189]:.1f}), {m[1]} and {m[2]} knocks')
    for lim in (14, 16, 18, 20): strat(V, lim, 'press')
    strat([r for r in V if r[0] != '20.18'], 16, 'press without 20.18'); strat(V + V5, 16, 'press and steady')
    c = collections.defaultdict(lambda: [0, 0, 0, 0]); N = [r for r in V + V5 if r[0] != '20.18']
    for r in N: q = c[int(r[2] // 300), int(r[3] / .25)]; h = r[1] == 'press'; q[h] += 1; q[2 + h] += r[4]
    v = [x for x in c.values() if x[0] > 50 and x[1] > 50]; e = sum(x[3] / x[1] * x[0] for x in v); k5 = sum(x[2] for x in v); say('P7', e > k5, f'steady driving, without 20.18: {k5} knocks where the rate of the presses at the same rpm and load gives {e:.1f}'); print('P8   press by load: ' + ', '.join(f'{a} to {b} {60 * sum(r[4] for r in w) / (len(w) * .04):.1f} a min ({sum(r[4] for r in w)})' for a, b in ((1, 1.25), (1.25, 1.5), (1.5, 2), (2, 3.3)) for w in [[r for r in V if a <= r[3] < b]]))
    for a in range(2400, 4800, 400): v = [r for r in V if a <= r[2] < a + 400]; print(f'     {a} rpm: {sum(r[4] for r in v)} in {len(v) * .04:.0f} s, cam {md(r[6][0] for r in v):.0f}; ' + ', '.join(f'load {x:.2f} {sum(r[4] for r in w)}/{len(w) * .04:.0f} s' for x in (1, 1.25, 1.5, 2, 2.5) for w in [[r for r in v if x <= r[3] < {1: 1.25, 1.25: 1.5, 1.5: 2, 2: 2.5, 2.5: 3.3}[x]]] if len(w) > 100))
    say('P2', all(abs(st.fmean(d[q] for _, d in o)) < x for q, x in ((0, 1), (2, 1), (3, 8))), 'cam within 1 degree, timing within 1 and air within 8 F of the quiet presses')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
