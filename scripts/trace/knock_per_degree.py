#!/usr/bin/env python3
"""Plan row 766, item 966: how much knock does one degree of timing or of intake cam bring?

  Tune steps as experiments: for each row of the logs before and after a step, both maps are read at its rpm and load, so the change of cam and base timing at that point is known.  Knock = FBKC falls by 1.4.  Rows over 12 psi absolute and 1200 rpm, pedal down.
  Fit: in each cell (400 rpm, 0.2 load, size of the change) the share of knocks that fall after the step is  rows after / rows before x exp(c + a x degrees).  c takes up what changed everywhere (weather, roads), a is the rate per degree.  Ranges: logs drawn anew 200 times.
  D1  20.18 to 20.18a, cam down      D2  20.19c to 20.19e, cam up 2 to 4      D3  20.18a to 20.19, base timing +1 and -1      D4  does the fit find a planted rate?      D5  control: logs of 20.18a dealt into two halves
  D6  inside one cell of one tune, knock against logged timing, without any step      Logs and bins are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
M, L, OK = S.M, S.L, []; BT, CAM = 'base timing', 'cam'; G = lambda r, t: S.grid(M.ROMS[r], S.N if t == CAM else S.T['Base Timing Primary Non-Cruise'])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    rev = os.path.basename(os.path.dirname(f)).split()[-1]; o = []; p = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: x = [float(q[k]) for k in ('RPM', 'MAF', 'MAP', 'FBKC', 'Accelerator', 'Timing', 'FLKC')]
        except Exception: continue
        if p and x[2] > 12 and x[0] > 1200 and x[4] > 1: o.append((x[0], x[1] * 60 / x[0], x[3] - p[3] < -.9, p[5] - p[3] - p[6]))
        p = x
    return rev, o


def cells(o, a, b, t):
    """one log: {(rpm, load, change): [rows, knocks]}"""
    A, B = G(a, t), G(b, t); C = collections.defaultdict(lambda: [0, 0]); memo = {}
    for n, l, k, _ in o:
        h = int(n // 50), int(l / .05)
        if h not in memo: u, v = h[0] * 50 + 25, h[1] * .05 + .025; memo[h] = round((S.look(B, v, u) - S.look(A, v, u)) * 2) / 2
        z = C[int(n // 400), int(l / .2), memo[h]]; z[0] += 1; z[1] += k
    return dict(C)


def fit(X, Y):
    """X, Y: cells of the logs before and after -> log rate per degree"""
    D = collections.defaultdict(lambda: [0, 0, 0, 0])
    for j, W in ((0, X), (2, Y)):
        for w in W:
            for k, (n, e) in w.items(): D[k][j] += n; D[k][j + 1] += e
    D = [(k[2], v) for k, v in D.items() if v[0] >= 50 and v[2] >= 50 and v[1] + v[3]]; c = a = 0.
    for _ in range(40):
        g = [0, 0]; h = [1e-3, 0, 1e-3]
        for d, (n0, k0, n1, k1) in D: e = max(min(math.log(n1 / n0) + c + a * d, 30), -30); p = 1 / (1 + math.exp(-e)); n = k0 + k1; g[0] += k1 - n * p; g[1] += d * (k1 - n * p); w = n * p * (1 - p); h[0] += w; h[1] += w * d; h[2] += w * d * d
        q = h[0] * h[2] - h[1] ** 2
        if q <= 1e-9: return None
        dc, da = (g[0] * h[2] - g[1] * h[1]) / q, (g[1] * h[0] - g[0] * h[1]) / q; c += max(min(dc, 1), -1); a += max(min(da, .3), -.3)
    return a


def step(Z, a, b, t, n=200):
    """(rate per degree, low, high, text by size of change)"""
    X, Y = ([cells(o, a, b, t) for r, o in Z if r == k and o] for k in (a, b)); r = random.Random(7); m = fit(X, Y); B = sorted(v for v in (fit(r.choices(X, k=len(X)), r.choices(Y, k=len(Y))) for _ in range(n)) if v is not None); N = collections.defaultdict(lambda: [0, 0, 0, 0])
    for j, W in ((0, X), (2, Y)):
        for w in W:
            for k, (c, e) in w.items(): d = k[2] if t == BT and abs(k[2]) < 2 else 3 * round(k[2] / 3) if t == CAM else round(k[2]); N[round(d)][j] += c; N[round(d)][j + 1] += e
    T = '; '.join(f'{d:+d} deg {1000 * v[1] / v[0]:.2f} to {1000 * v[3] / v[2]:.2f} ({v[1]} and {v[3]})' for d, v in sorted(N.items()) if v[0] > 1500 and v[2] > 1500); q = len(B); return math.exp(m), math.exp(B[q // 20]), math.exp(B[q * 19 // 20]), T


if __name__ == '__main__':
    with Pool(6) as p:
        Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1); J = [('20.18', '20.18a', CAM), ('20.19c', '20.19e', CAM), ('20.18a', '20.19', BT)]; R = p.starmap(step, [(Z,) + j for j in J])
    print('   knocks per 1000 rows before and after, by change of the map at that rpm and load (knocks)')
    for n, (a, b, t), (m, lo, hi, T), ok in zip(('D1', 'D2', 'D3'), J, R, (R[0][1] > 1, R[1][0] > .5, R[2][1] < 1.5)): say(n, ok, f'{a} to {b}, {t}: one degree more x {m:.2f} ({lo:.2f} to {hi:.2f});  {T}')
    X, Y = ([cells(o, '20.18', '20.18a', CAM) for v, o in Z if v == k and o] for k in ('20.18', '20.18a')); r = random.Random(3); draw = lambda W, f: [{k: (n, sum(r.random() < f(k[2]) for _ in range(n))) for k, (n, e) in w.items()} for w in W]; few, many = ([fit(draw(X, lambda d: q), draw(Y, lambda d: q * math.exp(.2 * d))) for _ in range(8)] for q in (.002, .02)); say('D4', abs(st.fmean(many) - .2) < .03, f'planted x {math.exp(.2):.2f} for each degree, 8 times: found {math.exp(st.fmean(many)):.2f} with many knocks (spread {st.pstdev(many):.2f}), {math.exp(st.fmean(few)):.2f} with as few as in the logs (spread {st.pstdev(few):.2f})')
    W = [(v, o) for v, o in Z if v == '20.18a' and o]; m = step([(('20.18', '20.18a')[i % 2], o) for i, (v, o) in enumerate(W)], '20.18', '20.18a', CAM); say('D5', m[1] < 1 < m[2], f'control, 20.18a in two halves: x {m[0]:.2f} ({m[1]:.2f} to {m[2]:.2f})')
    C = collections.defaultdict(lambda: ([], []))
    for v, o in Z:
        for n, l, k, x in o: C[v, int(n // 400), int(l / .1)][k].append(x)
    d = [x - st.fmean(a) for a, b in C.values() if len(a) > 100 for x in b]; m, e = st.fmean(d), st.pstdev(d) / len(d) ** .5; say('D6', abs(m) < 1, f'inside one cell of one tune the timing before a knock is {m:+.2f} ({e:.2f}) degrees against the other rows: no sign that more timing brings knock, and no proof against it'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
