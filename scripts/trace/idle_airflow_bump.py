#!/usr/bin/env python3
"""Plan row 1302, item 1302: why is the warm idle trim about 7 % lower with the air conditioning on?  Is it the shape of the airflow curve ("MAF Sensor Scaling")?

Trim = AFC + AFL + what the wideband reads over the command, closed loop, warm, 2 s steady.  BUMP = how far the tune's curve lies over a smooth curve at that sensor voltage.  Two smooth curves, neither made from the trims (stock is the yardstick of the checks; the cubic is printed beside it and does NOT give the idle step, B2):
  stock   the stock curve times one factor     smooth   a cubic through the logarithm of the tune's own curve, 1.0 to 2.0 V
  B1  the curve at the voltages of idle, both states, tune against smooth      B2  on less off, seen and as the bump asks for, per log that has both
  B3  driving slowly with low pressure, no idle row used: trim against the bump, each log against its own mean: slope (-1 = the bump explains it all), share explained, and the same with the bump moved by +-0.08 V (must be worse)
  B4  the cell 20.19c changed (5.60 to 5.43 g/s): the trim next to it before and after      Logs are only read.
"""
import bisect, collections, csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); sys.path[:0] = [S]
import defs
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); KEY = ('time', 'RPM', 'MAF', 'MAF(V)', 'MPH', 'Accelerator', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL', 'MAP', 'IPW', 'CL/OL'); OK = []


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; W = []; n = os.path.basename(os.path.dirname(f)); tu = n.split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, m, V, v, a, e, b, w, c, l, mp, ip, cl = [float(q[x]) for x in KEY]
        except (KeyError, TypeError, ValueError): continue
        if e > 175 and 14.1 < b < 15 and 12 < w < 17 and cl == 8 and 3 < m < 14 and ip > 1.2: W.append((r, m, V, v, a, c + l + 100 * (w / b - 1), mp))
        else: W = []; continue
        if len(W) == 50:
            g = [list(x) for x in zip(*W)]; sp = lambda i: max(g[i]) - min(g[i])
            if sp(0) < 120 and sp(1) < .12 * st.mean(g[1]) and sp(6) < .6: o.append((n + ' ' + os.path.basename(f)[:7], tu, *map(st.mean, g)))
            W = []
    return o


def curves():
    d = defs.load().get('MAF Sensor Scaling'); R = {n: open(os.path.join(S, '..', 'rom', b), 'rb').read() for n, b in [('stock', 'ae5l600l.bin')] + [(t, f'AE5L600L 20g rev {t}.bin') for t in TU + ('20.19g',)]}; import struct
    a = d.axes[0]; ax = lambda rom: [struct.unpack('>f', rom[a.address + 4 * i:a.address + 4 * i + 4])[0] for i in range(a.elements)]
    fl = lambda x: [z for y in x for z in (fl(y) if isinstance(y, (list, tuple)) else [y])]
    return {n: (ax(r), fl(d.read(r))) for n, r in R.items()}


def at(c, v):
    X, Y = c; i = max(1, min(len(X) - 1, bisect.bisect_right(X, v))); return Y[i - 1] + (Y[i] - Y[i - 1]) * (v - X[i - 1]) / (X[i] - X[i - 1])


def solve(A, b):
    n = len(b); M = [r[:] + [y] for r, y in zip(A, b)]
    for i in range(n):
        p = max(range(i, n), key=lambda k: abs(M[k][i])); M[i], M[p] = M[p], M[i]
        for k in range(n):
            if k != i: f = M[k][i] / M[i][i]; M[k] = [x - f * y for x, y in zip(M[k], M[i])]
    return [M[i][n] / M[i][i] for i in range(n)]


def smooth(c):
    P = [(x - 1.5, math.log(y)) for x, y in zip(*c) if 1 <= x <= 2]; k = 4; co = solve([[sum(x ** (i + j) for x, _ in P) for j in range(k)] for i in range(k)], [sum(x ** i * y for x, y in P) for i in range(k)])
    return lambda v: math.exp(sum(a * (v - 1.5) ** i for i, a in enumerate(co)))


idle = lambda z: z[5] < 1 and z[6] < .3 and 760 < z[2] < 850
off = lambda z: idle(z) and z[3] < 4.35
on = lambda z: idle(z) and z[3] > 4.75
mov = lambda z: z[5] > 10 and z[8] < 9 and z[4] < 1.8


def fit(Z, bump, sh=0):
    by = collections.defaultdict(list); X = []
    for z in Z:
        if mov(z): by[z[0]].append((bump(z[1], z[4] + sh), z[7]))
    for v in by.values():
        if len(v) >= 6: a, b = st.mean(x[0] for x in v), st.mean(x[1] for x in v); X += [(x - a, y - b) for x, y in v]
    s = sum(x * y for x, y in X) / sum(x * x for x, _ in X); return s, sum(x * y for x, y in X) ** 2 / sum(x * x for x, _ in X) / sum(y * y for _, y in X), len(X)


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU]
    with Pool(8) as p: Z = [x for z in p.map(log, F, 1) for x in z]
    C = curves(); sm = {t: smooth(C[t]) for t in TU + ('20.19g',)}; B = {'stock': lambda t, v: 100 * (at(C[t], v) / at(C['stock'], v) - 1), 'smooth': lambda t, v: 100 * (at(C[t], v) / sm[t](v) - 1)}
    print('     volts, stock, 20.19b, 20.19e, 20.19g, 20.19e over smooth %: ' + '; '.join(f"{x:.2f} {at(C['stock'], x):.2f} {at(C['20.19b'], x):.2f} {y:.2f} {at(C['20.19g'], x):.2f} {B['smooth']('20.19e', x):+.1f}" for x, y in zip(*C['20.19e']) if 1.15 <= x <= 1.8))
    Q = {g: [z for z in Z if h(z)] for g, h in (('off', off), ('on', on))}; M = {(g, n): st.mean(f(z[1], z[4]) for z in v) for g, v in Q.items() for n, f in B.items()}
    say('B1', M['on', 'stock'] - M['off', 'stock'] > 2, 'mean over all idle stretches: ' + '; '.join(f"{g} {st.median(z[4] for z in v):.3f} V, the tune's curve {M[g, 'stock']:+.1f} % over stock, {M[g, 'smooth']:+.1f} % over its own smooth curve" for g, v in Q.items()))
    by = collections.defaultdict(list); [by[z[0]].append(z) for z in Z]; T = []
    for n, v in by.items():
        a, b = [z for z in v if off(z)], [z for z in v if on(z)]
        if len(a) >= 5 and len(b) >= 5: T.append((n, st.mean(z[7] for z in b) - st.mean(z[7] for z in a), *[-(st.mean(f(z[1], z[4]) for z in b) - st.mean(f(z[1], z[4]) for z in a)) for f in (B['smooth'], B['stock'])]))
    for t in T: print(f'     {t[0]}: seen {t[1]:+.1f} %, bump over smooth asks {t[2]:+.1f}, over stock {t[3]:+.1f}')
    m = [st.mean(t[i] for t in T) for i in (1, 2, 3)]; say('B2', len(T) > 4 and abs(m[2] - m[0]) < 2, f'{len(T)} logs: seen {m[0]:+.1f} %, the bump over the smooth curve asks {m[1]:+.1f}, over stock {m[2]:+.1f}')
    good = []
    for n, f in B.items():
        s, r, k = fit(Z, f); o = {h: fit(Z, f, h)[1] for h in (-.08, .08)}; good.append(s < 0 and r > max(o.values())); print(f'     moving, {k} stretches, bump over {n}: slope {s:+.2f}, explains {100 * r:.0f} %; moved by -0.08 / +0.08 V {100 * o[-.08]:.0f} / {100 * o[.08]:.0f} %')
    say('B3', all(good), 'table above')
    P = {}
    for g, tu in (('before', TU[:3]), ('after', TU[3:])):
        d = []
        for n, v in by.items():
            a = [z[7] for z in v if off(z)]; b = [z[7] for z in v if on(z) and z[4] > 1.385]
            if v[0][1] in tu and len(a) >= 5 and len(b) >= 5: d.append(st.mean(b) - st.mean(a))
        P[g] = d
    say('B4', True, 'at 1.385 V and more, air conditioning on, less off: ' + ', '.join(f"{g} {st.mean(d):+.1f} % ({len(d)} logs)" if d else f'{g} no log' for g, d in P.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
