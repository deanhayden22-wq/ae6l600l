#!/usr/bin/env python3
"""Plan row 748, item 948: why injector time rises more than the airflow (item 602), and whether the tables behind it are right for the car.

  I1  whole program of 20.19e, airflow signal right and 6 % high: load, pulse [7344] (load x flow scaling x closed-loop correction), per-cylinder factor [7B6C]..[7B78], injector time [7D94]..[7DA0]: every step of the change
  I2  the factor comes from "Per Injector Pulse Width Compensation A..D" (rpm x [7344]): table value against the cell      I3  tables in all builds
  C1  logs, 20.18 to 20.19g, steady closed loop: the same sensor voltage and nearly the same rpm, so the airflow curve drops out; slope of AFC + AFL against the table.  0 = the table is what the injectors need, -1 = the closed loop has to undo it
  C2  the same by day      C3  a planted wrong table is found      Logs are only read.
"""
import bisect, collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import defs, emu_editor_limits as M, emu_staged_19f as F
from lean_step_on_car import G as GRID
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; r = M.ROMS['20.19e']
T = sorted((t for t in defs.load().tables if t.name.startswith('Per Injector Pulse Width Compensation') and t.name[-2] == ' '), key=lambda t: t.name); VV = [t.read(r) for t in T]; X = T[0].axes[0].read(r); Y = T[0].axes[1].read(r); ME = [[st.fmean(v[j][i] for v in VV) for i in range(len(X))] for j in range(len(Y))]


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def look(V, x, y):
    i = max(0, min(len(X) - 2, bisect.bisect(X, x) - 1)); j = max(0, min(len(Y) - 2, bisect.bisect(Y, y) - 1)); a = max(0, min(1, (x - X[i]) / (X[i + 1] - X[i]))); b = max(0, min(1, (y - Y[j]) / (Y[j + 1] - Y[j])))
    return (1 - b) * ((1 - a) * V[j][i] + a * V[j][i + 1]) + b * ((1 - a) * V[j + 1][i] + a * V[j + 1][i + 1])


def emu(k):
    g, n, x = k; c = F.W.Car('20.19e', dict(rpm=float(n), speed=n / 35., pedal=1.6, map=250. + 300 * 60 * g / n, maf=F.volts('20.19e', g * x)), force={0x6354: 0., 0x6350: 88., 0x6364: 20., 0x971C: 0, 0x9704: 0}); c.drive(9000)
    return k, c.f(0x63F8), c.f(0x7344), [c.f(0x7B6C + 4 * i) for i in range(4)], [c.f(0x7D94 + 4 * i) for i in range(4)]


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'MAP', 'AFC', 'AFL', 'AFR', 'MAF(V)')])
        except Exception: pass
    for i in range(3000, len(R) - 26, 5):
        x = R[i]; w = R[i - 25:i + 1:5]
        if x[4] == 0 or w[-1][0] - w[0][0] > 1.2 or x[1] < 1200 or min(y[6] for y in w) < 14.2 or max(y[6] for y in w) > 15.3 or max(y[1] for y in w) > 1.03 * min(y[1] for y in w) or max(y[2] for y in w) > 1.06 * min(y[2] for y in w): continue
        o.append((x[1], x[7], look(ME, 4.915 * 60 * x[2] / x[1] * GRID(x[3] / .01933677, x[1]) * (1 + (x[4] + x[5]) / 100), x[1]), x[4] + x[5]))
    return f[len(L):].split('/')[0], o


def slope(A, plant=0.):
    """within one sensor voltage (0.02 V) of one day"""
    C = collections.defaultdict(list); xs = []; ys = []; [C[round(a[1] / .02)].append(a) for a in A]
    for v in C.values():
        if len(v) >= 20: m = st.fmean(a[2] for a in v); c = st.fmean(a[3] - plant * a[2] for a in v); xs += [a[2] - m for a in v]; ys += [a[3] - plant * a[2] - c for a in v]
    return (sum(x * y for x, y in zip(xs, ys)), sum(x * x for x in xs), len(xs))


def pool(D, plant=0.):
    v = {k: slope(o, plant) for k, o in D.items()}; v = {k: x for k, x in v.items() if x[2] > 300}; b = sum(x[0] for x in v.values()) / sum(x[1] for x in v.values()); J = [sum(x[0] for q, x in v.items() if q != k) / sum(x[1] for q, x in v.items() if q != k) for k in v]; n = len(J)
    return b, ((n - 1) / n * sum((j - st.fmean(J)) ** 2 for j in J)) ** .5, {k: x[0] / x[1] for k, x in v.items()}, sum(x[2] for x in v.values())


if __name__ == '__main__':
    P = [(8.3, 1500), (8.3, 2000), (8.3, 2500), (10., 1500), (10., 2500)]
    with Pool(8) as p: E = {z[0]: z[1:] for z in p.map(emu, [(g, n, x) for g, n in P for x in (1., 1.06)], 1)}; Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.1[89]*/log[0-9]*.csv')) if '_stale' not in f], 1)
    up = lambda a, b: 100 * (b / a - 1); d = []; print('   true g/s, rpm: change of load, base pulse, per-cylinder factor (mean of four), injector time %; base pulse ms')
    for g, n in P: a, b = E[g, n, 1.], E[g, n, 1.06]; v = (up(a[0], b[0]), up(a[1], b[1]), up(sum(a[2]), sum(b[2])), up(sum(a[3]), sum(b[3]))); d.append(v); print(f'     {g} {n}: ' + ' '.join(f'{x:+.2f}' for x in v) + f'   {a[1] / 1000:.2f} > {b[1] / 1000:.2f}')
    say('I1', all(abs((1 + v[1] / 100) * (1 + v[2] / 100) * 100 - 100 - v[3]) < .25 for v in d), 'load and the per-cylinder factor together give the whole change of injector time')
    perm = max(abs(1 + look(VV[i], z[1] / 1000, k[1]) / 100 - z[2][i]) for k, z in E.items() for i in range(4)); say('I2', perm < .012, f'cell against table: largest difference {100 * perm:.1f} points')
    say('I3', len({tuple(tuple(map(tuple, t.read(M.ROMS[n]))) for t in T) for n in M.ROMS}) == 1, f'the four tables are stock in all {len(M.ROMS)} files'); D = collections.defaultdict(list); [D[k].extend(o) for k, o in Z]; b, se, day, n = pool(D)
    say('C1', b - 2 * se > -1 and abs(b) < 3 * se + .3, f'{n} steady rows, {len(day)} days: slope {b:+.2f}, uncertainty {se:.2f} (leaving out one day at a time)'); say('C2', md(day.values()) > -.6, 'by day: ' + ', '.join(f'{k} {x:+.2f}' for k, x in day.items()) + f'; middle {md(day.values()):+.2f}')
    q = pool(D, 1.)[0]; say('C3', q < b - .9, f'table that is wrong altogether, planted: {q:+.2f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
