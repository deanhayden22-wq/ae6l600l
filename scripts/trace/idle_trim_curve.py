#!/usr/bin/env python3
"""Plan row 1302, item 1302: is the lower warm idle trim with the air conditioning on a matter of the shape of "MAF Sensor Scaling" between 1.2 and 1.5 V?

  Warm idle standing, closed loop, airflow steady within 12 % over 1.6 s, 20.18a to 20.19f.  Trim = AFC + AFL + what the wideband lies over FFB, %.  Sensor volts come from the logged airflow through the curve of the tune that made the log (the logged volts move in steps of 0.02).
  Q1  control: volts found that way against the logged volts      Q2  tune curve over stock curve, by volts: where the tune has a bump      Q3  trim by volts, as driven, and with the same rows read through the STOCK shape: how much of the swing is left
  Q4  same log, air conditioning on (over 4.75 g/s) less off (under 4.35): as driven, through the stock shape, and through the best fixed leak (g/s past the sensor)      Q5  the same bumps while driving: trim by volts, closed loop, airflow steady within 8 % over 0.5 s      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); sys.path[:0] = [S]
import defs
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; T = defs.load().get('MAF Sensor Scaling'); ROM = os.path.join(S, '..', 'rom')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def curve(name):
    b = open(os.path.join(ROM, name), 'rb').read(); y = T.read(b); return T.axes[0].read(b), y[0] if isinstance(y[0], list) else y


def at(x, y, v): i = next((i for i in range(1, len(x)) if x[i] >= v), len(x) - 1); return y[i - 1] + (y[i] - y[i - 1]) * (v - x[i - 1]) / (x[i] - x[i - 1])


STOCK = curve('ae5l600l.bin'); CU = {t: curve(f'AE5L600L 20g rev {t}.bin') for t in TU}


def log(f):
    t = os.path.basename(os.path.dirname(f)).split()[-1]; x, y = CU[t]; o = []; h = collections.deque(maxlen=40); M = collections.defaultdict(list); cut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: tm, r, m, u, s, a, e, b, w, c, l = [float(q[k]) for k in ('time', 'RPM', 'MAF', 'MAF(V)', 'MPH', 'Accelerator', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL')]
        except (KeyError, TypeError, ValueError): continue
        h.append(m); cut = tm if w > 16.5 else cut; z = list(h)[-13:]
        if s > 3 and e > 175 and 14.1 < b < 15 and tm - cut > 1.5 and len(z) == 13 and max(z) - min(z) < .08 * m and 5 < m < 14: M[int(at(y, x, m) / .04 + 1e-6)].append(c + l + 100 * (w / b - 1))
        if s < 1 and a < .3 and e > 175 and 650 < r < 1000 and 14.1 < b < 15 and len(h) == 40 and max(h) - min(h) < .12 * m and 3.4 < m < 7: v = at(y, x, m); o.append((v, m, c + l + 100 * (w / b - 1), at(*STOCK, v), u))
    return t, o, {k: st.mean(v) for k, v in M.items() if len(v) >= 75}


def less(L, f):
    """on less off per log: mean trim of f(row) over 4.75 g/s less under 4.35"""
    D = []
    for o in L:
        a = [f(x) for x in o if x[1] > 4.75]; b = [f(x) for x in o if x[1] < 4.35]
        if len(a) >= 75 and len(b) >= 75: D.append(st.mean(a) - st.mean(b))
    r = sorted(st.mean(random.choices(D, k=len(D))) for _ in range(2000)); return st.mean(D), r[50], r[1949], len(D)


if __name__ == '__main__':
    F = [f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv')) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU]; random.seed(1)
    with Pool(8) as p: Z = p.map(log, sorted(F, key=os.path.getsize, reverse=True), 1)
    R = [x for t, o, _ in Z for x in o]; d = st.mean(x[0] - x[4] for x in R); say('Q1', abs(d) < .01, f'{len(R)} rows ({len(R) * .04 / 60:.0f} min): volts from airflow less logged volts {d:+.4f} V')
    vs = [1.20 + .02 * k for k in range(18)]; print('     tune / stock curve: ' + ', '.join(f'{v:.2f} V {100 * (at(*CU["20.19c"], v) / at(*STOCK, v) - 1):+.1f} %' for v in vs)); print('     g/s per 0.01 V, 20.19c: ' + ', '.join(f'{x0:.3f}-{x1:.3f} {(y1 - y0) / (x1 - x0) / 100:.2f}' for (x0, y0), (x1, y1) in zip(zip(*CU['20.19c']), list(zip(*CU['20.19c']))[1:]) if 1.2 < x0 < 1.6)); say('Q2', True, 'table above')
    fix = lambda x: 100 * ((1 + x[2] / 100) * x[1] / x[3] - 1); B = collections.defaultdict(list)
    for t, o, _ in Z:
        C = collections.defaultdict(list); [C[int(x[0] / .02 + 1e-6)].append(x) for x in o]
        for k, w in C.items():
            if len(w) >= 75: B[k].append((st.mean(x[2] for x in w), st.mean(fix(x) for x in w)))
    G = {k: (st.median(a for a, b in w), st.median(b for a, b in w), len(w)) for k, w in B.items() if len(w) >= 3}; print('     trim by volts, as driven / stock shape (logs): ' + ', '.join(f'{k * .02 + .01:.2f} V {a:+.1f} / {b:+.1f} ({n})' for k, (a, b, n) in sorted(G.items())))
    sw = [max(g[j] for g in G.values()) - min(g[j] for g in G.values()) for j in (0, 1)]; say('Q3', sw[1] < .6 * sw[0], f'highest less lowest: {sw[0]:.1f} points as driven, {sw[1]:.1f} through the stock shape')
    L = [o for _, o, _m in Z]; p = lambda q: f'{q[0]:+.1f} ({q[1]:+.1f} to {q[2]:+.1f})'; a = less(L, lambda x: x[2]); b = less(L, fix); say('Q4', abs(b[0]) < .4 * abs(a[0]), f'on less off, {a[3]} logs: as driven {p(a)} %, through the stock shape {p(b)} %')
    for lk in (.1, .2, .3, .4, .6, .8):
        g = lambda x: 100 * ((1 + x[2] / 100) * x[1] / (x[1] + lk) - 1); E = collections.defaultdict(list)
        for k in B: E[k] = [st.mean([g(x) for x in o if int(x[0] / .02 + 1e-6) == k]) for o in L if sum(int(x[0] / .02 + 1e-6) == k for x in o) >= 75]
        q = [st.median(E[k]) for k in G]; print(f'     a leak of {lk} g/s instead: on less off {p(less(L, g))} %, highest less lowest by volts {max(q) - min(q):.1f} points')
    V = collections.defaultdict(list); [V[k].append(v) for z in Z for k, v in z[2].items()]; V = {k: st.median(v) for k, v in V.items() if len(v) > 9}; r = lambda k: 100 * (at(*CU['20.19c'], k * .04 + .02) / at(*STOCK, k * .04 + .02) - 1)
    print('     driving, trim (tune / stock curve): ' + ', '.join(f'{k * .04 + .02:.2f} V {V[k]:+.1f} ({r(k):+.1f})' for k in sorted(V))); K = [k for k in sorted(V) if k - 1 in V]; c = st.correlation([V[k] - V[k - 1] for k in K], [r(k) - r(k - 1) for k in K]); say('Q5', c < -.5, f'step to step the trim goes against the bump of the curve: correlation {c:+.2f} over {len(K)} steps')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
