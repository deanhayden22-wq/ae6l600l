#!/usr/bin/env python3
"""Plan row 751, item 951: does the engine breathe the same all year?

  breathing = airflow / (rpm x manifold pressure), brought to one intake air temperature: the share of the cylinder that gets filled, in a unit of its own.
  Warm, steady rows (rpm within 3 %, pressure within 0.4 psi over 1 s).  Cells of 400 rpm x 2 psi x 5 degrees of logged cam.  Each day is compared with the median of all days in the same cell; a day's figure is the median over its cells.
  Airflow is taken from the logged sensor voltage through the curve of 20.19e, so edits of the curve do not count.
  B1  how airflow goes with temperature, from May to August only      B2  days out of boost (also shown: in boost and over 20 psi)      B3  winter against summer      B4  a planted fault: 5 % more airflow on the last day is found      Logs are only read.
"""
import bisect, collections, csv, math, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import defs, emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    t = next(t for t in defs.load().tables if t.name == 'MAF Sensor Scaling'); G = t.read(M.ROMS['20.19e']); U = t.axes[0].read(M.ROMS['20.19e']); R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAP', 'MAF(V)', 'IAT', 'avcs')])
        except Exception: continue
        k = max(0, min(len(U) - 2, bisect.bisect(U, R[-1][3]) - 1)); R[-1][3] = G[k] + (R[-1][3] - U[k]) / (U[k + 1] - U[k]) * (G[k + 1] - G[k])
    o = []; d = f[len(L):].split('/')[0].split()[0]
    for i in range(8000 if R and R[0][1] < 400 else 1000, len(R) - 13, 3):
        x = R[i]; a, b = R[i - 12], R[i + 12]
        if x[1] < 1400 or b[0] - a[0] > 1.1: continue
        sl = R[i - 12:i + 13:6]; s = max(y[1] for y in sl) < 1.03 * min(y[1] for y in sl) and max(y[2] for y in sl) - min(y[2] for y in sl) < .4
        pull = x[2] > 20 and abs(b[2] - a[2]) < 3
        if s or pull: o.append((s, (int(x[1] // 400), int(x[2] // 2), int(x[5] // 5)), x[2], 1e6 * x[3] / (x[1] * x[2]), (x[4] + 459.7) / 540))
    return d, o


def days(A, pick, e=1.):
    C = collections.defaultdict(lambda: collections.defaultdict(list))
    for d, o in A:
        for r in o:
            if pick(r): C[r[1]][d].append(r[3] * r[4] ** e)
    V = collections.defaultdict(list)
    for c, D in C.items():
        D = {d: md(v) for d, v in D.items() if len(v) >= 8}
        if len(D) >= 4:
            m = md(D.values()); [V[d].append(100 * (v / m - 1)) for d, v in D.items()]
    return {d: (md(v), len(v)) for d, v in V.items() if len(v) >= 4}


def warmth(A, pick):
    """airflow ~ T ** -e in the same cell: fitted on day medians of May to August"""
    C = collections.defaultdict(lambda: collections.defaultdict(list)); P = []
    for d, o in A:
        if key(d) < 9:
            for r in o:
                if pick(r): C[r[1]][d].append((math.log(r[4]), math.log(r[3])))
    for D in C.values():
        v = [(md(a for a, _ in q), md(b for _, b in q)) for q in D.values() if len(q) >= 8]
        if len(v) >= 4: mx = st.fmean(a for a, _ in v); my = st.fmean(b for _, b in v); P += [(a - mx, b - my) for a, b in v]
    return -sum(a * b for a, b in P) / sum(a * a for a, _ in P), len(P), math.exp(max(a for a, _ in P) - min(a for a, _ in P))


def key(d): a, b = d.split('-')[:2]; return int(a) + int(b) / 31


def trend(D):
    X = [(key(d), v[0]) for d, v in D.items()]; n = len(X); mx = sum(a for a, _ in X) / n; my = sum(b for _, b in X) / n; return sum((a - mx) * (b - my) for a, b in X) / sum((a - mx) ** 2 for a, _ in X) * (max(a for a, _ in X) - min(a for a, _ in X))


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(6) as p: A = p.map(log, fs, 1)
    NB = lambda r: r[0] and r[2] < 14; BO = lambda r: r[0] and r[2] >= 15; PU = lambda r: r[2] > 20; e, n, w = warmth(A, NB)
    say('B1', 0 < e < 1, f'May to August: airflow goes with absolute temperature to the power -{e:.2f} ({n} points), not -1: cold air warms up on its way in')
    lo, hi, pu, raw = days(A, NB, e), days(A, BO, e), days(A, PU, e), days(A, NB); print('   day: % over the middle of all days (cells): no boost / boost, steady / over 20 psi / no boost with power -1')
    for d in sorted(set(lo) | set(hi) | set(pu), key=key): print(f'     {d:6}' + ''.join(f'   {D[d][0]:+5.1f} ({D[d][1]:3})' if d in D else '        -     ' for D in (lo, hi, pu, raw)))
    say('B2', max(abs(v[0]) for v in lo.values()) < 4, f'no boost: all days within {max(abs(v[0]) for v in lo.values()):.1f} %'); W = lambda D: md(v[0] for d, v in D.items() if key(d) > 11) - md(v[0] for d, v in D.items() if key(d) < 9)
    say('B3', abs(W(lo)) < 2, f'November and December against May to August: {W(lo):+.1f} % ({W(raw):+.1f} with power -1); over 20 psi {W(pu):+.1f} % ({sum(key(d) > 11 for d in pu)} day)')
    l = max(lo, key=key); B = [(d, [(*r[:3], r[3] * 1.05, r[4]) if d == l else r for r in o]) for d, o in A]; v = days(B, NB, e)[l][0] - lo[l][0]; say('B4', v > 4, f'planted 5 % on {l}: {v:+.1f} %')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
