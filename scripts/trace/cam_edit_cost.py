#!/usr/bin/env python3
"""Plan rows 772 and 773, items 972 and 973: what did the cam edit of 20.18a cost in fuel and in pull?

  20.18 and 20.18a differ in the two cam maps alone (item 968): 5 to 13 degrees less at 1900 to 3400 rpm, load 0.8 to 1.3.  Warm rows.  Airflow = logged sensor volts through one curve.
  Air a mile = airflow / speed (the fuel for it at one mixture, so open loop does not count), 5th gear, speed held within 1.5 mph for 2 s, at equal speed only: a cam that works worse would show as more pressure, so pressure is not held equal.  Hills and wind have to average out.
  Q1  the cam really stood lower      Q2  airflow at equal rpm and pressure, by size of the cam change      Q3  air a mile at equal speed, 56 to 84 mph, all tunes with the old cam cells (20.11 to 20.18) against all with the lowered ones (20.18a to 20.19c)      Q4  fuel for the air (wideband)      Q5  work from the fuel: speed gain in 5th gear at equal rpm and injector time
  Q6  pressure rise in the 0.6 s after a press at 1900 to 3200 rpm      Q7  control: 20.18a in two halves      Ranges: logs drawn anew 200 times.  Logs are only read.
"""
import bisect, collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
M, L, OK = S.M, S.L, []; md = st.median; VX, GY = (struct.unpack('>54f', M.ROMS['20.19c'][a:a + 216]) for a in (887748, 887964)); A, B = S.grid(M.ROMS['20.18']), S.grid(M.ROMS['20.18a'])


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = collections.defaultdict(list); rev = os.path.basename(os.path.dirname(f)).split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'MAP', 'IPW', 'MAF(V)', 'wbo2', 'avcs', 'IAT')])
        except Exception: pass
    for i in range(50, len(R) - 26):
        x = R[i]; t, n, mph, ped, p, ipw, v, wb, cam, iat = x
        if t - R[0][0] < 600 or n < 1400 or ipw < 1: continue
        if R[i - 1][3] < 3 <= ped and 1900 <= n < 3200 and p < 11 and min(y[3] for y in R[i + 3:i + 16]) > 12: o['rise'].append(((int(n // 400), int(md(y[3] for y in R[i + 3:i + 16]) // 8)), R[i + 15][4] - p))
        if i % 5: continue
        l = air(v) * 60 / n; d = S.look(B, l, n) - S.look(A, l, n); w = R[i - 12:i + 1]
        if max(y[4] for y in w) - min(y[4] for y in w) < .6 and abs(n - w[0][1]) < .04 * n: o['air'].append(((int(n // 200), round(p)), 1e6 * air(v) / (n * p), d, cam))
        u = R[i - 50:i + 1]
        if abs(n / mph / 39.55 - 1) < .04 if mph > 30 else False:
            if max(y[2] for y in u) - min(y[2] for y in u) < 1.5: o['mile'].append((int(mph // 2), air(v) / mph * 3600, d)); o['mix'].append(((int(n // 200), round(p)), R[i + 4][7], d))
            z = R[i - 25:i + 26]
            if max(y[5] for y in z) < 1.12 * min(y[5] for y in z): o['gain'].append(((int(n // 200), int(ipw / .5)), (R[i + 25][2] - R[i - 25][2]) / (R[i + 25][0] - R[i - 25][0]), d))
    return rev, dict(o)


def diff(X, Y, k, rel, ok=lambda e: True):
    """mean over cells of (after against before), weighted by the smaller count"""
    C = collections.defaultdict(lambda: ([], []))
    for j, W in ((0, X), (1, Y)):
        for o in W: [C[e[0]][j].append(e[1]) for e in o.get(k, ()) if ok(e)]
    s = w = 0
    for a, b in C.values():
        m = min(len(a), len(b))
        if m >= (5 if k == 'rise' else 15): s += m * (100 * (st.fmean(b) / st.fmean(a) - 1) if rel else st.fmean(b) - st.fmean(a)); w += m
    return (s / w, w) if w else None


def rng(X, Y, k, rel, ok=lambda e: True):
    r = random.Random(4); v = sorted(d[0] for d in (diff(r.choices(X, k=len(X)), r.choices(Y, k=len(Y)), k, rel, ok) for _ in range(200)) if d); d = diff(X, Y, k, rel, ok); return d[0], v[len(v) // 20], v[len(v) * 19 // 20], d[1]


T = lambda r, u='%': f'{r[0]:+.2f} {u} ({r[1]:+.2f} to {r[2]:+.2f})'
if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.1[1-9]*/log[0-9]*.csv')) if '_stale' not in f], 1)
    X, Y = ([o for r, o in Z if r == k and o] for k in ('20.18', '20.18a')); cam = [md(e[3] for o in W for e in o['air'] if e[2] < -8) for W in (X, Y)]; say('Q1', cam[1] < cam[0] - 5, f'{len(X)} and {len(Y)} logs; logged cam where the map fell by over 8: {cam[0]:.1f} to {cam[1]:.1f} degrees')
    G = [('no change', lambda e: e[2] > -1), ('1 to 7 less', lambda e: -7 < e[2] <= -1), ('7 and more less', lambda e: e[2] <= -7)]; g = [(n, rng(X, Y, 'air', 1, f)) for n, f in G]; say('Q2', all(abs(r[0]) < 1.5 for n, r in g), 'airflow at equal rpm and pressure: ' + ', '.join(f'{n} {T(r)}' for n, r in g))
    hw = lambda e: 28 <= e[0] < 42; old, new = ([o for r, o in Z if r in k and len([1 for e in o.get('mile', ()) if hw(e)]) > 100] for k in (('20.11', '20.12', '20.13', '20.14', '20.15', '20.16', '20.17', '20.17a', '20.18'), ('20.18a', '20.19', '20.19b', '20.19c'))); b = rng(old, new, 'mile', 1, hw); say('Q3', abs(b[0]) < 8 and b[2] - b[1] > 3, f'air a mile at equal speed, 56 to 84 mph: {T(b)}, {len(old)} and {len(new)} logs; not clean, the older logs have the charge and PCV leaks of May and June in them; 20.18 and 20.18a alone {T(rng(X, Y, "mile", 1, hw))}'); c = rng(X, Y, 'mix', 1, lambda e: e[2] <= -4); say('Q4', abs(c[0]) < 3, f'wideband there {T(c)}')
    a, b = (rng(X, Y, 'gain', 0, f) for f in (lambda e: e[2] > -1, lambda e: e[2] <= -4)); say('Q5', b[1] < 0 < b[2], f'speed gain at equal rpm and injector time: no cam change {T(a, "mph/s")}, 4 and more less {T(b, "mph/s")}'); d = rng(X, Y, 'rise', 0); say('Q6', abs(d[0]) < 1, f'pressure 0.6 s after a press: {T(d, "psi")}, {d[3]} presses')
    k = [rng(Y[::2], Y[1::2], 'air', 1, G[2][1]), rng(new[::2], new[1::2], 'mile', 1, hw)]; say('Q7', all(r[1] < 0 < r[2] for r in k), f'control, in two halves: airflow of 20.18a {T(k[0])}, air a mile of the later logs {T(k[1])}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
