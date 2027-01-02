#!/usr/bin/env python3
"""Plan row 759, item 959: how much of a trim change from drive to drive is fuel and weather?

  need = (1 + AFC + AFL) x logged airflow x front AFR / 14.7 / airflow through ONE curve: how much fuel the same air needs, in any tune.  Closed loop, warm (or 10 min into the log), moving, airflow steady within 8 % for 0.5 s, front sensor over 14.2 (item 934), 60 s after a start (item 960).
  Each row is put over the middle of all drives at the same sensor voltage (0.04 V), so bumps of the curve drop out.  A drive is cut at every start; pieces are 5 minutes.
  F1  spread inside a drive and between drives      F2  air temperature and outside pressure: how much they explain      F3  steps from one drive to the next, and how many are larger than pieces of one drive differ      F4  over the year      F5  control: drives made up from pieces at random      Logs are only read.
"""
import bisect, collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; VX, GY = (struct.unpack('>54f', M.ROMS['20.19c'][a:a + 216]) for a in (887748, 887964)); key = lambda d: int(d.split('-')[0]) + int(d.split('-')[1]) / 31


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; n = 0; t0 = None; d = f[len(L):].split('/')[0].split()[0]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'MAF', 'MAF(V)', 'AFR', 'AFC', 'AFL', 'IAT', 'ATM(psi)')] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    for i in range(12, len(R)):
        x = R[i]
        if x[1] < 260 and (R[i - 1][1] > 260 or x[0] - R[i - 1][0] > 1): n += 1; t0 = x[0]
        if i % 3 or x[2] < 10 or x[6] == 0 or x[5] < 14.2 or x[5] > 15.5 or not 5 < x[3] < 45 or (t0 is not None and x[0] - t0 < 60): continue
        if not (x[10] > 165 or (x[10] != x[10] and x[0] - R[0][0] > 600)): continue
        w = [y[3] for y in R[i - 12:i + 1]]
        if max(w) < 1.08 * min(w) and x[0] - R[i - 12][0] < .7: o.append(((f, n), int(x[0] // 300), round(x[4] / .04), 100 * (1 + (x[6] + x[7]) / 100) * x[3] / air(x[4]) * x[5] / 14.7, x[8], x[9], d, x[0]))
    return o


def solve(X, y):
    """least squares, two terms and a constant"""
    n = len(y); m = [st.fmean(x[k] for x in X) for k in (0, 1)]; my = st.fmean(y); a, b, c = (sum((x[i] - m[i]) * (x[j] - m[j]) for x in X) for i, j in ((0, 0), (0, 1), (1, 1))); p, q = (sum((x[i] - m[i]) * (v - my) for x, v in zip(X, y)) for i in (0, 1)); D = a * c - b * b
    u, w = (p * c - q * b) / D, (q * a - p * b) / D; return u, w, [v - my - u * (x[0] - m[0]) - w * (x[1] - m[1]) for x, v in zip(X, y)]


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f and '20.19f' not in f]
    with Pool(6) as p: A = [x for o in p.map(log, fs, 1) for x in o]
    V = collections.defaultdict(lambda: collections.defaultdict(list)); [V[x[2]][x[0]].append(x[3]) for x in A]; V = {v: md(md(q) for q in D.values() if len(q) > 5) for v, D in V.items() if sum(len(q) > 5 for q in D.values()) >= 6}
    P = collections.defaultdict(list); [P[x[0], x[1]].append((x[3] - V[x[2]], x[4], x[5], x[6], x[7])) for x in A if x[2] in V]; P = {k: [md(y[j] for y in v) for j in range(3)] + [v[0][3], v[0][4]] for k, v in P.items() if len(v) >= 30}
    D = collections.defaultdict(list); [D[k[0]].append(v) for k, v in P.items()]; D = {k: v for k, v in D.items() if len(v) >= 2}; dr = sorted(D, key=lambda k: (key(D[k][0][3]), k)); m = {k: md(x[0] for x in D[k]) for k in dr}
    ins = [x[0] - m[k] for k in dr for x in D[k]]; inside = (sum(v * v for v in ins) / (len(ins) - len(dr))) ** .5; between = st.pstdev(m.values()); say('F1', between > 0, f'{len(dr)} drives, {len(ins)} pieces of 5 minutes: spread inside a drive {inside:.1f} %, between drives {between:.1f} %')
    u, w, res = solve([(md(x[1] for x in D[k]) / 10, md(x[2] for x in D[k]) * 10) for k in dr], [m[k] for k in dr]); say('F2', st.pvariance(res) > .5 * between ** 2, f'10 F more intake air {u:+.2f} %, 0.1 psi more outside pressure {w:+.2f} %; both together explain {1 - st.pvariance(res) / between ** 2:.0%} of the spread between drives')
    E = [(k, j, m[j] - m[k]) for k, j in zip(dr, dr[1:]) if key(D[j][0][3]) - key(D[k][0][3]) < .2]; big = [e for e in E if abs(e[2]) > 2.5 * inside]; say('F3', len(big) <= len(E) / 10, f'{len(E)} pairs of drives close in time: middle step {md(abs(e[2]) for e in E):.1f} %, {len(big)} over {2.5 * inside:.1f} %'); [print(f'     {a[0][len(L):]} #{a[1]} to {b[0][len(L):]} #{b[1]}: {s:+.1f} %') for a, b, s in big]
    Q = collections.defaultdict(list); [Q[D[k][0][3]].append(m[k]) for k in dr]; print('   day (drives): need against the middle, %: ' + ', '.join(f'{d} ({len(v)}) {md(v):+.1f}' for d, v in sorted(Q.items(), key=lambda x: key(x[0])))); a, b = (md(v for k, v in m.items() if f(key(D[k][0][3]))) for f in (lambda k: k < 9, lambda k: k > 11)); say('F4', abs(b - a) < 5, f'May to August {a:+.1f} %, November and December {b:+.1f} %')
    random.seed(3); pool = [x[0] for v in D.values() for x in v]; fake = [st.pstdev(md(random.choices(pool, k=len(D[k]))) for k in dr) for _ in range(50)]; say('F5', st.fmean(fake) < between, f'control, pieces dealt out at random: {st.fmean(fake):.1f} % between drives against {between:.1f} % as they are'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
