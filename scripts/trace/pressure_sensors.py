#!/usr/bin/env python3
"""Plan row 757, item 957: is the manifold pressure sensor right?

  Outside pressure has a sensor of its own (the one on the air pump, item 245).  No log has a row at 0 rpm, so the first row of a start is used: under 260 rpm, before the engine has sucked the manifold empty.
  S1  manifold minus outside pressure in that row, by month      S2  drift over the year      S3  how far the starter has pulled it down by then: later rows of the same crank, slower and faster starts
  S4  a second way, from airflow: an offset of the sensor bends airflow / pressure most at low pressure.  Offset of each day against all days, fitted over 4 to 24 psi      S5  planted offset of 0.3 psi is found by S4      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H]
import engine_breathing as B
L = B.L; OK = []; md = st.median; key = B.key; MON = lambda d: int(d.split('-')[0])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def first(f):
    R = []; o = []; d = f[len(L):].split('/')[0].split()[0]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAP', 'ATM(psi)')])
        except Exception: pass
    for i, x in enumerate(R[:-4]):
        if x[1] < 260 and (i == 0 or x[0] - R[i - 1][0] > 1 or x[0] < R[i - 1][0]) and R[i + 3][1] < 1200: o.append((d, x[1], x[2] - x[3], [(y[0] - x[0], y[2] - y[3]) for y in R[i:i + 40] if y[1] < 300 and 0 <= y[0] - x[0] < 1]))
    return o


def offset(A, e, plant={}):
    """breathing falls as p/(p + off): deviation of a cell from the middle of all days = a + b / p; b = offset in psi"""
    C = collections.defaultdict(lambda: collections.defaultdict(list)); P = collections.defaultdict(list)
    for d, o in A:
        for r in o:
            if r[0] and 4 < r[2] < 24: C[r[1]][d].append((r[3] * r[4] ** e * r[2] / (r[2] + plant.get(d, 0)), r[2]))
    for D in C.values():
        D = {d: (md(a for a, _ in v), md(b for _, b in v)) for d, v in D.items() if len(v) >= 8}
        if len(D) >= 4: m = md(a for a, _ in D.values()); [P[d].append((1 / p, a / m - 1)) for d, (a, p) in D.items()]
    out = {}
    for d, v in P.items():
        if len(v) >= 25 and max(x for x, _ in v) > .14 and min(x for x, _ in v) < .07:
            mx = st.fmean(x for x, _ in v); my = st.fmean(y for _, y in v); out[d] = -sum((x - mx) * (y - my) for x, y in v) / sum((x - mx) ** 2 for x, _ in v)
    return out


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv') + glob.glob(L + '5-2/5-2.csv') + glob.glob(L + '6-1*/log[0-9]*.csv')+ glob.glob(L + '6-21*/log[0-9]*.csv')) if '_stale' not in f]; fs = sorted(set(fs))
    with Pool(7) as p: a = p.map_async(B.log, [f for f in fs if '20.' in f], 1); F = [x for o in p.map(first, fs, 1) for x in o]; A = a.get()
    M = collections.defaultdict(list); [M[MON(x[0])].append(x[2]) for x in F]; print('   month: starts, manifold minus outside pressure in the first row: lowest, middle, highest psi')
    for m in sorted(M): print(f'     {m:2}  {len(M[m]):3}  {min(M[m]):+.2f} {md(M[m]):+.2f} {max(M[m]):+.2f}')
    top = lambda v: st.fmean(sorted(v)[-max(2, len(v) // 8):]); T = {m: top(v) for m, v in M.items()}; say('S1', all(-.3 < v < .1 for v in T.values()), f'{len(F)} starts; the top eighth of each month (least pulled down): ' + ', '.join(f'{m} {v:+.2f}' for m, v in sorted(T.items())) + ' psi; both columns have steps of 0.145')
    a, b = ([x[2] for x in F if f(key(x[0]))] for f in (lambda k: k < 7.5, lambda k: k > 11)); say('S2', abs(top(b) - top(a)) < .2, f'top eighth May to mid July {top(a):+.2f}, November and December {top(b):+.2f} psi; middle {md(a):+.2f} and {md(b):+.2f}')
    Q = [[v for x in F for t, v in x[3] if lo <= t < lo + .1] for lo in (0, .1, .2, .3)]; Q = [v for v in Q if len(v) > 15]; say('S3', md(Q[-1]) < md(Q[0]), 'the starter pulls it down: ' + ', '.join(f'{md(v):+.2f} ({len(v)} rows)' for v in Q) + ' psi in steps of 0.1 s')
    e = B.warmth(A, lambda r: r[0] and r[2] < 14)[0]; O = offset(A, e); print('   day: offset against the other days, psi: ' + ', '.join(f'{d} {v:+.2f}' for d, v in sorted(O.items(), key=lambda x: key(x[0])))); w = md(v for d, v in O.items() if key(d) > 11) - md(v for d, v in O.items() if key(d) < 9)
    say('S4', md(abs(v) for v in O.values()) < .25 and abs(w) < .15, f'from airflow: {len(O)} days, one day scatters by {st.pstdev(O.values()):.2f}, largest {max(O.values(), key=abs):+.2f} psi; November and December against May to August {w:+.2f} psi')
    last = max(O, key=key); g = offset(A, e, {last: .3})[last] - O[last]; say('S5', .2 < g < .4, f'planted +0.30 psi on {last}: {g:+.2f} found'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
