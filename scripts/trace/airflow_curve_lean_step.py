#!/usr/bin/env python3
"""Plan row 734, item 934: how far the richer aim after fuel cuts (items 928, 932) bends the fuel correction that is used to shape "MAF Sensor Scaling".

  rows = warm closed loop, pedal and airflow steady for 1 s, 20.19 to 20.19f.   on the step = front sensor 0.55 to 1.15 AFR under the normal aim, middle of 0.8 s
  L1  correction AFC + AFL on the step against off it, in the same log and the same airflow and load cell      L2  the correction by airflow with all rows and without the step
  L3  what simple filters do      L4  AFL: does it move more on the step
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
from lean_step_on_car import A, C, G, LOGS
OK = []; md = st.median; av = st.fmean
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'AFC', 'AFL', 'Accelerator')
B = (2, 4, 6, 8, 10, 13, 16, 20, 25, 30, 40, 60)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    D = []; cut = -999; o = []
    for x in R:
        ld = 60 * x[6] / max(x[1], 1) * G(x[7] / .01933677, x[1]); D.append((x[4] - 14.7 - A(ld, x[1]) - C(x[3], ld), ld) if x[2] > 0 and x[5] == 8 and x[1] > 500 else None)
    for i in range(25, len(R) - 11):
        x = R[i]
        if x[2] <= 0: cut = x[0]
        if i % 5 or D[i] is None or x[3] < 165: continue
        w = R[i - 25:i + 1]
        if w[-1][0] - w[0][0] > 1.5 or max(y[10] for y in w) - min(y[10] for y in w) > 1.5 or max(y[6] for y in w) > 1.15 * min(y[6] for y in w) or any(y[2] <= 0 for y in w): continue
        d = [z[0] for z in D[i - 10:i + 11] if z is not None]
        if len(d) < 16: continue
        m = md(d); afr = md(y[4] for y in R[i - 10:i + 11]); o.append((x[6], D[i][1], x[1], x[8] + x[9], m, afr, x[0] - cut, x[9], R[i][9] - R[i - 5][9], x[8]))
    return f[len(LOGS):], o


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19*/log*.csv')), 1)
    on = lambda r: -1.15 <= r[4] < -.55; off = lambda r: abs(r[4]) < .35; cell = lambda r: (int(r[0] // 3), int(r[1] / .1), int(r[2] // 500)); P = []; n = 0
    for f, o in Z:
        a, b = collections.defaultdict(list), collections.defaultdict(list)
        for r in o: (a if on(r) else b if off(r) else {}.setdefault(0, collections.defaultdict(list)))[cell(r)].append(r)
        for c in a:
            if len(a[c]) >= 8 and len(b.get(c, ())) >= 8: P.append((av(r[3] for r in a[c]) - av(r[3] for r in b[c]), av(r[7] for r in a[c]) - av(r[7] for r in b[c]), av(r[9] for r in a[c]) - av(r[9] for r in b[c]), len(a[c])))
    T = [r for z in Z for r in z[1]]; d = sorted(x[0] for x in P); sh = sum(map(on, T)) / len(T); print(f'   {len(T)} steady rows, {sh:.0%} on the step')
    say('L1', md(d) > 3, f'same log and cell, {len(P)} pairs: correction {md(d):+.1f} % higher on the step ({d[len(d) // 10]:+.1f} to {d[-len(d) // 10]:+.1f}), of it AFC {md(x[2] for x in P):+.1f}, AFL {md(x[1] for x in P):+.1f}')
    F = (('all', lambda r: True), ('off the step', off), ('AFR over 14.2', lambda r: r[5] > 14.2), ('42 s after a cut', lambda r: r[6] > 42)); print('   airflow g/s: rows, then mean correction with ' + ', '.join(x[0] for x in F) + '; share of rows on the step'); W = []
    for a, b in zip(B, B[1:]):
        q = [r for r in T if a <= r[0] < b]
        if len(q) < 200: continue
        v = [(av(r[3] for r in s), len(s)) if len(s) > 60 else (float('nan'), len(s)) for _, t in F for s in [[r for r in q if t(r)]]]; W.append([x[0] for x in v]); print(f'     {a:2} to {b:2}: {len(q):6} ' + ' '.join(f'{x[0]:+6.1f} ({x[1] / len(q):4.0%})' for x in v) + f'  {sum(map(on, q)) / len(q):.0%}')
    e = [w[0] - w[1] for w in W]; say('L2', max(e) < 3, f'all rows read {min(e):+.1f} to {max(e):+.1f} % over the rows off the step'); e = [abs(w[2] - w[1]) for w in W if w[2] == w[2]]; say('L3', max(e) < .7, f'keeping only rows with the front sensor over 14.2 comes within {max(e):.1f} % of it')
    m = lambda t: sum(r[8] != 0 for r in T if t(r)) / sum(map(t, T)); up = lambda t: sum(r[8] > 0 for r in T if t(r)) / max(1, sum(r[8] != 0 for r in T if t(r))); print(f'   AFL moves in {m(on):.1%} of rows on the step and {m(off):.1%} off it; upward in {up(on):.0%} and {up(off):.0%}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
