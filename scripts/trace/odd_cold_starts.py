#!/usr/bin/env python3
"""Plan row 726, item 926: the cold-start retard with the pedal down.  Retard = full timing sum of item 904 less logged timing; pedal closed: coasting rule of item 922.

  T1  numbers used, in five bins
  L1  pedal pressed before the grams of table 0x0AAF5C have passed: is the retard gone at once (0x0410D4, 0.7 a firing while [85D7] = 0)?
  L2  no pedal: retard just before and well after those grams
  L3  a second, smaller term while driving ([8000], 0x0415B8): 4.92 degrees until table 0x0AE0EC(start coolant) x 1.024 s or 0x0AE0D8(start coolant) x 0.032 s of summed airflow
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as DT, emu_editor_limits as M
from second_read_duty import one
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'Timing', 'MAF', 'MAP', 'FBKC', 'FLKC', 'IAM', 'IAT')
OUT = ('11-20 20.19c/log0002', '12-31 20.19f/log0003', '12-9 20.19e/log0006', '12-9 20.19e/log0009', '12-9 20.19e/log0011', '7-19 20.19/log0013', '8-14 weekend 20.19c/log0011', '8-8 20.19c/log0001')
R9 = M.ROMS['20.19e']; T, TS, TQ = one(R9, 0xAAF5C), one(R9, 0xAE0EC), one(R9, 0xAE0D8)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    n = f.split('/')[-2]; r = M.ROMS['20.18' if '20.18' in n else '20.19c' if '20.19c' in n else '20.19f' if '20.19f' in n else '20.19e' if '20.19e' in n else '20.19']
    B, KA, AC, CO = (grid(r, a) for a in (0xAE31C, 0xAE680, 0xAE38C, 0xAB004)); EC, IA, FL = one(r, 0xADBD8), one(r, 0xADC14), one(r, 0xADB38); R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(1, len(R) - 150):
        if not (R[i - 1][1] < 350 <= R[i][1] and max(x[1] for x in R[i:i + 60]) > 700 and max(x[1] for x in R[max(0, i - 20):i]) < 400): continue
        W = [x for x in R[i:i + 4500] if x[0] - R[i][0] < 150]; C = (md(x[2] for x in W[25:60]) - 32) / 1.8; g = 0; Q = []
        for a, x in zip(W, W[1:]):
            if x[0] - a[0] > 1: break
            g += x[6] * (x[0] - a[0]); c, ia = (x[2] - 32) / 1.8, (x[11] - 32) / 1.8
            if x[1] < 500: continue
            if x[4] > 2:
                l = 60 * x[6] / x[1] * CO(x[7] / .01933677, x[1]); want = B(l, x[1]) + EC(c) + IA(ia) * AC(x[1], l) + KA(l, x[1]) * x[10] + x[8] + x[9]
            elif x[4] <= .3: want = max(FL(x[1]), 12)
            else: continue
            Q.append((x[0] - R[i][0], g, want - x[5], x[4] > 2, x[3]))
        if C < 69 and Q and Q[-1][0] > 20: out.append((f[len(LOGS):], C, Q))
    return out


if __name__ == '__main__':
    with Pool(8) as p: S = [x for z in p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1) for x in z]
    B = [M.ROMS[n] for n in ('stock', '20.11', '20.19c', '20.19e', '20.19g')]; D = lambda r, a: DT.read_table(r, a)['values']
    say('T1', all(D(r, a) == D(R9, a) for r in B for a in (0xAAF5C, 0xAE0EC, 0xAE0D8, 0xAE450, 0xAE488)), f'the five tables are the same in five bins; second term {max(map(max, D(R9, 0xAE450))):.2f} degrees up to load 1.1, none from 1.5; time limit {TS(0) * 1.024:.0f} s at 0 C, {TS(20) * 1.024:.0f} at 20, {TS(50) * 1.024:.0f} at 50; air limit {TQ(0) * .032:.0f}, {TQ(20) * .032:.0f}, {TQ(50) * .032:.0f} g')
    P, N = [], []; m = lambda q: md(y[2] for y in q) if len(q) > 4 else None
    for n, C, Q in sorted(S, key=lambda x: x[1]):
        k = next((i for i, y in enumerate(Q) if y[3]), len(Q) - 1)
        if Q[k][1] < T(C) - 30:
            t0 = Q[k][0]; a, b = m([y for y in Q[:k] if t0 - 2 < y[0] and y[0] > 7]), m([y for y in Q if y[3] and .5 < y[0] - t0 < 2.2]); P.append((n, C, Q[k][1], T(C), a, b))
            print(f'     {n:34} start {C:3.0f} C, pedal at {t0:4.1f} s and {Q[k][1]:4.0f} of {T(C):4.0f} g: retard {"-" if a is None else f"{a:.1f}"} before, {"-" if b is None else f"{b:.1f}"} from half a second after')
        elif Q[k][1] > T(C) + 300: N.append((m([y for y in Q if T(C) - 50 < y[1] < T(C)]), m([y for y in Q if T(C) + 200 < y[1] < T(C) + 300])))
    a, b = [x for x in P if x[4] is not None and x[5] is not None], [x for x in P if x[0].split('.csv')[0] in OUT]
    say('L1', len(a) >= 6 and sum(x[5] < 3.5 for x in a) >= len(a) - 1 and md(x[4] for x in a) > 9, f'{len(P)} starts with the pedal down before the air limit: retard {md(x[4] for x in a):.1f} before and {md(x[5] for x in a):.1f} after, at {md(x[2] / x[3] for x in a):.0%} of the limit; {len(b)} of the {len(OUT)} starts item 920 left over are among them')
    N = [x for x in N if None not in x]; say('L2', min(x[0] for x in N) > 9 and max(x[1] for x in N) < 6, f'{len(N)} starts with no pedal until 300 g after the limit: retard {md(x[0] for x in N):.1f} just before it, {md(x[1] for x in N):.1f} at 200 to 300 g after')
    u = {True: [0, 0], False: [0, 0]}; H_ = []
    for n, C, Q in S:
        t1 = next((y[0] for y in Q if y[3]), 999); w = [0, 0]
        for y in Q:
            if not y[3] or y[4] <= 6 or y[0] < t1 + 1.5 or y[1] < T(C) + 600 and t1 > 5 and not any(0 < T(C) - z[1] for z in Q if z[3]): continue
            o = y[0] < TS(C) * 1.024 and y[1] < TQ(C) * .032; u[o][0] += 4.2 < y[2] < 5.6; u[o][1] += 1
            if o: w[0] += 4.2 < y[2] < 5.6; w[1] += 1
        if w[1] > 50: H_.append((w[0] / w[1], n, C))
    sh = {k: v[0] / max(1, v[1]) for k, v in u.items()}; say('L3', sh[True] > 15 * sh[False], f'driving with the pedal down: {sh[True]:.0%} of {u[True][1]} rows inside both limits are 4.2 to 5.6 under the map, {sh[False]:.1%} of {u[False][1]} rows outside')
    print('     share by start:', ', '.join(f'{n[:n.rindex(".")]} {v:.0%}' for v, n, C in sorted(H_, reverse=True)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
