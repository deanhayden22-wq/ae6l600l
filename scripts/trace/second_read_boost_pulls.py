#!/usr/bin/env python3
"""Plan row 721, item 921: boost against its target in every stretch of the 20.18 to 20.19f logs with a target over 8 psi.

  L1  how often and how soon boost gets within 1 psi of the target      L2  the error after that, by rpm, while the pedal stays down
  L3  how far over the target it goes      L4  after an overshoot of 2 psi: does the duty come down, and how long is it over by more than 1 psi
  L5  why most stretches never get there: boost by plate opening
Boost = MAP less outside pressure, the same as the logged target (item 908).  Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'MAP', 'ATM(psi)', 'Trgt_Boost', 'Accelerator', 'wgdc', 'tdi', 'Tdp', 'MPH', 'Throttle')
GEAR = (13.416, 18.048, 23.545, 32.543)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; i = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    while i < len(R):
        if R[i][4] < 8: i += 1; continue
        j = i
        while j + 1 < len(R) and R[j + 1][4] >= 8 and R[j + 1][0] - R[j][0] < .3: j += 1
        W = R[i:j + 1]; i = j + 1
        if W[-1][0] - W[0][0] < .5: continue
        e = [x[2] - x[3] - x[4] for x in W]; k = next((n for n, x in enumerate(W) if abs(e[n]) < 1), None); g = st.median(x[9] * 1609 / x[1] for x in W if x[1] > 500)
        m = k                                                                      # m: last row with the pedal still down after the target was met
        while m is not None and m + 1 < len(W) and W[m + 1][5] >= W[k][5] - 2 and W[m + 1][4] >= W[k][4] - 2: m += 1
        o.append((f[len(LOGS):], W[0][0], W[-1][0] - W[0][0], 1 + sum(g > a for a in GEAR), None if k is None else W[k][0] - W[0][0], [(x[0], x[1], b, x[6], x[7], x[8], x[4]) for x, b in zip(W[k:m + 1], e[k:m + 1])] if k is not None else [], [(x[1], x[2] - x[3], x[4], x[6], x[10], x[5]) for x in W[::5] if x[0] - W[0][0] > 1.5]))
    return o


if __name__ == '__main__':
    with Pool(8) as p: O = [x for z in p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1) for x in z]
    md = st.median; pc = lambda q, p: sorted(q)[int(len(q) * p)]; T = [x for x in O if x[5]]; A = {}
    for a, b in ((.5, 1), (1, 2), (2, 3), (3, 5), (5, 99)):
        q = [x for x in O if a <= x[2] < b]
        if q: A[a] = sum(bool(x[5]) for x in q) / len(q); print(f'   target over 8 psi for {a} to {b} s: {len(q)} times, boost gets within 1 psi in {sum(bool(x[5]) for x in q)} ({A[a]:.0%})')
    say('L1', A[3] > A[.5], f'{len(T)} of {len(O)} get there, {md(x[4] for x in T):.1f} s after the target passed 8 psi in the middle')
    H = [y for x in T for y in x[5][5:]]; B = {}
    for a in range(2400, 6000, 600):
        q = [y for y in H if a <= y[1] < a + 600]
        if len(q) > 50: B[a] = md(y[2] for y in q); print(f'   {a} to {a + 600} rpm, {len(q)} rows: error {pc([y[2] for y in q], .05):+.1f} / {B[a]:+.1f} / {pc([y[2] for y in q], .95):+.1f} psi, target {md(y[6] for y in q):.1f}, duty {md(y[3] for y in q):.0f}, P {md(y[5] for y in q):+.1f}, I {md(y[4] for y in q):+.1f}')
    say('L2', all(abs(v) < 1 for v in B.values()), f'once there and with the pedal held, {len(H)} rows: middle error {md(y[2] for y in H):+.1f} psi, within 1 psi in {sum(abs(y[2]) <= 1 for y in H) / len(H):.0%}, within 2 in {sum(abs(y[2]) <= 2 for y in H) / len(H):.0%}')
    pk = [max(y[2] for y in x[5]) for x in T if len(x[5]) > 5]; big = [x for x in T if max(y[2] for y in x[5]) > 2]
    say('L3', max(pk) < 4, f'highest point over the target: {md(pk):+.1f} psi in the middle, {pc(pk, .9):+.1f} in one of ten, {max(pk):+.1f} at most; {len(big)} of {len(pk)} go over by 2 psi')
    dn = []; tm = []
    for x in big:
        W = x[5]; n = max(range(len(W)), key=lambda n: W[n][2]); a, b = W[max(0, n - 8)][3], min(y[3] for y in W[n:n + 12]); dn.append(b - a); tm.append(sum(W[k + 1][0] - W[k][0] for k in range(len(W) - 1) if W[k][2] > 1))
        print(f'     {x[0]:30} {W[n][0]:9.1f} s gear {x[3]} {W[n][1]:.0f} rpm: {W[n][2]:+.1f} over {W[n][6]:.1f}, duty {a:.0f} to {b:.0f}, over by more than 1 psi for {tm[-1]:.1f} s')
    say('L4', all(v < 0 for v in dn) and max(tm) < 2, f'the duty falls in all {len(dn)}, by {-md(dn):.0f} points in the middle; longest time over by more than 1 psi {max(tm):.1f} s')
    Y = [y for x in O for y in x[6]]; C = {}
    for a, b in ((2400, 3000), (3000, 3800), (3800, 5000)):
        for p in (20, 30, 40, 50):
            q = [y for y in Y if a <= y[0] < b and p <= y[4] < p + 10]
            if len(q) > 15: C[a, p] = md(y[1] for y in q) - md(y[2] for y in q); print(f'   {a} to {b} rpm, plate {p} to {p + 10} %, {len(q)} rows: boost {md(y[1] for y in q):.1f}, target {md(y[2] for y in q):.1f}, duty {md(y[3] for y in q):.0f}, pedal {md(y[5] for y in q):.0f} %')
    say('L5', all(C[a, 20] < -7 for a in (2400, 3000, 3800)) and C[3800, 50] > -1.5, f'1.5 s into the demand: plate 20 to 30 % open gives {-C[3000, 20]:.0f} to {-C[3800, 20]:.0f} psi under the target over 3000 rpm with the duty over 70; from 40 % open and 3800 rpm boost is within {max(-C[3800, 40], -C[3800, 50]):.0f} psi')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
