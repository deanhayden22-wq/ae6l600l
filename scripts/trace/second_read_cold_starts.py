#!/usr/bin/env python3
"""Plan row 720, item 920: every engine start in the 20.18 to 20.19f logs against the cold-start retard of item 464.

  rule: below 70 C coolant at the start, timing is pulled by up to 20 degrees until the grams of air since the start pass table 0x0AAF5C(start coolant); then it returns.  From 70 C: no retard
  L1  cold starts: grams when timing is back for good against the table (the first small rise is closed loop starting)       L2  starts below 15 C, also driving off: start coolant or coolant at that moment?
  L3  starts at 72 C or more: no retard       L4  mixture in the first half minute, by start coolant
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_duty import one
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'Timing', 'MAF', 'AFR', 'FFB', 'CL/OL')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(1, len(R) - 400):
        if not (R[i - 1][1] < 350 <= R[i][1] and max(x[1] for x in R[i:i + 60]) > 700 and max(x[1] for x in R[max(0, i - 20):i]) < 400): continue
        t0 = R[i][0]; W = [x for x in R[i:i + 3500] if x[0] - t0 < 110]
        if W[-1][0] - t0 < 15: continue
        C = (st.median(x[2] for x in W[25:60]) - 32) / 1.8; g = 0.; E = None; low = []; Q = []
        for a, b in zip(W, W[1:]):
            g += b[6] * min(b[0] - a[0], .5); Q.append((b[0] - t0, g, b))
        stand = next((t for t, _, b in Q if b[4] > .3), 999)                       # first touch of the pedal
        roll = lambda k, n: st.median(x[2][5] for x in Q[k:k + n]); base = [b[5] for t, _, b in Q if 10 < t < 15]; base = st.median(base) if base else 99; E = F = None
        for k, (t, g, b) in enumerate(Q[:-130]):                                   # E: first rise of 2 degrees for half a second, standing; F: 5 degrees up for 5 s, standing or not
            if t < 13: continue
            if E is None and t < stand and b[5] >= base + 2 and min(x[2][5] for x in Q[k:k + 12]) >= base + 1.5: E = (t, g, (b[2] - 32) / 1.8)
            if F is None and roll(k, 25) >= base + 5 and min(roll(k + n, 25) for n in range(0, 105, 15)) >= base + 4: F = (t, g, (b[2] - 32) / 1.8)
        low = [base] if base < 99 else []
        cl = next((t for t, _, b in Q if b[9] == 8), None)
        out.append((f[len(LOGS):], C, next((b[5] for t, _, b in Q if t > 9), None), E, stand, st.median(low) if low else None, [st.median([b[7] - b[8] for t, _, b in Q if lo <= t < lo + 10 and b[4] <= .3] or [99]) for lo in (10, 20, 30)], F, cl))
    return out


if __name__ == '__main__':
    tab = {n: one(M.ROMS[n], 0xAAF5C) for n in ('20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f')}; T = tab['20.19e']; assert all(t(c) == T(c) for t in tab.values() for c in range(-40, 111, 5))
    with Pool(8) as p: S = [x for z in p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1) for x in z]
    cold = [x for x in S if x[1] < 69]; E = [x for x in cold if x[3] and x[3][0] < x[4]]; d = [x[3][1] - T(x[1]) for x in E]; md = st.median
    print(f'   {len(S)} starts, {len(cold)} below 69 C, {len(E)} of them stand still until the retard ends')
    for x in sorted(E, key=lambda x: x[1]): print(f'     {x[0]:34} start {x[1]:5.1f} C: timing {x[5]:5.1f}, back from {x[3][0]:5.1f} s and {x[3][1]:5.0f} g; table {T(x[1]):4.0f} g')
    print(f'   the first 2-degree rise comes at {md(x[3][0] for x in E):.1f} s in the middle whatever the coolant ({md(x[3][0] for x in E if x[1] < 15):.1f} below 15 C): that is closed loop starting, not the end of the retard')
    G = [x for x in cold if x[7]]; d = sorted(x[7][1] - T(x[1]) for x in G)
    for lo, hi in ((-10, 15), (15, 30), (30, 50), (50, 69)):
        q = [x[7][1] - T(x[1]) for x in G if lo <= x[1] < hi]
        if q: print(f'     start {lo} to {hi} C, {len(q)} starts: timing 5 degrees up for good {md(q):+.0f} g after the table value (from {min(q):+.0f} to {max(q):+.0f})')
    say('L1', 0 < md(d) < 200 and sum(-60 < v < 260 for v in d) / len(d) > .8, f'{len(G)} of {len(cold)} cold starts: grams at the lasting return less the table {d[len(d) // 10]:+.0f} / {md(d):+.0f} / {d[len(d) * 9 // 10]:+.0f} (one in ten, middle, nine in ten); {sum(-60 < v < 260 for v in d)} between -60 and +260')
    V = [x for x in cold if x[1] < 15 and x[7]]; v, w = [x[7][1] - T(x[1]) for x in V], [x[7][1] - T(x[7][2]) for x in V]
    for x in sorted(V, key=lambda x: x[1]): print(f'     {x[0]:34} start {x[1]:5.1f} C: timing back for good from {x[7][0]:5.1f} s and {x[7][1]:5.0f} g; table {T(x[1]):4.0f} g at the start coolant, {T(x[7][2]):4.0f} at the coolant then')
    say('L2', len(V) >= 5 and abs(md(v)) < 150 and md(w) > md(v) + 150, f'{len(V)} starts below 15 C, driving or not: {md(v):+.0f} g against the table at the start coolant, {md(w):+.0f} against the table at the coolant of that moment')
    cl = [x[8] for x in E if x[8]]; late = [x[7][0] for x in E if x[7]]; print(f'   the still starts: closed loop from {min(cl):.1f} to {max(cl):.1f} s, middle {md(cl):.1f}; timing 5 degrees up for good at {md(late):.1f} s')
    hot = [x for x in S if x[1] >= 72 and x[2] is not None]; say('L3', sum(x[2] >= 9 for x in hot) / len(hot) > .9, f'{len(hot)} starts from 72 C: timing after 9 s {min(x[2] for x in hot):.1f} to {max(x[2] for x in hot):.1f}, {sum(x[2] >= 9 for x in hot)} at 9 or more; {len([x for x in cold if x[2] is not None and x[2] < 9])} of {len(cold)} cold ones are under 9')
    m = {}
    for lo, hi in ((-10, 12), (12, 30), (30, 69), (72, 130)):
        q = [x[6] for x in S if lo <= x[1] < hi]; m[lo] = [md([y[k] for y in q if y[k] < 90]) for k in range(3)]; print(f'   start {lo} to {hi} C, {len(q)}: wideband less command at 10 to 20, 20 to 30, 30 to 40 s: ' + ' '.join(f'{v:+.2f}' for v in m[lo]))
    say('L4', max(m[-10]) < 4, 'no start group is over 4 AFR leaner than commanded')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
