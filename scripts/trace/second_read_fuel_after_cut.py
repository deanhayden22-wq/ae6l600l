#!/usr/bin/env python3
"""Plan row 717, item 917: second reading of the 15 % extra fuel after a fuel cut (items 152, 220), in every warm 20.19 to 20.19f log.

  a return = the logged injector comes back after 0.3 s or more without fuel, and stays on for 2.4 s.  Extra fuel shows as a logged fuel base FFB of under 12.95 (14.57 / 1.15 = 12.67, less with other terms on top)
  L1  how many returns have it, by length of the cut        L2  how long it lasts, against the hold of item 220 by rpm
  L3  time to closed loop                                    L4  what the wideband shows after it, with and without
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'IPW', 'Accelerator', 'ECT', 'FFB', 'AFR', 'CL/OL', 'AFC')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; dur = 0.
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(5, len(R) - 90):
        v = R[i]; dt = v[0] - R[i - 1][0]; dur += dt if 0 < dt < .5 and v[4] >= 170 else 0
        if v[4] < 170 or not R[i - 1][2] <= 0 < v[2]: continue
        j = i - 1
        while j > 0 and R[j][2] <= 0: j -= 1
        W = [x for x in R[i:i + 90] if x[0] - v[0] < 3 and x[2] > 0]; cut = R[i - 1][0] - R[j][0]
        if cut < .3 or len(W) < 60: continue
        b = next((k for k, x in enumerate(W[:13]) if x[5] < 12.95), 0); e = b                 # it may start a few rows late
        while e < len(W) and W[e][5] < 12.95: e += 1
        cl = next((x[0] - v[0] for x in W if x[7] == 8), None); late = [x[6] for x in W if 1.2 < x[0] - v[0] < 2.]
        o.append((cut, v[1], v[3] > .3, e - b > 2, W[e][0] - v[0] if e < len(W) else 3., cl, st.median(late) if late else None, st.median([x[5] for x in W if 1.2 < x[0] - v[0] < 2.] or [14.6]), max(x[3] for x in W[:max(1, e)])))
    return o, dur


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19*/log*.csv')), 1)
    O = [x for z in Z for x in z[0]]; h = sum(z[1] for z in Z) / 3600; md = st.median; sh = lambda q: sum(x[3] for x in q) / len(q)
    print('   by length of the cut: ' + ', '.join(f'{a} to {b} s {sh(q):.0%} of {len(q)}' for a, b in ((.3, .6), (.6, 1), (1, 2), (2, 4), (4, 99)) for q in [[x for x in O if a <= x[0] < b]]))
    say('L1', sh([x for x in O if x[0] > 2]) > sh([x for x in O if x[0] < .6]), f'{len(O)} returns in {h:.1f} h warm ({len(O) / h:.0f} an hour), {sh(O):.0%} with the extra fuel')
    HOLD = {True: ((1000, 1.35), (2000, .97), (3000, .95), (4000, .94), (5000, .87)), False: ((1000, 4.32), (2000, 2.16), (3000, 1.44), (4000, 1.08), (5000, .86))}; over = tot = 0
    for ped in (True, False):
        q = [x for x in O if x[3] and x[2] == ped and x[8] < 20]; lim = lambda r: next((a[1] + (b[1] - a[1]) * (r - a[0]) / (b[0] - a[0]) for a, b in zip(HOLD[ped], HOLD[ped][1:]) if r <= b[0]), HOLD[ped][-1][1]); over += sum(x[4] > lim(x[1]) + .12 for x in q); tot += len(q)
        print(f'   {"pedal down" if ped else "pedal released"} at the return and under 20 % until it ends, {len(q)}: extra fuel for {sorted(x[4] for x in q)[len(q) // 10]:.2f} / {md(x[4] for x in q):.2f} / {sorted(x[4] for x in q)[len(q) * 9 // 10]:.2f} s (one in ten, middle, nine in ten)')
    say('L2', over / tot < .05, f'{over} of {tot} last over 0.12 s longer than the longest hold at that rpm')
    c = sorted(x[5] for x in O if x[5] is not None); say('L3', .6 < md(c) < 1., f'closed loop is back after {c[len(c) // 10]:.2f} / {md(c):.2f} / {c[len(c) * 9 // 10]:.2f} s')
    A, B = [[x for x in O if x[3] == k and x[5] is not None and x[5] < 1.2 and x[6] and x[7] > 13.9] for k in (True, False)]
    say('L4', md(x[6] for x in A) < 14.3, f'1.2 to 2.0 s after the return, closed loop, fuel base over 13.9: wideband {md(x[6] for x in A):.2f} with the extra fuel before ({len(A)}), {md(x[6] for x in B):.2f} without ({len(B)}); fuel base {md(x[7] for x in A):.2f} and {md(x[7] for x in B):.2f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
