#!/usr/bin/env python3
"""Plan row 792, item 990: is half the tip-in timing pull safe where it acts?

  Press = pedal leaves closed, gets over 12 % and stays there 1 s, over 1000 rpm and 5 mph.  Pull = timing falls by 5 degrees or more within 0.12 s inside the first 0.8 s (item 224); depth = against the row before.
  20.19g gives back half the depth, so it never goes over the timing the map gives there anyway.  Presses WITHOUT a pull run that full timing in the same second: they are the test that has been run already.
  KNOCK_FLAG is the sensor's own flag (column of the log); FBKC takes no step in the first half second (item 122), the flag is there all the time.
  P1  presses with and without a pull, load at it      P2  depth by gear, and what 20.19g gives back      P3  knock flag and FBKC in the first 1.5 s: with a pull against without, at equal rpm and load      P4  how high the load is when the pull is on      P5  FBKC steps with and without a pull at equal load: does the full timing knock more      P6  the presses that knocked      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; G = {1: 187, 2: 101.4, 3: 82.9, 4: 61.75, 5: 39.55}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; flag = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'Timing', 'FBKC', 'MAF')] + [float(q.get('KNOCK_FLAG') or 'nan')])
        except Exception: pass
    for i in range(5, len(R) - 45):
        x = R[i]
        if not (R[i - 1][3] < .5 <= x[3]) or x[1] < 1000 or x[2] < 5: continue
        w = R[i:i + 40]
        if min(y[3] for y in w[6:28]) < 12 or w[-1][0] - x[0] > 2: continue
        d = 0; at = None
        for j in range(0, 20):
            h = R[i + j][4] - min(y[4] for y in R[i + j + 1:i + j + 4])
            if h > d: d, at = h, j
        g = next((k for k, v in G.items() if abs(w[20][1] / max(w[20][2], 1) / v - 1) < .06), 0); ld = [y[6] * 60 / y[1] for y in w]; at = at or 0
        o.append((d >= 5, d, g, x[1], ld[min(at + 2, 39)], max(ld[:20]), max(ld), [k for k in range(40) if R[i + k][7] > R[i + k - 1][7]], [k for k in range(40) if R[i + k][5] - R[i + k - 1][5] < -.9], at, max(y[4] for y in w[:20]), R[i + at + 2][4], os.path.basename(os.path.dirname(f))))
    return o


if __name__ == '__main__':
    with Pool(4) as p: E = [e for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2) for e in o]
    A, B = [e for e in E if e[0]], [e for e in E if not e[0]]; say('P1', len(A) > 200 and len(B) > 200, f'{len(E)} held presses, {len(A)} with a pull, {len(B)} without; load at the pull {md(e[4] for e in A):.2f} in the middle, over 1.0 in {sum(e[4] > 1 for e in A) / len(A):.0%}, highest {max(e[4] for e in A):.2f}')
    say('P2', len(A) > 500, 'depth (20.19g gives back half): ' + ', '.join(f'{g}. gear {md(e[1] for e in A if e[2] == g):.0f} ({sum(e[2] == g for e in A)})' for g in (1, 2, 3, 4, 5) if sum(e[2] == g for e in A) > 4))
    fl = lambda v, a, b: sum(any(a <= k < b for k in e[7]) for e in v); kb = lambda v, a, b: sum(any(a <= k < b for k in e[8]) for e in v)
    say('P3', fl(A, 0, 20) / len(A) < 1.5 * fl(B, 0, 20) / len(B), '; '.join(f'{n} ({len(v)}): flag in 0 to 0.8 s {fl(v, 0, 20)}, 0.8 to 1.6 s {fl(v, 20, 40)}; FBKC step {kb(v, 0, 20)}, {kb(v, 20, 40)}' for n, v in (('with a pull', A), ('without', B))))
    bins = ((0, .6), (.6, 1), (1, 1.4), (1.4, 9)); say('P4', len(A) > 500, 'by highest load in the first 0.8 s, presses with a flag in that time: ' + ', '.join(f'{a} to {b}: with {fl([e for e in A if a <= e[5] < b], 0, 20)}/{sum(a <= e[5] < b for e in A)}, without {fl([e for e in B if a <= e[5] < b], 0, 20)}/{sum(a <= e[5] < b for e in B)}' for a, b in bins))
    T = [(a, b, [e for e in A if a <= e[5] < b], [e for e in B if a <= e[5] < b]) for a, b in bins[1:]]; r = lambda v: f'{kb(v, 0, 40)}/{len(v)} ({kb(v, 0, 40) / max(len(v), 1):.1%})'; exp = sum(len(b_) * kb(a_, 0, 40) / max(len(a_), 1) for a, b, a_, b_ in T); say('P5', kb(B, 0, 40) < 2 * exp, 'presses with an FBKC step in 1.6 s by the same load: ' + ', '.join(f'{a} to {b}: with {r(a_)}, without {r(b_)}' for a, b, a_, b_ in T) + f'; without a pull {kb(B, 0, 40)}, at the rate of those with one {exp:.1f}')
    c = [e for e in A if any(k < 40 for k in e[8])]; say('P6', len(c) > 20, f'the {len(c)} presses with a pull that knocked: first step {md(e[8][0] for e in c) * .04:.2f} s after the press, pull at {md(e[9] for e in c) * .04:.2f} s, load in the first 0.8 s up to {md(e[5] for e in c):.2f}; by gear ' + ', '.join(f'{g}. {sum(e[2] == g for e in c)}/{sum(e[2] == g for e in A)}' for g in (1, 2, 3, 4, 5)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
