#!/usr/bin/env python3
"""Plan row 1200, item 1200: what does the logged knock flag show that FBKC does not?

  Blind = the first 0.5 s after the pedal leaves closed: FBKC takes no step there (items 122, 994).  Flag event = KNOCK_FLAG going to 1, first after 1 s without one.
  G1  flag events a minute by load, all driving      G2  how many FBKC steps have the flag within 0.2 s before, and how many flags have a step within 0.2 s after, by load      G3  flag events after a press: blind half second against 0.5 to 1.5 s and against steady driving at the same rpm (400) and load (0.2)
  G4  load at the flags of the blind half second      G5  rows per event      G6  presses with a flag in the first half second: with the injectors off before or not, timing pulled or not, by load, rpm and gear      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; B = (0, .4, .6, .8, 1, 1.25, 1.5, 2, 4)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'KNOCK_FLAG', 'MPH', 'Throttle', 'Timing', 'IPW')])
        except Exception: pass
    op = last = -99; P = []
    for i in range(6, len(R) - 6):
        x = R[i]
        if R[i - 1][3] < .5 <= x[3]:
            op = x[0]; w = R[i:i + 14]
            if len(w) == 14 and w[-1][0] - x[0] < .7 and min(y[3] for y in w[4:]) > 3 and x[1] > 1000:
                j = next((k for k in range(14) if w[k][5] >= .5 and R[i + k - 1][5] < .5), None); d = max(w[k][8] - min(y[8] for y in w[k + 1:k + 4]) for k in range(10)); P.append((j, d, any(y[9] == 0 for y in R[max(0, i - 8):i + 2]), w[10][1] / max(w[10][6], .1), x[6], max(y[2] * 60 / y[1] for y in w), x[1]))
        if x[3] < .5: op = -99 if x[0] - op > 0 else op
        on = x[5] >= .5 and R[i - 1][5] < .5; ev = on and x[0] - last > 1; last = x[0] if x[5] >= .5 else last
        if x[1] < 1000: continue
        step = x[4] - R[i - 1][4] < -.9; o.append((int(x[1] // 400), x[2] * 60 / x[1], ev, step, any(R[i - k][5] >= .5 for k in range(6)), any(R[i + k][4] - R[i + k - 1][4] < -.9 for k in range(6)), x[0] - op if op > 0 else (0 if x[3] < .5 else 99), x[5] >= .5))
    return o, P


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f and 'KNOCK_FLAG' in open(f, errors='replace').readline()], 2)
    R = [r for o, _ in Z for r in o]; P = [x for _, q in Z for x in q]
    b = lambda l: next(k for k in range(len(B) - 1) if B[k] <= l < B[k + 1]) if l < 4 else 7; C = collections.defaultdict(list); [C[b(r[1])].append(r) for r in R]
    say('G1', len(R) > 1e5, f'{len(R) * .04 / 3600:.0f} hours over 1000 rpm; flag events a minute by load: ' + ', '.join(f'{B[k]} to {B[k + 1]} {sum(r[2] for r in v) / (len(v) * .04 / 60):.2f} ({sum(r[2] for r in v)})' for k, v in sorted(C.items())))
    s = [r for r in R if r[3]]; say('G2', len(s) > 50, f'{len(s)} FBKC steps, {sum(r[4] for r in s)} with the flag on in the 0.2 s before; flag events with a step within 0.2 s by load: ' + ', '.join(f'{B[k]} to {B[k + 1]} {sum(r[2] and r[5] for r in v)} of {sum(r[2] for r in v)}' for k, v in sorted(C.items())))
    def rate(sel, ref):
        c = collections.defaultdict(lambda: [0, 0])
        for r in ref: q = c[r[0], int(r[1] / .2)]; q[0] += 1; q[1] += r[2]
        v = [r for r in sel if c[r[0], int(r[1] / .2)][0] > 200]; return sum(r[2] for r in v), sum(c[r[0], int(r[1] / .2)][1] / c[r[0], int(r[1] / .2)][0] for r in v), len(v) * .04
    bl = [r for r in R if 0 < r[6] < .5]; af = [r for r in R if .5 <= r[6] < 1.5]; sd = [r for r in R if 5 < r[6] < 99]
    for n, lo, hi in (('load under 0.6', 0, .6), ('load 0.6 to 1.0', .6, 1), ('load 1.0 and more', 1, 9)):
        f = lambda v: [r for r in v if lo <= r[1] < hi]; x = rate(f(bl), f(sd)); y = rate(f(af), f(sd)); print(f'G3   {n}: blind half second {x[0]} events, {x[1]:.1f} at the rate of steady driving ({x[2]:.0f} s); 0.5 to 1.5 s after the press {y[0]}, {y[1]:.1f} ({y[2]:.0f} s)')
    e = [r[1] for r in bl if r[2]]; say('G4', md(e) < 1, f'load at the {len(e)} flags of the blind half second: middle {md(e):.2f}, over 1.0 {sum(x > 1 for x in e)}'); print(f'G5   rows with the flag on per event: {sum(r[7] for r in R) / sum(r[2] for r in R):.1f}'); r = lambda v: f'{sum(x[0] is not None for x in v)} of {len(v)} ({sum(x[0] is not None for x in v) / max(len(v), 1):.1%})'
    say('G6', len(P) > 1000, f'{len(P)} presses held half a second, with a flag in it: {r(P)}; by time ' + ', '.join(f'{a * .04:.2f} s {sum(x[0] in (a, a + 1) for x in P)}' for a in range(0, 14, 2)))
    mv = [x for x in P if x[4] > 8]; G = (('standing or under 3 mph', [x for x in P if x[4] < 3]), ('moving, injectors were off just before', [x for x in mv if x[2]]), ('moving, injectors were on', [x for x in mv if not x[2]]), ('moving, timing pulled by 8 and more', [x for x in mv if x[1] >= 8]), ('moving, pulled by 3 to 8', [x for x in mv if 3 <= x[1] < 8]), ('moving, not pulled', [x for x in mv if x[1] < 3]))
    [print(f'       {n}: {r(v)}') for n, v in G]; [print(f'       by load reached {a} to {b_}: {r(v)}') for a, b_ in ((0, .4), (.4, .6), (.6, .8), (.8, 1.1), (1.1, 3)) for v in [[x for x in mv if a <= x[5] < b_]]]; [print(f'       by rpm {a}: {r(v)}') for a in range(1000, 4000, 500) for v in [[x for x in mv if a <= x[6] < a + 500]] if len(v) > 50]
    [print(f'       by gear, rpm per mph {a} to {b_}: {r(v)}') for a, b_ in ((37, 42), (58, 66), (79, 87), (97, 106)) for v in [[x for x in mv if a <= x[3] < b_]]]
    for a, b_ in ((.4, .6), (.6, .8), (.8, 1.1), (1.1, 3)):
        v = [x for x in mv if a <= x[5] < b_]; print(f'       load {a} to {b_}: cut before {r([x for x in v if x[2]])}, none {r([x for x in v if not x[2]])}; pulled {r([x for x in v if x[1] >= 8])}, not {r([x for x in v if x[1] < 3])}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
