#!/usr/bin/env python3
"""Plan rows 1300 and 1301, item 1300: what caused each lean moment and each deep knock that scripts/alarms.py finds since 20.18a?

  A1  lean: every hit again with the delay of the wideband taken out (FFB of 0.20 and 0.24 s before, item 571): which stay lean by 0.7 for 0.4 s, and how fast load rose in the second before
  A2  knock: every hit: seconds since the pedal was last closed, load rise in the 2.5 s before, rpm, load, mixture (delay taken out), intake air
  A3  the time the engine spends in the same state (pedal closed within the last 2.5 s) at the same load and rpm, against the share of the knocks: chance or not      Logs are only read.
"""
import csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
WI = (1.5, 2.5, 4, 6); TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); K = ('time', 'RPM', 'MAF', 'Accelerator', 'FFB', 'wbo2', 'IAT', 'ECT', 'MPH', 'IPW'); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; n = [0] * 5; o = []; hits = [x for x in A.scan(f) if x[0] in ('lean', 'knock')]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except (KeyError, TypeError, ValueError): pass
    L = [x[2] * 60 / max(x[1], 1) for x in R]; shut = None
    for i, x in enumerate(R):
        if x[3] < 1: shut = x[0]
        if .9 <= L[i] < 1.6 and 1500 <= x[1] < 3500: g = x[0] - shut if shut is not None and x[0] >= shut else 99; n[next((k for k, w in enumerate(WI) if g <= w), 4)] += 1
    T = {x[0]: i for i, x in enumerate(R)}; name = os.path.basename(os.path.dirname(f)) + ' ' + os.path.basename(f)[:7]
    for kind, t, s, worst, *_ in hits:
        i = T[t]; x = R[i]; a = max(i - 62, 0); e = lambda j, d: R[j][5] - R[j - d][4]; shut = next((t - R[j][0] for j in range(i, max(i - 2000, 0), -1) if R[j][3] < 1), 99)
        if kind == 'lean':
            keep = []
            for d in (5, 6):
                run = best = 0
                for j in range(i - 10, min(i + 40, len(R))): run = run + 1 if e(j, d) >= .7 and L[j] >= 1.3 and 9 < R[j - d][4] < 13.5 else 0; best = max(best, run)
                keep.append(best * .04)
            m = [100 * (R[j][5] / R[j - 5][4] - 1) for j in range(i, min(i + int(s / .04) + 1, len(R)))]; o.append((kind, name, t, x, L[i], L[i] - min(L[i - 25:i + 1]), shut, worst, keep, st.mean(m)))
        else: o.append((kind, name, t, x, L[i], L[i] - min(L[a:i + 1]), shut, worst, None, st.mean(100 * (R[j][5] / R[j - 5][4] - 1) for j in range(i - 12, i + 1))))
    return n, o


if __name__ == '__main__':
    F = [f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv')) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU]
    with Pool(8) as p: Z = p.map(log, sorted(F, key=os.path.getsize, reverse=True), 1)
    O = sorted((x for _, o in Z for x in o), key=lambda x: (x[1], x[2])); LE = [x for x in O if x[0] == 'lean']; KN = [x for x in O if x[0] == 'knock']; n = [sum(z[0][k] for z in Z) for k in range(5)]
    for k, name, t, x, l, rise, shut, w, keep, mix in O:
        print(f'     {k:5} {name} {t:.1f} s: {w:+.1f}, {x[1]:.0f} rpm, load {l:.2f} (up {rise:.2f} in {"1" if k == "lean" else "2.5"} s), pedal closed {shut:.1f} s before, air {x[6]:.0f} F, coolant {x[7]:.0f} F, mixture {mix:+.1f} % with the delay out' + (f', over the limit for {keep[0]:.2f} / {keep[1]:.2f} s' if keep else ''))
    st_ = [x for x in LE if max(x[8]) >= .4]; say('A1', len(LE) == 8, f'{len(LE)} lean moments; {len(st_)} stay over the limit with the delay out; load up by 0.2 and more in the second before: {sum(x[5] >= .2 for x in LE)}; mean mixture with the delay out {st.mean(x[9] for x in LE):+.1f} %')
    k = sum(x[6] <= 2.5 for x in KN); say('A2', len(KN) == 13, f'{len(KN)} deep knocks; pedal closed within 2.5 s before: {k}; load up by 0.3 and more: {sum(x[5] >= .3 for x in KN)}; lean by 3 % and more: {sum(x[9] >= 3 for x in KN)}; air {min(x[3][6] for x in KN):.0f} to {max(x[3][6] for x in KN):.0f} F')
    c = []
    for i, w in enumerate(WI):
        h = sum(x[6] <= w for x in KN); q = sum(n[:i + 1]) / sum(n); p = sum(math.comb(len(KN), j) * q ** j * (1 - q) ** (len(KN) - j) for j in range(h, len(KN) + 1)); c.append(p)
        a, b = sum(n[:i + 1]) * .04 / 60, sum(n[i + 1:]) * .04 / 60; print(f'     pedal closed within {w} s: {a:.0f} of {a + b:.0f} min at load 0.9 to 1.6, 1500 to 3500 rpm ({100 * q:.0f} %), {h} of {len(KN)} knocks, chance {p:.1g}; {60 * h / a:.1f} against {60 * (len(KN) - h) / b:.1f} an hour')
    say('A3', max(c[1:]) < .01, 'table above')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
