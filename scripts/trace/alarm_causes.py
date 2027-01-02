#!/usr/bin/env python3
"""Plan rows 1300 and 1301, items 1300 and 1301: what caused each lean moment since 20.18a, and what do the deep knock steps have in common?

  Logs of 20.18a to 20.19f (moved by alarms.py: lean and knock).  Rise = load now less load 0.28 s before.  Delay = the wideband is read 6 rows (0.24 s) after the command.
  L1  each lean moment: load change from 0.4 s before its start to its worst point, time since a pedal press (8 % in 0.28 s), since a closed pedal; is it still there with the delay taken out; what the same airflow volts and rpm read in calm driving of the same tunes; the airflow reading against calm driving at the same pressure and rpm
  L2  how many load rises as large (0.5 and more in 0.4 s, ending at load 1.3 and more) brought no alarm
  K1  each deep knock (FBKC -2.8 or lower): first step, time to the second in crank cycles of two turns      K2  deep against single knocks: rpm, load, rise, mixture, intake air, coolant, seconds since a press (chance from 4000 shuffles)      K3  how many second steps within 0.2 s chance would give      Logs are only read.
"""
import csv, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
K = ('time', 'RPM', 'MAF', 'Accelerator', 'wbo2', 'FFB', 'IPW', 'MPH', 'IAT', 'ECT', 'FBKC', 'MAF(V)', 'MAP', 'avcs'); L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; random.seed(3)
NAMES = ('rpm', 'load', 'rise', 'lean of command', 'intake air', 'coolant', 'seconds since a press')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(f):
    """(name, lean moments, knocks, calm cells {(volts, rpm): [lean of command]}, big rises, hours at load 0.9 and more)"""
    R = []; who = os.path.basename(os.path.dirname(f)) + ' ' + os.path.basename(f)[:7]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except (KeyError, TypeError, ValueError): pass
    n = len(R); ld = [r[2] * 60 / max(r[1], 1) for r in R]; d = [R[min(i + 6, n - 1)][4] - R[i][5] for i in range(n)]; lean = []; kn = []; calm = {}; fill = {}; rises = 0; lr = -99; press = shut = cut = -1e9; P = []; C = []; on = None; sec = 0
    for i, r in enumerate(R):
        if i and not 0 <= r[0] - R[i - 1][0] < .5: press = shut = cut = -1e9
        if r[3] < .5: shut = r[0]
        if r[6] < .1: cut = r[0]
        if i > 7 and r[3] - R[i - 7][3] >= 8: press = r[0]
        P.append((r[0] - press, r[0] - shut)); C.append(r[0] - cut); sec += (ld[i] >= .9) * .04
        if i < 12: continue
        ri = ld[i - 1] - ld[i - 8]
        if r[10] < 0 <= R[i - 1][10] and r[10] <= -1: on = [who, r[0], r[1], ld[i], ri, st.median(d[i - 12:i - 5]), r[8], r[9], min(P[i][0], 30), [(0, r[10])]]; kn.append(on)
        elif r[10] >= 0: on = None
        elif on and r[10] < R[i - 1][10] - .9: on[9].append((r[0] - on[1], r[10]))
        if ld[i] >= 1.3 and C[i] > 1 and ld[i] - ld[i - 10] >= .5 and r[0] - lr > 1: rises += 1; lr = r[0]
        if ld[i] >= 1.2 and abs(ri) < .05 and C[i] > 3 and 9 < r[5] < 13.5 and i % 3 == 0: calm.setdefault((round(r[11] / .1), round(r[1] / 500)), []).append(d[i]); fill.setdefault((round(r[12]), round(r[1] / 250)), []).append(ld[i])
    for h in A.scan(f):
        if h[0] != 'lean': continue
        i = next(j for j, r in enumerate(R) if r[0] >= h[1] - 1e-6); e = next((j for j in range(i, n) if R[j][0] > h[1] + h[2]), n - 1); w = max(range(i, e), key=lambda j: R[j][4] - R[j][5]); best = run = 0
        for j in range(max(i - 15, 0), min(e + 5, n)): run = run + 1 if d[j] >= .7 and ld[j] >= 1.3 else 0; best = max(best, run)
        lean.append((who, h[1], h[2], h[3], R[w][1], ld[w], ld[w] - ld[max(i - 10, 0)], P[i], best * .04, (round(R[w][11] / .1), round(R[w][1] / 500)), R[w][11], R[i][9], max(d[max(i - 6, 0):e]), (round(R[w][12]), round(R[w][1] / 250)), st.mean(ld[max(w - 3, 0):w + 4])))
    return lean, kn, calm, rises, sec / 3600, fill


def shuffle(a, b, N=4000):
    """chance that two groups differ as much in mean rank"""
    X = a + b; o = sorted(range(len(X)), key=lambda i: X[i]); rk = [0.] * len(X); i = 0
    while i < len(o):
        j = i
        while j + 1 < len(o) and X[o[j + 1]] == X[o[i]]: j += 1
        for k in range(i, j + 1): rk[o[k]] = (i + j) / 2
        i = j + 1
    m = (len(X) - 1) / 2; s = abs(sum(rk[:len(a)]) / len(a) - m); return sum(abs(sum(random.sample(rk, len(a))) / len(a) - m) >= s - 1e-9 for _ in range(N)) / N


if __name__ == '__main__':
    F = A.files([L + x for x in sorted(os.listdir(L)) if ('20.18a' in x or '20.19' in x) and os.path.isdir(L + x)])
    with Pool(5) as p: Z = p.map(one, F, 1)
    calm = {}; fill = {}; [calm.setdefault(k, []).extend(v) for z in Z for k, v in z[2].items()]; [fill.setdefault(k, []).extend(v) for z in Z for k, v in z[5].items()]; lean = [x for z in Z for x in z[0]]; kn = [x for z in Z for x in z[1]]; rises = sum(z[3] for z in Z); hrs = sum(z[4] for z in Z)
    for x in lean:
        c = calm.get(x[9], []); g = fill.get(x[13], []); print(f'     {x[0]} at {x[1]:.0f} s: {x[3]:.1f} lean at {x[4]:.0f} rpm, load {x[5]:.2f} ({x[6]:+.2f} since 0.4 s before), {x[10]:.2f} V, press {x[7][0]:.1f} s and closed pedal {x[7][1]:.1f} s before, coolant {x[11]:.0f} F; with the delay out {x[8]:.2f} s over 0.7, worst {x[12]:.1f}; calm driving there {st.median(c) if c else float("nan"):+.2f} ({len(c)} rows); airflow reading against calm driving at that pressure and rpm {100 * (x[14] / st.median(g) - 1) if len(g) > 9 else float("nan"):+.0f} % ({len(g)} rows)')
    up = [x for x in lean if x[6] >= .25]; real = [x for x in lean if x[8] >= .4]; say('L1', len(lean) == 8, f'{len(up)} of {len(lean)} while load rose by 0.25 and more; {len(real)} of {len(lean)} still last 0.4 s with the delay taken out'); say('L2', rises > 100, f'{rises} rises of 0.5 and more in 0.4 s to load 1.3 and more, {sum(x[6] >= .5 for x in lean)} with an alarm')
    deep = [k for k in kn if min(s[1] for s in k[9]) <= -2.8]; single = [k for k in kn if k not in deep]; gap = [(k[9][1][0], k[9][1][0] * k[2] / 120) for k in deep]
    for k, (s, c) in zip(deep, gap): print(f'     {k[0]} at {k[1]:.0f} s: {k[2]:.0f} rpm, load {k[3]:.2f}, rise {k[4]:+.2f}, lean of command {k[5]:+.1f}, air {k[6]:.0f} F, press {k[8]:.1f} s before; steps to {min(x[1] for x in k[9])} , second after {s:.2f} s = {c:.1f} cycles')
    say('K1', len(deep) == 13, f'{len(deep)} deep and {len(single)} single knocks in {hrs:.1f} hours at load 0.9 and more; second step within 2.5 cycles in {sum(c <= 2.5 for s, c in gap)} of {len(gap)}')
    res = [(n, st.median(k[2 + i] for k in deep), st.median(k[2 + i] for k in single), shuffle([k[2 + i] for k in deep], [k[2 + i] for k in single])) for i, n in enumerate(NAMES)]; say('K2', len(single) > 50, '; '.join(f'{n} {a:.2f} deep, {b:.2f} single, chance {100 * p:.0f} %' for n, a, b, p in res))
    print('     deep by rpm: ' + ', '.join(f'{lo} to {hi}: {sum(lo <= k[2] < hi for k in deep)} of {sum(lo <= k[2] < hi for k in kn)}' for lo, hi in ((1000, 1900), (1900, 2600), (2600, 3600), (3600, 7000))) + '; by load: ' + ', '.join(f'{lo} to {hi}: {sum(lo <= k[3] < hi for k in deep)} of {sum(lo <= k[3] < hi for k in kn)}' for lo, hi in ((0, 1.2), (1.2, 1.6), (1.6, 2.2), (2.2, 5))))
    exp = len(kn) * .2 * 2.4 / 60; got = sum(s <= .2 for s, c in gap); say('K3', got > 3 * exp, f'second steps within 0.2 s: {got}; at the highest rate seen in rising load (2.4 a minute, item 1228) chance gives {exp:.1f}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
