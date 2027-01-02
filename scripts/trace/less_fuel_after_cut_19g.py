#!/usr/bin/env python3
"""Row 909: 7 % instead of 15 % extra fuel after a fuel cut (newest 20.19g).  How much of the fuel that refills the catalyst is this, and how much longer does the rest take?

  C1 C2  whole program, both files: commanded mixture after a cut, when it ends, the hold counter
  L1     raw logs 20.19c, e: after each cut, the air that went through during the 15 % hold, and during the following richer closed-loop aim ([77D8], item 928)
  L2     what the smaller amount costs: seconds more on the richer aim for the same fuel
Extra fuel is counted in grams of air it would burn: 0.15 (0.07) of the air in the hold, 0.06 / 0.94 of the air on the richer aim.  Logs are only read."""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M, files_19g                         # noqa: E402
files_19g.put(M.ROMS)
import emu_fuel_after_cut as E                                    # noqa: E402
from lean_step_on_car import A, C, G, LOGS                        # noqa: E402
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'FFB'); X = .06 / .94


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    i = 1
    while i < len(R):
        if R[i - 1][2] <= .05 < R[i][2] and R[i][1] > 800 and R[i][3] > 165:
            j = i - 1
            while j > 0 and R[j][2] <= .05: j -= 1
            cut = R[i][0] - R[j + 1][0]; a = b = th = tb = 0.; m = i
            while m + 1 < len(R) and R[m][2] > .05 and R[m][0] - R[i][0] < 150:
                x = R[m]; d = R[m + 1][0] - x[0]; d = d if 0 < d < .5 else 0
                if x[0] - R[i][0] < 4 and 12.5 < x[8] < 12.85: a += x[6] * d; th += d
                elif x[5] == 8 and x[1] > 500:
                    ld = 60 * x[6] / x[1] * G(x[7] / .01933677, x[1]); D = x[4] - 14.7 - A(ld, x[1]) - C(x[3], ld)
                    if -1.15 < D < -.55: b += x[6] * d; tb += d
                m += 1
            if .3 < cut < 200 and th > .1: o.append((cut, th, a, tb, b, R[m][0] - R[i][0]))
        i += 1
    return o


if __name__ == '__main__':
    ok = []

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    J = [(n, 3000, s, p, 0) for n in ('20.19f', '20.19g newest') for s in (600, 0) for p in (0, 1)]
    fs = sorted(f for v in ('c', 'e') for f in glob.glob(LOGS + f'*20.19{v}*/log0*.csv'))
    with Pool(8) as p:
        r = p.map_async(log, fs, 1); Q = {k: x for k, *x in p.imap_unordered(E.run, J, 1)}; L = list({e for z in r.get() for e in z})
    f = lambda n, s, p: Q[n, 3000, s, p, 0]
    say('C1', not any(x[3] for x in Q.values()) and {f('20.19f', s, p)[2][0][1] for s in (600, 0) for p in (0, 1)} == {12.68} and {f('20.19g newest', s, p)[2][0][1] for s in (600, 0) for p in (0, 1)} == {13.62},
        'commanded after a cut: 12.68 in 20.19f, 13.62 in the newest 20.19g')
    ends = {(s, p): (round(f('20.19f', s, p)[1][1], 2), round(f('20.19g newest', s, p)[1][1], 2)) for s in (600, 0) for p in (0, 1)}
    say('C2', all(abs(a - b) < .03 for a, b in ends.values()) and all([x[2:] for x in f('20.19f', s, p)[2]] == [x[2:] for x in f('20.19g newest', s, p)[2]] for s in (600, 0) for p in (0, 1)),
        f'the extra fuel ends at the same moment and closed loop returns at the same moment (front sensor back after ms, pedal: seconds f, g): {ends}')
    print('cuts in the logs:', len(L))
    for lo, hi in ((.3, 1.5), (1.5, 5), (5, 200)):
        q = [e for e in L if lo <= e[0] < hi]
        for name, z in ((f'cut {lo} to {hi} s, all', q), ('   and at least 10 s until the next cut', [e for e in q if e[5] >= 10])):
            if len(z) < 8: continue
            h = st.mean(.15 * e[2] for e in z); b = st.mean(X * e[4] for e in z); mf = sum(e[4] for e in z) / max(.1, sum(e[3] for e in z))
            print(f'{name}: {len(z)} cuts | hold {st.median(e[1] for e in z):.2f} s, extra fuel worth {h:.2f} g of air, {h * 7 / 15:.2f} at 7 % | richer aim {st.mean(e[3] for e in z):.1f} s, {b:.2f} g | the hold is {100 * h / (h + b):.0f} % of both | missing {h * 8 / 15:.2f} g = {h * 8 / 15 / X / mf:.1f} s more on the richer aim')
    z = [e for e in L if e[0] >= 1.5 and e[5] >= 10]; h = st.mean(.15 * e[2] for e in z); b = st.mean(X * e[4] for e in z); mf = sum(e[4] for e in z) / sum(e[3] for e in z); more = h * 8 / 15 / X / mf
    say('L1', len(z) > 100, f'{len(z)} cuts of 1.5 s or more with 10 s of driving after them: the hold gives {100 * h / (h + b):.0f} % of the extra fuel, the richer aim the rest')
    say('L2', more < 140 / 4, f'the same fuel then takes {more:.1f} s more on the richer aim (limits: 15 s after a short lean spell, 140 s after a cut of over 5 s)')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
