#!/usr/bin/env python3
"""Plan row 788, item 986: where does 20.19g go beyond anything this car has run without knock?

  Only four of its edits can add knock: base timing (10 cells), half the tip-in pull (row 792), more mid pedal (row 789), the lower airflow curve (less load, so the maps are read one step lower).  The cam edit takes cam out.  This is the base timing.
  Load = MAF x 60 / rpm.  Zone = where the base map of 20.19g is over 0.2 above 20.19f.  Timing 20.19g will give there = middle of the logged timing of 20.19c to f in the same cell (200 rpm, load 0.1, 20 F of intake air, no knock correction) + the step of the map.
  N1  the zone and its size      N2  by cell: what 20.19g will give, minutes in which any tune ran that much or more there, knock steps in them      N3  cells with under 5 s of such running: new ground      N4  the airflow curve: how far the load moves in those cells and what that does to timing      N5  the same cells in the hot      N6  knock steps in the zone at the highest timings against the rest      Logs and bins are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
L = S.L; OK = []; md = st.median; BT = S.T['Base Timing Primary Non-Cruise']; F, G = (S.grid(S.M.ROMS[r], BT) for r in ('20.19f', '20.19g'))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def step(l, n): return S.look(G, l, n) - S.look(F, l, n)


def log(f):
    o = []; p = None; rev = os.path.basename(os.path.dirname(f)).split()[-1]; i = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, tim, fb, fl, iat, cam, mph = (float(q[k]) for k in ('time', 'RPM', 'MAF', 'Timing', 'FBKC', 'FLKC', 'IAT', 'avcs', 'MPH'))
        except Exception: continue
        hit = p is not None and (fb - p[0] < -.9 or fl - p[1] < -.9 and fl == -1); p = fb, fl
        if 3800 <= n < 5600 and mph > 8:
            l = a * 60 / n
            if 1.15 <= l < 2.2 and step(l, n) > .2: o.append((rev, int(n // 200) * 200, int(l / .1 + 1e-6), int(iat // 20) * 20, tim - fb - fl, hit, step(l, n), cam, fb + fl, tim))
    return os.path.basename(os.path.dirname(f)), o


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2)
    R = [r for d, o in Z for r in o]; say('N1', len(R) > 1000, f'{len(R) * .04 / 60:.1f} minutes of all logs lie in the zone, {sum(r[5] for r in R)} knock steps; the map step there is {md(r[6] for r in R):.2f} in the middle, {max(r[6] for r in R):.2f} at most')
    C = collections.defaultdict(list); [C[r[1], r[2]].append(r) for r in R]; new = []; tot = [0, 0]; print('     rpm, load: 20.19g gives (20.19c to f gave), seconds any tune ran at that much or more, knock steps in them; highest timing run there')
    for k in sorted(C):
        v = C[k]; n = [r for r in v if r[0] in ('20.19c', '20.19e', '20.19f') and r[3] < 100]
        if len(n) < 12: continue
        now = md(r[4] for r in n); goal = now + md(r[6] for r in n); w = [r for r in v if r[9] >= goal - .25]; tot[0] += len(w); tot[1] += sum(r[5] for r in w); new += [(k, goal, len(w) * .04)] if len(w) < 125 else []; print(f'       {k[0]} {k[1] / 10:.1f}: {goal:.1f} ({now:.1f}), {len(w) * .04:.0f} s of {len(v) * .04:.0f}, {sum(r[5] for r in w)}; {max(r[9] for r in v):.1f}')
    say('N2', tot[0] > 250, f'in all {tot[0] * .04 / 60:.1f} minutes at the timing of 20.19g or more, {tot[1]} knock steps in them'); over = [k for k in C if (n := [r for r in C[k] if r[0] in ('20.19c', '20.19e', '20.19f') and r[3] < 100]) and len(n) >= 12 and max(r[9] for r in C[k]) < md(r[4] for r in n) + md(r[6] for r in n)]; say('N3', len(over) < 6, f'{len(new)} cells have under 5 s at that timing; cells where no tune ever ran as much: {len(over)}' + ''.join(f', {a} rpm load {b / 10:.1f}' for a, b in over))
    import airflow_curve_19f as A
    d = []
    for n in (4000, 4400, 4800, 5200):
        for l in (1.5, 1.7, 1.9): a = l * n / 60; v = next(x / 200 for x in range(400, 900) if A.air('20.19f', x / 200) >= a); m = A.air('20.19g', v) * 60 / n; d.append((n, l, m / l - 1, S.look(G, m, n) - S.look(G, l, n)))
    say('N4', max(abs(x[3]) for x in d) < 1, 'the lower airflow curve: ' + ', '.join(f'{n} {l} {100 * a:+.1f} % load {t:+.2f} deg' for n, l, a, t in d)); h = [r for r in R if r[3] >= 100]; say('N5', not sum(r[5] for r in h), f'in air of 100 F and more: {len(h) * .04 / 60:.1f} minutes, {sum(r[5] for r in h)} knock steps')
    b = sorted(R, key=lambda r: r[9] - S.look(F, r[2] / 10 + .05, r[1] + 100)); q = len(b) // 3; say('N6', not sum(r[5] for r in R), 'thirds by timing over the map of 20.19f: ' + ', '.join(f'{md(r[9] - S.look(F, r[2] / 10 + .05, r[1] + 100) for r in w):+.1f} deg {sum(r[5] for r in w)} steps in {len(w) * .04 / 60:.1f} min' for w in (b[:q], b[q:-q], b[-q:])) + '; by tune ' + ', '.join(f'{t} {c[1]}/{c[0] * .04:.0f} s' for t, c in sorted((lambda D: [D[r[0]].__setitem__(0, D[r[0]][0] + 1) or D[r[0]].__setitem__(1, D[r[0]][1] + r[5]) for r in R] and D)(collections.defaultdict(lambda: [0, 0])).items()))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
