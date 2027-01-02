#!/usr/bin/env python3
"""Plan row 1285, item 1285: does the turbo come up as fast as it did, over the year and the tunes?

  A press: pedal from under 30 % to over 40 % and held over 36 % for 1 s, same gear (3rd, 4th or 5th), 2200 to 3600 rpm at the press, boost under 3 psi before.  (A first try with 60 % held for 2 s found 5 presses in the year.)
  S1  boost (MAP less outside pressure) 0.6, 0.8 and 1.0 s after the pedal passes 40 %, by tune group; each press against presses of the other group at the same gear, rpm within 250, mean pedal within 8 points and intake air within 20 F      Logs are only read.
"""
import csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
OK = []; GE = {3: 82, 4: 62, 5: 38}; EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18'); MID = ('20.18a', '20.19', '20.19b', '20.19c'); LATE = ('20.19e', '20.19f')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; d = os.path.basename(os.path.dirname(f)).split()
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('time', 'RPM', 'MPH', 'Accelerator', 'MAP', 'ATM(psi)', 'IAT', 'ECT')])
        except (KeyError, TypeError, ValueError): pass
    gear = lambda x: next((k for k, z in GE.items() if x[2] > 15 and abs(x[1] / x[2] / z - 1) < .08), None)
    for i in range(50, len(R) - 55):
        x = R[i]
        if not (x[3] > 40 >= R[i - 1][3] and min(y[3] for y in R[i - 25:i]) < 30 and 2200 <= x[1] <= 3600 and x[7] > 167 and x[4] - x[5] < 3): continue
        g = gear(x); W = R[i:i + 26]
        if g and R[i + 25][0] - x[0] < 1.2 and all(gear(y) == g for y in (R[i - 3], R[i + 12], R[i + 25])) and min(y[3] for y in W) > 36: o.append((g, x[1], x[6], [W[k][4] - W[k][5] for k in (15, 20, 25)], st.mean(y[3] for y in W)))
    return d[-1], o


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f], 2)
    random.seed(1); D = {n: [x for t, o in Z if t in T for x in o] for n, T in (('early', EARLY), ('mid', MID), ('late', LATE))}; print('     presses: ' + ', '.join(f'{n} {len(v)}' for n, v in D.items()))

    def cmp(a, b, air=20):
        o = [[x[3][k] - st.mean(y[3][k] for y in m) for k in range(3)] for x in a for m in [[y for y in b if y[0] == x[0] and abs(y[1] - x[1]) < 250 and abs(y[4] - x[4]) < 8 and abs(y[2] - x[2]) < air]] if m]
        if len(o) < 5: return f'{len(o)} comparable, too few'
        r = [sorted(st.mean(random.choices([x[k] for x in o], k=len(o))) for _ in range(2000)) for k in range(3)]; return f'{len(o)} presses: ' + ', '.join(f'{t} s {st.mean(x[k] for x in o):+.1f} psi ({r[k][50]:+.1f} to {r[k][1949]:+.1f})' for k, t in enumerate((.6, .8, 1.0)))
    say('S1', len(D['mid']) > 20, 'late less mid: ' + cmp(D['late'], D['mid']) + '; mid less early: ' + cmp(D['mid'], D['early'])); print('     late less mid, any air: ' + cmp(D['late'], D['mid'], 200))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
