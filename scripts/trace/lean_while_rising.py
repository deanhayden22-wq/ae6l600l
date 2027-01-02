#!/usr/bin/env python3
"""Plan rows 1229 and 1230, item 1229: has the engine more timing than usual, or too little fuel, while load rises?

  Rows over 50 mph, pedal open 3 s and more, load 1.0 to 1.5, 2000 to 4000 rpm, 20.18a to 20.19f.  Rows with load rising are held against steady rows (under 0.01 change in 0.6 s) of the SAME log at the same rpm (100) and the same load of the air (0.05), so a map would give both the same.
  T1  timing (FBKC and FLKC taken out), cam, plate and logged FFB, rising less steady      T2  wideband against FFB: wideband from 0.2 s before to 0.36 s after the row less FFB of the row, rising less steady, in % (the sensor's own delay is not known for certain, so the whole course is shown)      T3  both by speed of the rise      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; md = st.median; K = ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'Timing', 'FLKC', 'wbo2', 'avcs', 'Throttle', 'FFB', 'MPH', 'AFC'); DL = (-5, -3, 0, 3, 5, 7, 9); RI = ('0.02 to 0.05', '0.05 to 0.1', 'over 0.1')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    L = [x[2] * 60 / max(x[1], 1) for x in R]; low = -99; S = collections.defaultdict(list); D = []; o = []
    for i in range(16, len(R) - 12):
        x = R[i]; low = x[0] if x[3] < .5 else low
        if x[11] < 50 or x[0] - low < 3 or not 1 <= L[i] < 1.5 or not 2000 <= x[1] < 4000 or x[12] != 0 and x[10] < 14.3: continue
        w = [R[i + j][7] for j in DL]; v = (x[5] - x[4] - x[6], x[8], x[9], x[10], *[100 * (y / x[10] - 1) for y in w]); d = L[i] - L[i - 7]; b = int(x[1] // 100), int(L[i] / .05)
        if max(L[i - 15:i + 1]) - min(L[i - 15:i + 1]) < .02: S[b].append(v)
        elif d >= .02: D.append((b, 0 if d < .05 else 1 if d < .1 else 2, v))
    for b, k, v in D:
        if len(S[b]) >= 5: o.append((k, [a - md(c[j] for c in S[b]) for j, a in enumerate(v)]))
    return o


if __name__ == '__main__':
    with Pool(4) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if o]
    R = [x for o in Z for x in o]; say('T1', len(R) > 1000, f'{len(R)} rising rows with steady ones to compare, from {len(Z)} logs')
    for k in range(3):
        V = [v for a, v in R if a == k]; per = lambda j: [md(v[j] for a, v in o if a == k) for o in Z if sum(a == k for a, _ in o) > 15]; m = lambda j: (lambda q: f'{md(v[j] for v in V):+.2f} (by log {sorted(q)[len(q) // 4]:+.2f} to {sorted(q)[-1 - len(q) // 4]:+.2f})')(per(j)); print(f'     load rising {RI[k]} in 0.28 s, {len(V)} rows: timing {m(0)} deg, cam {m(1)}, plate {m(2)}, FFB {m(3)}'); print('         wideband leaner than FFB would have it, %: ' + ', '.join(f'{d:+.2f} s {m(4 + j)}' for j, d in enumerate(j * .04 for j in DL)))
    tm = [md(v[0] for a, v in R if a == k) for k in range(3)]; say('T2', max(map(abs, tm)) < .5, f'timing while load rises less steady: {tm}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
