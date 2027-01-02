#!/usr/bin/env python3
"""Plan row 1262, item 1262: does the car knock more with the air conditioning on?

  July and August logs (20.18a to 20.19c).  The state at every warm idle by the rule of item 1258; a stretch of driving counts as on or off when the idle before and the idle after it, in the same log, say the same.  Knock = first FBKC or FLKC step of 0.9 or more after 3 s without one, at load 1.0 and more with the pedal open 0.52 s and more.
  K1  minutes and steps on and off; off rate taken to the on minutes in cells of load (0.1) and 500 rpm; chance by 5,000 draws of whole stretches      K2  intake air in both groups      Logs are only read.
"""
import csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H]
TU = ('20.18a', '20.19', '20.19b', '20.19c'); LO, HI = 4.35, 4.75; OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'MPH', 'Accelerator', 'ECT', 'IAT', 'FBKC', 'FLKC')])
        except Exception: pass
    low = last = -99; run = 0; B = []; S = []; prev = None
    for i in range(1, len(R)):
        a, b = R[i - 1], R[i]; low = b[0] if b[4] < .5 else low; idle = b[3] < 1 and b[4] < .3 and b[5] > 175 and 770 <= b[1] <= 840; run = run + 1 if idle else 0; step = b[7] - a[7] < -.9 or b[8] - a[8] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last
        B = B + [b[2]] if run > 75 else []
        if len(B) == 50:
            m = st.mean(B); now = 0 if m < LO else 1 if m > HI else None; B = []
            if S and prev is not None and prev == now: out.append((now, S))
            S = []; prev = now
        L = a[2] * 60 / max(a[1], 1)
        if L >= 1 and b[0] - low > .52 and b[5] > 167: S.append(((int(L * 10), int(b[1] // 500)), ev, b[6]))
    return out


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU and os.path.basename(os.path.dirname(f))[0] in '78']
    with Pool(2) as p: Z = [x for o in p.map(log, F, 2) for x in o]

    def rate(Z):
        C = {}
        for g, S in Z:
            for c, ev, i in S: t = C.setdefault(c, [[0, 0], [0, 0]])[g]; t[0] += ev; t[1] += 1
        C = [v for v in C.values() if v[0][1] and v[1][1]]; on = sum(v[1][0] for v in C); ex = sum(v[0][0] / v[0][1] * v[1][1] for v in C); return on, ex, sum(v[1][1] for v in C), sum(v[0][0] for v in C), sum(v[0][1] for v in C)
    on, ex, n1, off, n0 = rate(Z); random.seed(1); g = [z[0] for z in Z]; D = []
    for _ in range(5000): random.shuffle(g); r = rate([(a, z[1]) for a, z in zip(g, Z)]); D.append(r[0] - r[1])
    say('K1', True, f'{sum(g)} stretches on, {len(g) - sum(g)} off; on {on} steps in {n1 * .04 / 60:.0f} minutes, {ex:.1f} expected at the off rate ({off} in {n0 * .04 / 60:.0f}); as far apart by chance {100 * sum(abs(d) >= abs(on - ex) for d in D) / len(D):.0f} %')
    I = [[x[2] for k, S in Z if k == j for x in S] for j in (0, 1)]; say('K2', all(I), 'intake air, middle: ' + (f'{st.median(I[0]):.0f} F off, {st.median(I[1]):.0f} F on' if all(I) else 'none')); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
