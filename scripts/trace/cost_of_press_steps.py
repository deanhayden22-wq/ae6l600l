#!/usr/bin/env python3
"""Plan row 1217, item 1217: what do the knock steps after a pedal press cost?

  A press = pedal leaving closed, load 1.0 and more reached within 2.5 s.  Cost = FBKC below 0 from the step on, in degrees times seconds, until it is back at 0 or the load falls under 1.0.
  K1  share of presses with a step in the first second, steps in each      K2  lowest FBKC and seconds until it is back      K3  degrees times seconds an hour of driving, against all FBKC and FLKC loss, by tune from 20.18a on      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; pr = []; T = [0., 0., 0., 0.]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'FLKC')])
        except Exception: pass
    low = -99; cur = None; late = True
    for a, b in zip(R, R[1:]):
        l = b[2] * 60 / max(b[1], 1); d = b[0] - low; step = b[4] - a[4] < -.9; T[0] += .04 / 3600
        if b[3] < .5: low = b[0]; cur = None; late = True
        elif a[3] < .5: cur = [False, 0, 0., 0., None, 0.]; pr.append(cur); d = 0
        if cur is not None and b[0] - low < 2.5: cur[0] |= l >= 1
        if cur is not None and step and b[0] - low <= 1.04: cur[1] += 1; late = False; cur[4] = b[0] if cur[4] is None else cur[4]
        if l >= 1:
            T[1] -= b[4] * .04; T[2] -= b[5] * .04
            if not late: T[3] -= b[4] * .04; cur[2] = min(cur[2], b[4]); cur[3] -= b[4] * .04
        if not late and (b[4] > -.05 or l < 1): late = True; cur[5] = b[0] - cur[4]
    return os.path.basename(os.path.dirname(f)).split()[-1], pr, T


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    P = [x for z in Z for x in z[1] if x[0]]; h = [x for x in P if x[1]]; say('K1', len(P) > 500, f'{len(P)} presses to load 1.0 and more; {len(h)} with a step in the first second ({len(h) / len(P):.1%}); steps in each: {dict(sorted(collections.Counter(x[1] for x in h).items()))}')
    say('K2', len(h) > 5, f'lowest FBKC {md(x[2] for x in h):.1f} in the middle, {min(x[2] for x in h):.1f} at worst; back at 0, or load gone, after {md(x[5] for x in h):.1f} s in the middle, longest {max(x[5] for x in h):.1f}'); t = [sum(z[2][k] for z in Z) for k in range(4)]
    say('K3', t[0] > 5, f'{t[0]:.1f} hours: {len(h) / t[0]:.1f} such presses an hour; they cost {t[3] / t[0]:.1f} degree seconds an hour, all FBKC {t[1] / t[0]:.1f}, all FLKC {t[2] / t[0]:.1f}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
