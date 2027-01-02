#!/usr/bin/env python3
"""Plan rows 1263 and 1266, item 1263: warm idle with the air conditioning on and off, and by tune: a fair "before" for 20.19g.

  Warm idle as in item 1258 (means over 2 s), state by its rule.
  U1  timing (knock terms off), airflow, plate, AFC, AFL and wideband, on and off, in the same logs (logs that hold both)      U2  air conditioning off, by tune: middle and range from the 10th to the 90th of 100      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); LO, HI = 4.35, 4.75; OK = []; N = ('timing', 'airflow', 'plate', 'AFC', 'AFL', 'wideband', 'rpm')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; B = []; run = 0; d = os.path.basename(os.path.dirname(f))
    for q in csv.DictReader(open(f, errors='replace')):
        try: r, m, v, a, p, e, t, k, l, c, g, w = [float(q[x]) for x in ('RPM', 'MAF', 'MPH', 'Accelerator', 'Throttle', 'ECT', 'Timing', 'FBKC', 'FLKC', 'AFC', 'AFL', 'wbo2')]
        except Exception: continue
        run = run + 1 if v < 1 and a < .3 and e > 175 and 770 <= r <= 840 else 0
        if run <= 75: B = []; continue
        B.append((t - k - l, m, p, c, g, w, r))
        if len(B) == 50: o.append([st.mean(x[i] for x in B) for i in range(7)]); B = []
    return d, os.path.basename(f)[:7], o


if __name__ == '__main__':
    with Pool(2) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    D = []
    for d, n, o in Z:
        a = [x for x in o if x[1] < LO]; b = [x for x in o if x[1] > HI]
        if len(a) >= 5 and len(b) >= 5: D.append((f'{d}/{n}', [st.median(x[i] for x in b) - st.median(x[i] for x in a) for i in range(7)]))
    for n, v in D: print(f'     {n}, on less off: ' + ', '.join(f'{k} {x:+.2f}' for k, x in zip(N, v)))
    say('U1', len(D) >= 4, f'{len(D)} logs hold both; on less off, middle: ' + ', '.join(f'{k} {st.median(v[i] for _, v in D):+.2f}' for i, k in enumerate(N)))
    for t in TU:
        x = [y for d, n, o in Z if d.split()[-1] == t for y in o if y[1] < LO]
        if len(x) > 20: print(f'     off, {t} ({len(x) / 30:.0f} min): ' + ', '.join('{} {:.2f} ({:.2f} to {:.2f})'.format(k, *(sorted(y[i] for y in x)[int(q * (len(x) - 1))] for q in (.5, .1, .9))) for i, k in enumerate(N)))
    say('U2', True, 'table above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
