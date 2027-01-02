#!/usr/bin/env python3
"""Plan row 1269, item 1269: do the radiator fans change the airflow reading or the fuel trim at a warm idle with the air conditioning off?

  Warm idle standing still, airflow under 4.35 g/s (air conditioning off, item 1258), 15 s and more after the stop.  Fan on = coolant falling by 1 F or more over 8 s, fan off = rising by 1 F or more (item 988).
  Z1  same log: fan on less fan off in airflow, sensor volts, plate, trim and rpm, with the 95 % range over logs      Logs are only read.
"""
import csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); N = ('airflow g/s', 'sensor V', 'plate', 'trim %', 'rpm', 'coolant F'); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; A = ([], []); run = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: m, u, p, c, l, w, b, r, e, v, a = [float(q[x]) for x in ('MAF', 'MAF(V)', 'Throttle', 'AFC', 'AFL', 'wbo2', 'FFB', 'RPM', 'ECT', 'MPH', 'Accelerator')]
        except Exception: continue
        ok = v < 1 and a < .3 and e > 175 and 770 < r < 840 and m < 4.35 and 14.1 < b < 15; R = R + [(m, u, p, c + l + 100 * (w / b - 1), r, e)] if ok else []; R = R[-575:]
        if len(R) < 575: continue
        d = R[-1][5] - R[-200][5]
        if abs(d) >= 1: A[d < 0].append(R[-100])
    return [st.mean(x[i] for x in A[1]) - st.mean(x[i] for x in A[0]) for i in range(6)] + [len(A[1]), len(A[0])] if min(map(len, A)) > 250 else None


if __name__ == '__main__':
    with Pool(2) as p: D = [x for x in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if x]
    random.seed(1); o = []
    for i, n in enumerate(N): r = sorted(st.mean(x[i] for x in random.choices(D, k=len(D))) for _ in range(3000)); o.append(f'{n} {st.mean(x[i] for x in D):+.3f} ({r[75]:+.3f} to {r[2924]:+.3f})')
    say('Z1', len(D) >= 4, f'{len(D)} logs, {sum(x[6] for x in D) * .04 / 60:.0f} minutes fan on, {sum(x[7] for x in D) * .04 / 60:.0f} off; on less off: ' + ', '.join(o)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
