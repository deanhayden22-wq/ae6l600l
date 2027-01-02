#!/usr/bin/env python3
"""Plan row 1258, item 1258: can old logs tell when the air conditioning was on?

  Warm idle standing still (coolant over 175 F, pedal up, 770 to 840 rpm, from 3 s on), all logs of 20.18 to 20.19f, means over 2 s of airflow and throttle plate.
  R1  airflow falls in two groups with a gap between      R2  the change from one group to the other takes at most a few seconds and the plate goes with it      R3  the upper group is hardly seen (under 1 %) from November on and goes with warm intake air      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18', '20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; LO, HI = 4.35, 4.75


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; B = []; run = 0; d = os.path.basename(os.path.dirname(f)); last = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, m, v, a, p, e, i = [float(q[k]) for k in ('time', 'RPM', 'MAF', 'MPH', 'Accelerator', 'Throttle', 'ECT', 'IAT')]
        except Exception: continue
        run = run + 1 if v < 1 and a < .3 and e > 175 and 770 <= r <= 840 else 0
        if run <= 75: B = []; continue
        B.append((t, m, p, i))
        if len(B) == 50: o.append((B[0][0], st.mean(x[1] for x in B), st.mean(x[2] for x in B), B[0][3])); B = []
    return d, os.path.basename(f)[:7], o


if __name__ == '__main__':
    with Pool(3) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    A = [(d, *x) for d, n, o in Z for x in o]; H = {}
    for x in A: k = round(x[2] * 5) / 5; H[k] = H.get(k, 0) + 1
    print('     airflow g/s: minutes: ' + ', '.join(f'{k:.1f}: {H[k] * 2 / 60:.1f}' for k in sorted(H))); lo = [x for x in A if x[2] < LO]; hi = [x for x in A if x[2] > HI]; mid = len(A) - len(lo) - len(hi)
    say('R1', mid < .05 * len(A) and len(hi) > 100, f'{len(lo) / 30:.0f} minutes under {LO}, {len(hi) / 30:.0f} over {HI}, {mid / 30:.1f} between ({100 * mid / len(A):.1f} %)'); J = []
    for d, n, o in Z:
        for x, y in zip(o, o[1:]):
            if y[0] - x[0] < 12 and (x[1] < LO and y[1] > HI or x[1] > HI and y[1] < LO): J.append(((d, n), x[0], y[1] - x[1], y[2] - x[2]))
    say('R2', len(J) > 10 and all(x[2] * x[3] > 0 for x in J), f'{len(J)} changes from one group straight to the other, at most 12 s between the two means; airflow by {st.median(abs(x[2]) for x in J):.1f} g/s, plate by {st.median(abs(x[3]) for x in J):.1f} points, always the same way'); mon = {}
    for x in A: m = mon.setdefault(int(x[0].split('-')[0]), [0, 0]); m[0] += x[2] > HI; m[1] += 1
    say('R3', all(mon[m][0] < .01 * mon[m][1] for m in mon if m > 10), 'share of idle in the upper group by month: ' + ', '.join(f'{m}: {100 * a / b:.1f} % of {b / 30:.0f} min' for m, (a, b) in sorted(mon.items())) + f'; intake air {st.median(x[4] for x in lo):.0f} F below, {st.median(x[4] for x in hi):.0f} F above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
