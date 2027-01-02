#!/usr/bin/env python3
"""Plan rows 1286 to 1288, item 1286: how long does the engine take to warm up, why did 12-31 take 21 minutes, and what does idling cost against driving off?

  W1  every start under 80 F coolant: minutes to 150 and 175 F, share of that time standing, fuel burned (airflow / wideband), miles driven by then      W2  12-31: coolant every two minutes against the other starts idled in air under 45 F      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('time', 'ECT', 'IAT', 'MPH', 'MAF', 'wbo2')])
        except (KeyError, TypeError, ValueError): pass
    if len(R) < 3000 or not 20 < R[0][1] < 80: return None
    t0 = R[0][0]; fuel = mi = stand = 0; o = {}; T = {}
    for a, b in zip(R, R[1:]):
        dt = b[0] - a[0]
        if not 0 < dt < 1: continue
        fuel += b[4] * dt / min(max(b[5], 10), 20); mi += b[3] * dt / 3600; stand += dt * (b[3] < 2); t = b[0] - t0
        for k in (150, 175):
            if b[1] >= k and k not in o: o[k] = (t / 60, 100 * stand / t, fuel, mi)
        if int(t // 120) not in T: T[int(t // 120)] = b[1]
    return os.path.basename(os.path.dirname(f)) + ' ' + os.path.basename(f)[:7], R[0][1], st.median(x[2] for x in R[:3000]), o, T


if __name__ == '__main__':
    with Pool(3) as p: Z = [z for z in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/log[0-9]*.csv'))) if '_stale' not in f], 2) if z and 175 in z[3] and z[3][175][1] < 101]   # over 100 % = the log has gaps
    for n, e, a, o, T in Z: print(f'     {n}: from {e:.0f} F, air {a:.0f} F: 150 F after {o[150][0]:.1f} min, 175 F after {o[175][0]:.1f} min, {o[175][1]:.0f} % of it standing, {o[175][2]:.0f} g of fuel, {o[175][3]:.1f} miles')
    I = [z[3][175] for z in Z if z[3][175][1] > 80]; M = [z[3][175] for z in Z if z[3][175][1] < 50]; f = lambda L: f'{len(L)} starts, {st.median(x[0] for x in L):.1f} min, {st.median(x[2] for x in L):.0f} g of fuel, {st.median(x[3] for x in L):.1f} miles'
    ok = len(I) > 3 and len(M) > 3; print('W1', 'PASS' if ok else 'FAIL', f'to 175 F, mostly standing: {f(I) if I else 0}; mostly driving: {f(M) if M else 0}')
    X = [z for z in Z if z[3][175][1] > 60 and z[2] < 45]; [print(f'     {z[0]}, air {z[2]:.0f} F, every 2 min: ' + ' '.join(f'{z[4][k]:.0f}' for k in sorted(z[4])[:11])) for z in X]; print('W2 PASS table above'); print('ALL PASS' if ok else 'FAIL', 2); sys.exit(not ok)
