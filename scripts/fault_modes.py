#!/usr/bin/env python3
"""Was the ECU in a fault mode during a log?  Looks for the marks each stored code leaves in the ordinary channels (plan row 1716).

    python3 scripts/fault_modes.py LOG.csv [LOG.csv ...]      one line per mark that stood long enough, or "none"
    python3 scripts/fault_modes.py --test                     all logs of the car, then the same marks planted in one log

No mark is no proof: codes for the tank vapour system and most others change nothing that is logged.  Byte 0xFFFFAD44 = 0 (channel CodeLamp) settles it.
"""
import csv, glob, os, sys
from multiprocessing import Pool
COL = ('time', 'RPM', 'MPH', 'Accelerator', 'Throttle', 'MAP', 'ATM(psi)', 'Trgt_Boost', 'wgdc', 'FBKC', 'avcs', 'AFR', 'CL/OL', 'ECT', 'MAF', 'FFB', 'IAT', 'IPW')
# name: (seconds it has to stand, what it points to, test on a row; None = the row can not tell)
RUN = lambda r: r['RPM'] > 500
MARKS = {
    'FBKC stands at -5.00': (1.5, 'knock sensor P0327 / P0328, or tumble valve codes with duty 0; only over load 0.95, under it FBKC goes back to 0 (items 300, 694, 1726)', lambda r: abs(r['FBKC'] + 5) < .005 if RUN(r) and r['MAF'] * 60 / r['RPM'] > 1.1 and r['RPM'] < 5900 else None),
    'duty 0 with boost asked for': (1.5, 'pressure sensor P0107 / P0108 / P0068, wastegate P0244 to P0246, air pump P2257, tumble valves (items 126, 300)', lambda r: r['wgdc'] < .5 if RUN(r) and r['Accelerator'] > 60 and 2200 < r['RPM'] < 5500 and r['Trgt_Boost'] > 14 and r['MAP'] < r['Trgt_Boost'] + r['ATM(psi)'] - 2 else None),
    'cam stays at 0 under load': (20, 'cam codes P0011, P0016, P0018, P0021, P0340 and others park both cams (items 300, 708)', lambda r: r['avcs'] < 1.5 if r['ECT'] > 165 and r['Accelerator'] > 8 and 1800 < r['RPM'] < 3600 and r['MAF'] * 60 / r['RPM'] > .5 else None),
    'speed 0 while driving': (3, 'speed signal lost; the tune then cuts fuel at 4000 rpm (items 300, 695)', lambda r: r['MPH'] < .5 if r['RPM'] > 1800 and r['MAF'] * 60 / r['RPM'] > .7 else None),
    'plate does not follow the pedal': (1, 'throttle plate sensor, limp mode (items 310, 467)', lambda r: r['Throttle'] < 22 if RUN(r) and r['Accelerator'] > 50 else None),
    'no fuel with the pedal down': (.5, 'throttle plate or pedal sensor P0122, P0123, P0222, P0223, P2122, P2123, P2127, P2128: a broken pedal sensor holds the LOGGED pedal at 15 % at most (items 467, 1726); or a limiter', lambda r: r['IPW'] < .1 if r['RPM'] > 1500 and r['Accelerator'] > 10 else None),
    'AFR stands at 14.70 in closed loop': (20, 'front oxygen sensor code; logged AFR is then a fixed number (item 252)', lambda r: abs(r['AFR'] - 14.7) < .004 if RUN(r) and r['ECT'] > 165 and r['Accelerator'] > 3 else None),
    'CL/OL 14': (1, 'front oxygen sensor code (item 138)', lambda r: r['CL/OL'] == 14 if RUN(r) else None),
    'coolant at an end of its range': (1, 'coolant sensor wire, P0117 / P0118: the log shows the wire, 248 or -40 F, while the tables are read with 158 F (item 1726)', lambda r: not -38 < r['ECT'] < 245 if RUN(r) else None),
    'intake air at an end of its range': (1, 'intake air sensor wire, P0112 / P0113: the log shows 248 or -40 F, the tables are read with 68 F (item 1726)', lambda r: not -38 < r['IAT'] < 245 if RUN(r) else None),
    'airflow at an end of its range': (1, 'airflow sensor wire, P0102 / P0103: load then comes from the pressure sensor (items 646, 1726)', lambda r: not 2 < r['MAF'] < 435 if RUN(r) and r['RPM'] > 1500 and r['Accelerator'] > 5 else None),
    'warm cruise in open loop': (30, 'coolant sensor P0116 to P0118, P0125, or a front oxygen sensor code (items 467, 694)', lambda r: r['CL/OL'] != 8 if r['ECT'] > 165 and 4 < r['Accelerator'] < 18 and 1700 < r['RPM'] < 3200 and .2 < r['MAF'] * 60 / r['RPM'] < .7 else None),
}


def rows(f):
    for q in csv.DictReader(open(f, errors='replace')):
        try: yield {k: float(q[k]) for k in COL}
        except (KeyError, TypeError, ValueError): pass


def look(R):
    """{mark: [longest unbroken time it stood, time of the log it began, seconds in which it could show]}; rows that can not tell neither add nor break"""
    o = {k: [0., 0., 0.] for k in MARKS}; run = {k: [0., 0.] for k in MARKS}; last = None
    for r in R:
        dt = r['time'] - last if last is not None and 0 < r['time'] - last < .5 else 0.; last = r['time']
        for k, (_, _, t) in MARKS.items():
            v = t(r)
            if v is None: continue
            o[k][2] += dt
            if not v: run[k] = [0., 0.]; continue
            if not run[k][0]: run[k][1] = r['time']
            run[k][0] += dt
            if run[k][0] > o[k][0]: o[k][:2] = run[k]
    return o


def one(f): return f, look(rows(f))


def plant(a):
    f, k = a; W = {'FBKC stands at -5.00': {'FBKC': -5.}, 'duty 0 with boost asked for': {'wgdc': 0.}, 'cam stays at 0 under load': {'avcs': 0.}, 'speed 0 while driving': {'MPH': 0.}, 'plate does not follow the pedal': {'Throttle': 17.},
                   'AFR stands at 14.70 in closed loop': {'AFR': 14.7}, 'CL/OL 14': {'CL/OL': 14.}, 'no fuel with the pedal down': {'IPW': 0.}, 'coolant at an end of its range': {'ECT': -40.}, 'intake air at an end of its range': {'IAT': 248.}, 'airflow at an end of its range': {'MAF': 440.6}, 'warm cruise in open loop': {'CL/OL': 10.}}[k]
    return f, k, look({**r, **W} for r in rows(f))


def main():
    if sys.argv[1:] != ['--test']:
        for f in sys.argv[1:]:
            o = one(f)[1]; hit = [k for k in MARKS if o[k][0] >= MARKS[k][0]]; print(os.path.basename(f) + ':', 'none' if hit == [] else '')
            for k in hit: print(f'   {k}: {o[k][0]:.1f} s from t = {o[k][1]:.1f} -> {MARKS[k][1]}')
            if [k for k in MARKS if o[k][2] < MARKS[k][0]]: print('   not enough driving to tell:', ', '.join(k for k in MARKS if o[k][2] < MARKS[k][0]))
        return 0
    L = sorted((f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.*/log[0-9]*.csv')) if '_stale' not in f), key=os.path.getsize, reverse=True)
    with Pool(6) as p:
        A = [x for x in p.imap_unordered(one, L) if max(v[2] for v in x[1].values())]; B = p.map(plant, [(f, k) for f in L[::12] for k in MARKS], 1)
    bad = 0; print(len(A), 'logs')
    for k, (need, _, _) in MARKS.items():
        v = sorted(((o[k][0], os.path.basename(os.path.dirname(f)) + '/' + os.path.basename(f), o[k][1]) for f, o in A), reverse=True); n = sum(x[0] >= need for x in v); can = [f for f, o in A if o[k][2] >= need]
        b = [o[k][0] >= need for f, kk, o in B if kk == k and o[k][2] >= need]; ok = n == 0 and b and all(b); bad += not ok
        print('PASS' if ok else 'FAIL', f'{k}: needs {need} s; could show in {len(can)} logs, stood that long in {n}; longest {v[0][0]:.1f} s ({v[0][1]}, t {v[0][2]:.0f}), {v[1][0]:.1f} s; planted: found in {sum(b)} of {len(b)}')
    return bad


if __name__ == '__main__': sys.exit(bool(main()))
