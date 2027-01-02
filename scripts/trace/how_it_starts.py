#!/usr/bin/env python3
"""Plan row 745, item 945: how the car starts.  Every raw log (log*.csv) whose first rpm is under 350 begins while the starter turns.

  coolant = column ECT one second in: the first row still holds the value of the drive before (L1).   crank = first rpm.   caught = time from the first row to 700 rpm.   flare = highest rpm in 2.5 s.   settled = rpm at 10 s, pedal and speed 0.
  L1  the first ECT row      L2  cranking speed and time to 700 rpm, by coolant      L3  flare and speed at 10 s, by coolant      L4  by month, starts of a like temperature      L5  dips under 600 rpm and stalls in the first 15 s
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q['time']), float(q['RPM']), float(q.get('ECT') or 'nan'), float(q['IAT']), float(q.get('Accelerator') or q.get('APP') or 0), float(q.get('MPH') or 0)])
        except Exception: continue
        if R[-1][0] - R[0][0] > 16: break
    if len(R) < 300 or R[0][1] >= 350 or R[-1][0] - R[0][0] < 15: return None
    t = R[0][0]; up = next((x[0] - t for x in R if x[1] >= 700), None); i = next(k for k, x in enumerate(R) if x[0] - t >= 1); w = [x for x in R if x[0] - t < 2.5]; pk = max(w, key=lambda x: x[1])
    s = [x for x in R if 9 < x[0] - t < 11]; still = max(x[4] for x in s) < 2.5 and max(x[5] for x in s) < 1; end = R[-1][1] < 400; lo = 9999 if end else min(x[1] for x in R if x[0] > pk[0])      # end: switched off again within 15 s
    return f[len(LOGS):], R[0][1], up, R[0][2], R[i][2], R[0][3], pk[1], md(x[1] for x in s) if still else None, lo


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(LOGS + '**/log[0-9]*.csv', recursive=True)) if '_stale' not in f]
    with Pool(8) as p: Z = [z for z in p.map(log, fs, 2) if z]
    E = [z for z in Z if z[4] == z[4]]; d = [z for z in E if abs(z[3] - z[4]) > 15]; x = max(d, key=lambda z: z[3] - z[4])
    say('L1', len(d) > 3, f'{len(Z)} starts, {len(E)} with coolant; the first ECT row is off by more than 15 F in {len(d)}, most in {x[0]}: {x[3]:.0f} in the first row, {x[4]:.0f} a second later, intake air {x[5]:.0f}')
    B = ((0, 32), (32, 50), (50, 75), (75, 120), (120, 160), (160, 220)); print('   coolant F: starts, cranking rpm, s to 700 rpm (longest), flare rpm, rpm at 10 s (number)'); W = []
    for a, b in B:
        q = [z for z in E if a <= z[4] < b]
        if q: s = [z[7] for z in q if z[7]]; W.append((md(z[1] for z in q), md(z[2] for z in q), md(z[6] for z in q), md(s) if s else 0)); print(f'     {a:3}-{b:3}: {len(q):3}  {W[-1][0]:.0f}  {W[-1][1]:.2f} ({max(z[2] for z in q):.2f})  {W[-1][2]:.0f}  ' + (f'{W[-1][3]:.0f} ({len(s)})' if s else '-'))
    u = [z[2] for z in Z]; say('L2', None not in u and max(u) < .6, f'every start caught; time to 700 rpm {min(u):.2f} to {max(u):.2f} s, cranking speed {min(z[1] for z in Z):.0f} to {max(z[1] for z in Z):.0f} rpm')
    say('L3', W[2][2] > W[-1][2] and W[2][3] > 1.5 * W[-1][3], f'flare {W[2][2]:.0f} rpm cold and {W[-1][2]:.0f} hot; at 10 s {W[2][3]:.0f} and {W[-1][3]:.0f}')
    mo = lambda z: z[0].split('/')[-2].split('-')[0]; M = {}; print('   hot starts (160 F and more), by month: number, cranking rpm, s to 700 rpm, flare')
    for m in ('5', '6', '7', '8', '11', '12'):
        q = [z for z in E if mo(z) == m and z[4] >= 160]
        if len(q) > 2: M[m] = (md(z[1] for z in q), md(z[2] for z in q)); print(f'     {m:>2}: {len(q):3}  {M[m][0]:.0f}  {M[m][1]:.2f}  {md(z[6] for z in q):.0f}')
    v = [x[0] for x in M.values()]; say('L4', max(v) - min(v) < 20 and max(x[1] for x in M.values()) - min(x[1] for x in M.values()) < .08, f'cranking speed between the months within {max(v) - min(v):.0f} rpm')
    lo = sorted((z[8], z[0], z[4]) for z in Z)[:6]; say('L5', lo[0][0] > 400, f'no stall ({sum(z[8] == 9999 for z in Z)} switched off again within 15 s, left out); lowest after the flare {lo[0][0]:.0f} rpm; under 600 in {sum(z[8] < 600 for z in Z)} of {len(Z)}: ' + ', '.join(f'{f} {r:.0f} ({c:.0f} F)' for r, f, c in lo if r < 600))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
