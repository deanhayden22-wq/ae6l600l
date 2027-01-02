#!/usr/bin/env python3
"""Plan row 767, item 967: how good is the mixture in the first second and a half after a gear change?

  A shift: pedal closed for 0.15 to 1.5 s, then pressed over 5 %, rpm 400 or more lower than before, over 12 mph.  Time runs from the press.  Warm.
  The wideband is read 0.16 s later (item 571) and set against the mixture asked for: FFB in open loop, 14.7 in closed loop (AFC not 0).  error = wideband / asked, over 1 = lean.  A wideband over 18 counts as 18: it is air from a cut.
  X1  error by time after the press      X2  by how long the pedal was closed (was there a fuel cut?)      X3  by pressure      X4  by tune group      X5  how many shifts go lean under load (over 14 psi, 5 % lean for 0.1 s, from 0.35 s on: before that the gas at the sensor is still air from the cut)      X6  control: the same look at steady driving      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; key = lambda d: int(d.split('-')[0]) + int(d.split('-')[1].split()[0]) / 31


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; S = []; C = []; down = None; pre = None; d = key(os.path.basename(os.path.dirname(f)))
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'MAP', 'wbo2', 'FFB', 'AFC', 'IPW', 'FBKC')] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    def err(i): x = R[i]; w = min(R[i + 4][5], 18); return w / (14.7 if x[7] else min(x[6], 14.7)) if w > 9 and x[6] > 8 else None
    for i in range(50, len(R) - 60):
        x = R[i]; warm = x[10] > 165 if x[10] == x[10] else x[0] - R[0][0] > 600
        if x[3] < .5:
            if down is None: down = i; pre = max(y[1] for y in R[i - 10:i + 1])
            continue
        if down is not None:
            t = x[0] - R[down][0]; cut = min(y[8] for y in R[down:i + 1]) < .9; ok = warm and .15 < t < 1.5 and x[2] > 12; down = None
            if ok and R[i + 50][0] - x[0] < 2.3 and min(y[3] for y in R[i + 5:i + 38]) > 5 and pre - R[i + 10][1] > 400:
                S.append((d, t, cut, max(y[4] for y in R[i:i + 38]), [(R[i + j][0] - x[0], R[i + j][4], err(i + j)) for j in range(38)], f))
        if warm and i % 25 == 0 and x[2] > 12 and min(y[3] for y in R[i - 50:i + 1]) > 5 and max(y[3] for y in R[i - 50:i + 1]) - min(y[3] for y in R[i - 50:i + 1]) < 4: C.append(err(i))
    return S, C


def line(S, lo=0):
    o = []
    for a in (0, .2, .4, .6, .8, 1., 1.2):
        v = [e for s in S for t, p, e in s[4] if a <= t < a + .2 and p >= lo and e]; o.append((a, md(v), sorted(v)[len(v) * 9 // 10]) if len(v) > 30 else (a, None, None))
    return o


def show(n, S, lo=0): r = line(S, lo); print(f'     {n} ({len(S)} shifts): ' + ', '.join(f'{a:.1f} s {100 * (m - 1):+.0f} ({100 * (h - 1):+.0f})' for a, m, h in r if m)); return r


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    S = [s for o, _ in Z for s in o]; C = [e for _, c in Z for e in c if e]; print('   wideband against asked, % lean (+), middle and in brackets the leanest tenth, by time after the press')
    r = show('all', S); q = show('all, rows over 14 psi', S, 14); say('X1', len(S) > 200, f'{len(S)} shifts'); a, b = show('with a fuel cut', [s for s in S if s[2]]), show('no fuel cut', [s for s in S if not s[2]]); say('X2', sum(s[2] for s in S) > .9 * len(S), f'{sum(s[2] for s in S)} shifts with a fuel cut')
    [show(n, [s for s in S if x <= s[3] < y], x) for n, x, y in (('peak 10 to 14 psi', 10, 14), ('14 to 20', 14, 20), ('over 20', 20, 99))]; say('X3', all(abs(m - 1) < .04 for a_, m, h in r if m and a_ >= .4), 'from 0.4 s on the middle is within 4 % of what was asked')
    G = [('May, June', 5, 7), ('July to 8-2', 7, 8.1), ('8-4 to 8-22', 8.1, 9), ('November on', 11, 13)]; [show(n, [s for s in S if x <= s[0] < y], 14) for n, x, y in G]; g = [[m for a_, m, h in line([s for s in S if x <= s[0] < y], 14) if m and .4 <= a_ < 1] for n, x, y in G]; say('X4', min(g[0]) > max(max(w) for w in g[1:]), 'from 0.4 to 1 s over 14 psi: ' + ', '.join(f'{n} {100 * (st.fmean(w) - 1):+.1f} %' for (n, x, y), w in zip(G, g)))
    def lean(s): v = [e for t, p, e in s[4] if p > 14 and t > .35]; return any(all(e and e > 1.05 for e in v[i:i + 3]) for i in range(len(v) - 2))
    u = [s for s in S if s[3] > 15]; say('X5', len(u) > 200, 'shifts that go 5 % lean under load: ' + ', '.join(f'{n} {sum(map(lean, w))} of {len(w)}' for n, w in [(n, [s for s in u if x <= s[0] < y]) for n, x, y in G])); v = sorted(C); say('X6', abs(md(v) - 1) < .03, f'control, steady driving: {100 * (md(v) - 1):+.1f} ({100 * (v[len(v) * 9 // 10] - 1):+.1f}) %, {len(v)} rows'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
