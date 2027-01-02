#!/usr/bin/env python3
"""Plan row 778, item 978: how much of a log is missing, frozen or late?

  B1  time between rows, by log folder      B2  gaps: rows more than 0.3 s apart inside a drive, and time running backwards      B3  rows that cannot be read      B4  frozen: the longest time each channel stands still with the pedal down, moving, over 1500 rpm (coasting with the fuel off they really stand still, up to 71 s)
  B5  two rows with every value the same      B6  could a knock be missed: how long does one FBKC step stay, against the time between rows      B8  is the time measured or only counted, and are there holes it does not show      B7  control: a gap and a frozen channel planted      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; LIVE = ('RPM', 'MAF', 'MAF(V)', 'MAP', 'Timing', 'IPW', 'AFR', 'wbo2', 'avcs')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f, plant=None):
    d = os.path.basename(os.path.dirname(f)); rd = csv.reader(open(f, errors='replace')); h = next(rd, []); R = []; bad = 0
    for q in rd:
        try: R.append([float(v) if v.strip() else float('nan') for v in q[:len(h)]] if len(q) >= len(h) else 1 / 0)
        except Exception: bad += 1
    if len(R) < 50 or 'time' not in h or 'RPM' not in h: return None
    if plant: plant(R, h)
    t, n = h.index('time'), h.index('RPM'); dt = [b[t] - a[t] for a, b in zip(R, R[1:])]; step = [x for x in dt if 0 < x < .3]; gap = [x for a, b, x in zip(R, R[1:], dt) if x >= .3 and a[n] > 300 and b[n] > 300 and x < 60]; same = sum(a[:t] + a[t + 1:] == b[:t] + b[t + 1:] for a, b in zip(R, R[1:]))
    ix = {c: h.index(c) for c in LIVE if c in h}; frozen = {c: 0. for c in ix}; since = {c: R[0][t] for c in ix}
    iw, mp, ac = (h.index(c) for c in ('IPW', 'MPH', 'Accelerator'))
    for a, b, x in zip(R, R[1:], dt):
        for c, i in ix.items():
            if a[i] != b[i] or b[n] < 1500 or b[iw] == 0 or b[mp] < 5 or b[ac] < .5 or not 0 <= x < .3: since[c] = b[t]
            else: frozen[c] = max(frozen[c], b[t] - since[c])
    fb = []
    if 'FBKC' in h:
        k = h.index('FBKC'); s = None
        for a, b in zip(R, R[1:]):
            if b[k] - a[k] < -.9: s = b[t]
            elif s is not None and b[k] != a[k]: fb.append(b[t] - s); s = None
    mh = h.index('MPH'); counted = all(abs(x - .04) < .0011 for x in step); jump = [(round(b[t], 1), a[mh], b[mh]) for a, b in zip(R, R[1:]) if abs(b[mh] - a[mh]) > 4 and min(a[mh], b[mh]) > 6 and abs(b[n] - a[n]) > 250]
    return d, os.path.basename(f), len(R), bad, step, gap, sum(x < 0 for x in dt), sum(x == 0 for x in dt), same, frozen, fb, sum(step) / 3600, counted, jump


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f]
    with Pool(6) as p: Z = [z for z in p.map(log, fs, 1) if z]
    D = collections.defaultdict(list); [D[z[0]].append(z) for z in Z]; m = {d: md(x for z in v for x in z[4]) for d, v in D.items()}; say('B1', max(m.values()) < .1, f'{len(Z)} logs, {sum(z[2] for z in Z)} rows, {sum(z[11] for z in Z):.0f} hours; time between rows {min(m.values()):.3f} to {max(m.values()):.3f} s; over 0.08 s: {sum(x > .08 for z in Z for x in z[4]) / sum(len(z[4]) for z in Z):.2%} of the rows')
    g = [x for z in Z for x in z[5]]; w = sorted(Z, key=lambda z: -sum(z[5]))[:4]; say('B2', len(g) < 20, f'{len(g)} gaps of 0.3 s and more with the engine running, {sum(g):.0f} s in all; backwards {sum(z[6] for z in Z)}, same time twice {sum(z[7] for z in Z)}; most: ' + ', '.join(f'{z[0]} {z[1]} {len(z[5])} ({sum(z[5]):.0f} s)' for z in w if z[5]))
    say('B3', not sum(z[3] for z in Z), f'{sum(z[3] for z in Z)} rows cannot be read, in {sum(z[3] > 0 for z in Z)} logs'); f = {c: sorted(((z[9].get(c, 0), z[0], z[1]) for z in Z), reverse=True)[0] for c in LIVE}; say('B4', f['RPM'][0] < 2 and f['MAF(V)'][0] < 10, 'longest stand still: ' + ', '.join(f'{c} {v:.1f} s ({d} {n})' for c, (v, d, n) in f.items()))
    say('B5', sum(z[8] for z in Z) < 100, f'{sum(z[8] for z in Z)} rows are the same as the row before in every channel but time ({sum(z[8] for z in Z) / sum(z[2] for z in Z):.2%})'); k = sorted(x for z in Z for x in z[10]); say('B6', k[0] > .035, f'{len(k)} FBKC steps stay {md(k):.2f} s in the middle, {k[0]:.2f} s at the shortest: no step can fall between two rows, only into a gap')

    c = sum(z[12] for z in Z); J = [(z[0], z[1], j) for z in Z for j in z[13]]; say('B8', len(J) < 20 and abs(md(k) - .56) < .021, f'in {c} of {len(Z)} logs every step of the time is 0.040 s to the thousandth: it is counted, not measured, so a hole would not show in it; but one knock step stays {md(k):.2f} s, as the ECU clock says (0.56 s, item 473), and speed and rpm jump together between two rows {len(J)} times' + (': ' + ', '.join(f'{d} {n} at {j[0]} s {j[1]:.0f} to {j[2]:.0f} mph' for d, n, j in J[:6]) if J else ''))

    def plant(R, h):
        i = h.index('time'); j = h.index('MAP')
        for r in R[2000:]: r[i] += 5
        for r in R[3000:3600]: r[j] = 9.
    a, b = log(w[-1][0] and next(f for f in fs if '12-9' in f)), log(next(f for f in fs if '12-9' in f), plant); say('B7', len(b[5]) == len(a[5]) + 1, f'planted gap found ({len(a[5])} to {len(b[5])}); planted frozen MAP: {a[9]["MAP"]:.1f} to {b[9]["MAP"]:.1f} s'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
