#!/usr/bin/env python3
"""Plan rows 1246 and 1247, item 1246: knock by engine speed, and what all knock since 20.18a costs.

  All rows of 20.18a to 20.19f.  Step = FBKC or FLKC down by 0.9 or more in one row after 3 s without one.
  N1  steps a minute per 250 rpm at load 1.0 and more, pedal open 0.52 s and more; expected = the rate of the whole load band (0.3 wide) and rise class (rising over 0.05 in 0.28 s or not) times the minutes, so rpm alone is left; chance by 2,000 draws      N2  the largest single excess against what 2,000 draws give for the largest of all bins      N3  degrees taken out on average and share of the time, by load      Logs are only read.
"""
import csv, glob, math, os, random, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; random.seed(7)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'Accelerator', 'FBKC', 'FLKC')])
        except Exception: pass
    low = last = -99; L = [x[2] * 60 / max(x[1], 1) for x in R]
    for i in range(8, len(R)):
        b, a = R[i], R[i - 1]; step = b[4] - a[4] < -.9 or b[5] - a[5] < -.9; ev = step and b[0] - last > 3; last = b[0] if step else last; low = b[0] if b[3] < .5 else low
        if b[1] > 500: o.append((b[1], L[i], L[i - 1] - L[i - 8] > .05, ev, min(b[4], 0) + min(b[5], 0), b[0] - low > .52))
    return o


if __name__ == '__main__':
    with Pool(3) as p: R = [r for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) for r in o]
    V = [r for r in R if r[1] >= 1 and r[5] and 1750 <= r[0] < 6250]; cl = lambda r: (min(int(r[1] / .3), 9), r[2]); T = {}
    for r in V: t = T.setdefault(cl(r), [0, 0]); t[0] += r[3]; t[1] += 1
    E = {}; S = {}; N = {}
    for r in V: b = int(r[0] // 250); E[b] = E.get(b, 0) + T[cl(r)][0] / T[cl(r)][1]; S[b] = S.get(b, 0) + r[3]; N[b] = N.get(b, 0) + 1
    B = sorted(E); print('     rpm: seen / expected (minutes)'); print('     ' + '; '.join(f'{b * 250}: {S[b]} / {E[b]:.1f} ({N[b] * .04 / 60:.0f})' for b in B))
    def draw(m):
        k, p, l = 0, 1., math.exp(-m)
        while True:
            p *= random.random()
            if p < l: return k
            k += 1
    z = lambda s, e: (s - e) / math.sqrt(e + .5); top = max(z(S[b], E[b]) for b in B); sim = [max(z(draw(E[b]), E[b]) for b in B) for _ in range(2000)]; hi = max(B, key=lambda b: z(S[b], E[b])); chi = sum((S[b] - E[b]) ** 2 / E[b] for b in B if E[b] > .5); cs = [sum((draw(E[b]) - E[b]) ** 2 / E[b] for b in B if E[b] > .5) for _ in range(2000)]
    say('N1', sum(S.values()) > 50, f'{sum(S.values())} steps in {len(V) * .04 / 60:.0f} minutes; as uneven as this by chance: {100 * sum(c >= chi for c in cs) / 2000:.1f} %'); say('N2', True, f'largest excess {hi * 250} to {hi * 250 + 250} rpm, {S[hi]} against {E[hi]:.1f}; a bin standing out as far by chance: {100 * sum(s >= top for s in sim) / 2000:.1f} %')
    for lo, up in ((0, .5), (.5, 1), (1, 1.5), (1.5, 2), (2, 4)): v = [r[4] for r in R if lo <= r[1] < up]; print(f'     load {lo} to {up}: {len(v) * .04 / 60:.0f} min, {-sum(v) / len(v):.3f} degrees out on average, any at all {100 * sum(x < -.3 for x in v) / len(v):.1f} % of the time')
    v = [r[4] for r in R if r[1] >= 1]; say('N3', True, f'load 1.0 and more together: {-sum(v) / len(v):.3f} degrees on average, {100 * sum(x < -.3 for x in v) / len(v):.1f} % of the time, over 3 degrees {sum(x < -3 for x in v) * .04:.0f} s in {len(R) * .04 / 3600:.0f} h'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
