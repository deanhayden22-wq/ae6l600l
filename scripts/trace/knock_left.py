#!/usr/bin/env python3
"""Plan row 774, item 974: what knock is left since 20.18a?

  Events: FBKC leaves 0 by a step of 1.4 (the further steps of one event are not counted again).  Tunes 20.18a to 20.19f.  Each event goes to the first place that fits:
    after a gear change  pedal closed in the last 1.5 s      full load  load over 2.3      highway  5th gear, over 55 mph, load 0.85 and more      pull-away  under 30 mph, load 0.85 and more      no FBKC there  load under 0.85 ("Feedback Correction Minimum Load" is 0.95 / 1.0)      other
  K1  events and time at each place      K2  by tune      K3  how deep      K4  highway: spread like chance over the 10 minute pieces?      K5  highway: by load, rpm and timing      K6  highway: by intake air      K7  control: the same for made-up events dealt by time      Logs are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; PL = ('after a gear change', 'full load', 'highway', 'pull-away', 'no FBKC there', 'other'); TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); key = lambda f: os.path.basename(os.path.dirname(f)).split()[-1]


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; E = []; T = collections.Counter(); H = collections.Counter(); shut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'Timing', 'MAF', 'IAT')])
        except Exception: pass
    z = 0
    for i in range(3, len(R)):
        x = R[i]; dt = min(max(x[0] - R[i - 1][0], 0), .1)
        if x[4] < .5: shut = x[0]
        if x[1] < 900 or x[4] < .5: continue
        l = x[7] * 60 / x[1]; g5 = x[2] > 30 and abs(x[1] / x[2] / 39.55 - 1) < .04
        p = 'no FBKC there' if l < .85 else 'after a gear change' if x[0] - shut < 1.5 else 'full load' if l > 2.3 else 'highway' if g5 and x[2] > 55 else 'pull-away' if x[2] < 30 else 'other'; T[p] += dt; c = None
        if p == 'highway': z += dt; c = (int(l * 4) / 4, int(x[1] // 300) * 300, int(x[8] // 20) * 20); H[c] += dt
        if x[3] - R[i - 1][3] < -.9 and R[i - 1][3] > -.1: E.append((p, key(f), c, int(z // 600), min(y[3] for y in R[i:i + 50]), R[i - 2][6]))
    return f, E, T, H, z


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f and key(f) in TU], 1)
    E = [e for z in Z for e in z[1]]; T = sum((z[2] for z in Z), collections.Counter()); n = collections.Counter(e[0] for e in E); A = sum(T.values())
    print('   place: events, hours, events an hour'); [print(f'     {p:20} {n[p]:3}  {T[p] / 3600:5.2f} h  {3600 * n[p] / T[p]:5.1f}') for p in PL]; say('K1', n['highway'] == max(n.values()), f'{len(E)} events in {(A - T['no FBKC there']) / 3600:.1f} hours where FBKC can act; {n["highway"]} on the highway')
    for t in TU: q = sum((z[2] for z in Z if key(z[0]) == t), collections.Counter()); m = collections.Counter(e[0] for e in E if e[1] == t); print(f'     {t:7} ' + ', '.join(f'{p} {m[p]} ({3600 * m[p] / q[p]:.1f} an hour)' for p in PL if q[p] > 60))
    say('K2', len(TU) == 6, 'by tune, above'); d = collections.Counter(round(-e[4], 1) for e in E); one = sum(v for k, v in d.items() if k < 1.5); say('K3', one > .7 * len(E), f'{one} of {len(E)} are one step of 1.4, {len(E) - one} go deeper (deepest {-max(d):.1f})')
    C = collections.Counter(); [C.update([(z[0], e[3])]) for z in Z for e in z[1] if e[0] == 'highway']; full = [C[z[0], k] for z in Z for k in range(int(z[4] // 600))]; m = st.fmean(full); v = st.pvariance(full) / m; r = random.Random(1); N = len(full)
    sim = sorted(st.pvariance(w) / st.fmean(w) for w in ([sum(r.random() < m / 50 for _ in range(50)) for _ in range(N)] for _ in range(300))); say('K4', sim[15] < v < sim[284], f'{N} full pieces of 10 minutes, {m:.2f} events each: {sum(x == 0 for x in full)} have none, the most is {max(full)}; spread {v:.2f} of chance (chance itself gives {sim[15]:.2f} to {sim[284]:.2f})')
    H = sum((z[3] for z in Z), collections.Counter()); hi = [e for e in E if e[0] == 'highway']
    def by(j, name): h = collections.Counter(); k = collections.Counter(e[2][j] for e in hi); [h.update({c[j]: s}) for c, s in H.items()]; return f'{name}: ' + ', '.join(f'{x:g} {3600 * k[x] / h[x]:.1f} ({k[x]})' for x in sorted(h) if h[x] > 400)
    say('K5', len(hi) > 50, 'events an hour on the highway by ' + by(0, 'load from') + ';  ' + by(1, 'rpm from')); say('K6', len(hi) > 50, by(2, 'intake air from, F'))
    r = random.Random(2); w = collections.Counter(r.choices(list(T), list(T.values()), k=len(E))); say('K7', w['highway'] < 1.5 * len(E) * T['highway'] / A, 'control, dealt by time alone: ' + ', '.join(f'{p} {w[p]}' for p in PL)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
