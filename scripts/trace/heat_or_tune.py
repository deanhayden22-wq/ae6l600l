#!/usr/bin/env python3
"""Plan row 798, item 997: is highway knock about heat or about the tune?

  Highway = over 50 mph, 2200 to 4000 rpm, load 1.0 to 2.5 (under 1.0 FBKC takes no step, item 974).  Event = first FBKC step after 3 s without one.  20.17 and later.
  Expected = the rate of all those rows at the same rpm (400) and load (0.15) box.
  H1  events and minutes by tune and by air temperature      H2  inside one tune: events over expected, hot half against cool half (by the tune's own middle temperature)      H3  pooled slope per 10 F with tunes kept apart; uncertainty by drawing logs      H4  between tunes at 75 to 95 F only      Logs are only read.
"""
import bisect, collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; random.seed(3); TU = ('20.18', '20.18a', '20.19', '20.19c', '20.19e')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; p = None; last = -9; rev = os.path.basename(os.path.dirname(f)).split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, mph, iat, fb, tim = (float(q[c]) for c in ('time', 'RPM', 'MAF', 'MPH', 'IAT', 'FBKC', 'Timing'))
        except Exception: continue
        ev = p is not None and fb - p < -.9; new = ev and t - last > 3; last = t if ev else last; p = fb; l = a * 60 / max(n, 1)
        if mph > 50 and 2200 <= n < 4000 and 1 <= l < 2.5: o.append((rev, int(n // 400), int(l / .15), iat, new, f, tim))
    return o


if __name__ == '__main__':
    with Pool(4) as p: R = [r for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.1*/log[0-9]*.csv')) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) for r in o]
    c = collections.defaultdict(lambda: [0, 0]); [(c[r[0], r[1], r[2]].__setitem__(0, c[r[0], r[1], r[2]][0] + 1), c[r[0], r[1], r[2]].__setitem__(1, c[r[0], r[1], r[2]][1] + r[4])) for r in R]; g = collections.defaultdict(lambda: [0, 0]); [(g[r[1:3]].__setitem__(0, g[r[1:3]][0] + 1), g[r[1:3]].__setitem__(1, g[r[1:3]][1] + r[4])) for r in R]
    sh = {k: v[1] / v[0] for k, v in g.items()}; T = (0, 50, 60, 70, 80, 90, 100, 200)
    say('H1', sum(r[4] for r in R) > 50, f'{sum(r[4] for r in R)} events in {len(R) * .04 / 60:.0f} minutes'); print('     by tune, events / expected by rpm and load: ' + ', '.join(f'{t} {sum(r[4] for r in v)} / {sum(sh[r[1:3]] for r in v):.1f} ({len(v) * .04 / 60:.0f} min, {md(r[3] for r in v):.0f} F)' for t in TU for v in [[r for r in R if r[0] == t]]))
    print('     by air: ' + ', '.join(f'{a} to {b} F {sum(r[4] for r in v)} / {sum(sh[r[1:3]] for r in v):.1f}' for a, b in zip(T, T[1:]) for v in [[r for r in R if a <= r[3] < b]] if len(v) > 500))
    for t in TU:
        v = [r for r in R if r[0] == t]; m = md(r[3] for r in v); k = sum(r[4] for r in v) / sum(sh[r[1:3]] for r in v); w = [r for r in v if r[3] < m], [r for r in v if r[3] >= m]; print(f'     {t}: under {m:.0f} F {sum(r[4] for r in w[0])} / {k * sum(sh[r[1:3]] for r in w[0]):.1f}, over {sum(r[4] for r in w[1])} / {k * sum(sh[r[1:3]] for r in w[1]):.1f}')
    A = collections.defaultdict(lambda: collections.defaultdict(float)); 
    for r in R: d = A[r[5]]; b = (r[0], int(r[3] // 5)); d[b, 0] += sh[r[1:3]]; d[b, 1] += r[4]
    def slope(ks):
        q = collections.defaultdict(float)
        for k in ks:
            for x, v in A[k].items(): q[x] += v
        s = 0.
        for _ in range(12):
            u = i = 0
            for t in TU:
                B = [b for (b, z) in q if z == 0 and b[0] == t]; E = sum(q[b, 1] for b in B)
                if not E: continue
                w = {b: q[b, 0] * math.exp(s * (b[1] * 5 - 75) / 10) for b in B}; W = sum(w.values()); m = sum(w[b] * b[1] * .5 for b in B) / W; u += sum(q[b, 1] * (b[1] * .5 - m) for b in B); i += E * sum(w[b] * (b[1] * .5 - m) ** 2 for b in B) / W
            s += max(-.5, min(.5, u / i)) if i else 0
        return s
    ks = list(A); m = slope(ks); bs = sorted(slope(random.choices(ks, k=len(ks))) for _ in range(200)); e = math.exp; say('H3', bs[10] < 0 < bs[189], f'inside a tune each 10 F more air temperature makes x {e(m):.2f} ({e(bs[10]):.2f} to {e(bs[189]):.2f}) the knock; 30 F: x {e(3 * m):.1f}')
    v = [r for r in R if 75 <= r[3] < 95]; print('H4   at 75 to 95 F only, events / expected: ' + ', '.join(f'{t} {sum(r[4] for r in w)} / {sum(sh[r[1:3]] for r in w):.1f}' for t in TU for w in [[r for r in v if r[0] == t]] if len(w) > 500)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
