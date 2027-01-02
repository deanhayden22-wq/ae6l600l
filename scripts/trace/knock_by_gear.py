#!/usr/bin/env python3
"""Plan row 765, item 965: does a gear make noise the knock sensor takes for knock?

  A knock = FBKC falls by 1.4 from one row to the next.  Gear from rpm per mph (39.55 / 61.75 / 82.9 / 101.4 for 5th to 2nd, within 4 %, still for 0.4 s).  Rows over 1200 rpm and 12 psi absolute.
  G1  knocks of each gear against what the same rpm (400) and pressure (2 psi) give over all gears      G2  the same for steady driving only: pedal still within 3 points and pressure within 1.5 psi for 1 s, none of the 1.5 s after a closed pedal (item 961)      G3  the same without 20.18
  G4  does a gear have a noise band: knocks by rpm in each gear      G5  control: gears dealt out at random by log      Range = 5 to 95 %, logs drawn anew 200 times.  Logs are only read.
"""
import collections, csv, glob, os, random, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; GEAR = {5: 39.55, 4: 61.75, 3: 82.9, 2: 101.4}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; T = collections.Counter(); E = []; shut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP')])
        except Exception: pass
    def gear(x):
        if x[2] < 8: return None
        return next((g for g, k in GEAR.items() if abs(x[1] / x[2] / k - 1) < .04), None)
    for i in range(25, len(R)):
        x = R[i]
        if x[4] < .5: shut = x[0]
        if x[1] < 1200 or x[5] < 12: continue
        g = gear(x); g = g if g and gear(R[i - 10]) == g else None
        w = R[i - 25:i]; k = g, 0 <= x[0] - shut < 1.5 or max(y[4] for y in w) - min(y[4] for y in w) > 3 or abs(x[5] - w[0][5]) > 1.5, int(x[1] // 400), int(x[5] // 2); T[k] += 1
        if x[3] - R[i - 1][3] < -.9: E.append(k)
    return f, T, E


def ratio(P, late=False):
    T = collections.Counter(); N = collections.Counter(); O = collections.Counter()
    for _, t, e in P:
        for (g, s, a, b), n in t.items():
            if g and not (late and s): T[g, a, b] += n
        for g, s, a, b in e:
            if g and not (late and s): O[g] += 1; N[a, b] += 1
    C = collections.Counter(); X = collections.Counter(); M = collections.Counter()
    for (g, a, b), n in T.items(): C[a, b] += n
    for (g, a, b), n in T.items(): X[g] += n * N[a, b] / C[a, b]; M[g] += n
    return {g: (O[g] / X[g] if X[g] else 0, O[g], M[g]) for g in GEAR}


def show(n, P, late=False):
    r = ratio(P, late); random.seed(1); B = [ratio(random.choices(P, k=len(P)), late) for _ in range(200)]; o = {}
    for g in r: v = sorted(b[g][0] for b in B); o[g] = (r[g][0], v[10], v[189], r[g][1])
    print(f'   {n}: ' + ', '.join(f'{g}. gear x {a:.1f} ({b:.1f} to {c:.1f}, {k} knocks, {r[g][2] / 1500:.0f} min)' for g, (a, b, c, k) in sorted(o.items()))); return o


if __name__ == '__main__':
    with Pool(6) as p: P = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    a = show('all', P); b = show('steady driving only', P, True); Q = [p for p in P if '20.18/' not in p[0]]; c = show('steady, without 20.18', Q, True); none = sum(e[0] is None for p in P for e in p[2])
    say('G1', none < 150, f'knocks with no gear engaged or between gears: {none} of {sum(len(p[2]) for p in P)}'); say('G2', b[5][0] < 1, 'steady driving: ' + ', '.join(f'{g}. x {v[0]:.1f} ({v[1]:.1f} to {v[2]:.1f})' for g, v in sorted(b.items())))
    say('G3', sum(v[3] for v in c.values()) > 60, 'without 20.18: ' + ', '.join(f'{g}. x {v[0]:.1f}' for g, v in sorted(c.items()))); print('   knocks per 10 minutes by rpm, steady (knocks)'); N = collections.Counter(); T = collections.Counter()
    for p in P:
        for (g, s, r, m), n in p[1].items():
            if g and not s and 6 <= m < 9: T[g, r] += n
        for g, s, r, m in p[2]:
            if g and not s and 6 <= m < 9: N[g, r] += 1
    for g in sorted(GEAR): print(f'     {g}. gear, 12 to 18 psi: ' + ', '.join(f'{r * 400} {N[g, r] / (T[g, r] / 15000):.1f} ({N[g, r]})' for r in range(4, 11) if T[g, r] > 1500))
    random.seed(4); z = ratio([(f, collections.Counter({(random.choice(list(GEAR)) if k[0] else None,) + k[1:] + (): n for k, n in t.items()}), [(random.choice(list(GEAR)) if k[0] else None,) + k[1:] for k in e]) for f, t, e in P]); say('G5', all(.5 < v[0] < 1.7 for v in z.values()), 'control, gears at random: ' + ', '.join(f'x {v[0]:.1f}' for v in z.values())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
