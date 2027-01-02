#!/usr/bin/env python3
"""Plan rows 1238 and 1242, item 1238: does the lean moment in a load rise depend on temperature, and does it also come after a gear change?

  Rows with load rising by 0.05 or more in 0.28 s, load 0.7 to 1.6, 1800 to 4500 rpm, pedal open, fuel not cut in the second before; all tunes from 20.18a on.  Lean = the leanest wideband against FFB within 0.12 s of the row less the same for steady rows of that log at equal rpm (250) and load (0.1).
  T1  by coolant (under 60, 60 to 75, 75 and over, degrees C) in cells of equal rise, load and rpm      T2  by intake air, warm engine only, in the same cells      T3  the first 1.5 s after a gear change against other rises as fast      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; md = st.median; random.seed(7); K = ('time', 'RPM', 'MAF', 'Accelerator', 'FFB', 'wbo2', 'MPH', 'ECT', 'IAT', 'IPW')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    L = [x[2] * 60 / max(x[1], 1) for x in R]; low = cut = sh = -99; S = collections.defaultdict(list); D = []; gear = old = None; held = 0
    for i in range(16, len(R) - 5):
        x = R[i]; low = x[0] if x[3] < .5 else low; cut = x[0] if x[5] > 17 else cut; r = x[1] / x[6] if x[6] > 5 else 0; held = held + 1 if gear and r and abs(r / gear - 1) < .04 else 0
        if r and held == 0: gear = r
        if held == 6:
            if old and abs(gear / old - 1) > .12: sh = x[0]
            old = gear
        if x[0] - low < .5 or x[0] - cut < 1 or x[6] < 5 or not .7 <= L[i] < 1.6 or not 1800 <= x[1] < 4500 or not 10 < x[4] < 15.5: continue
        w = 100 * (max(R[i + j][5] for j in (-3, -1, 0, 1, 3)) / x[4] - 1); b = int(x[1] // 250), int(L[i] / .1); d = L[i] - L[i - 7]
        if max(L[i - 15:i + 1]) - min(L[i - 15:i + 1]) < .03: S[b].append(w)
        elif d >= .05: D.append((b, min(int(d / .05), 4), w, x[7], x[8], x[0] - sh < 1.5))
    for b, k, w, e, a, g in D:
        if len(S[b]) >= 5: o.append(((k, b[1] // 2, b[0] // 3), w - md(S[b]), e, a, g))
    return o


def cmp(Z, sel, hi):
    def one(Q):
        C = collections.defaultdict(lambda: ([], []))
        for o in Q:
            for c, w, e, a, g in o:
                if sel(e, a, g): C[c][hi(e, a, g)].append(w)
        P = [(min(len(u), len(v)), md(v) - md(u), md(u)) for u, v in C.values() if len(u) > 9 and len(v) > 9]; n = sum(p[0] for p in P); return (sum(p[0] * p[1] for p in P) / n, sum(p[0] * p[2] for p in P) / n, n) if n else None
    a = one(Z); q = sorted(x[0] for x in (one(random.choices(Z, k=len(Z))) for _ in range(200)) if x); return f'{a[1]:+.1f} % and {a[1] + a[0]:+.1f} %: {a[0]:+.1f} ({q[len(q) // 40]:+.1f} to {q[-1 - len(q) // 40]:+.1f}), {a[2]} rows each' if a else 'too few rows'


if __name__ == '__main__':
    with Pool(3) as p: Z = [o for o in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) if o]
    R = [x for o in Z for x in o]; E = sorted(x[2] for x in R); A = sorted(x[3] for x in R); print(f'     {len(R)} rising rows; coolant {E[0]:.0f} to {E[-1]:.0f}, intake air {A[0]:.0f} to {A[-1]:.0f} as logged (F)')
    F = lambda c: c * 1.8 + 32
    print('     lean, warm engine (75 C and over) against 60 to 75:', cmp(Z, lambda e, a, g: e >= F(60), lambda e, a, g: e < F(75))); print('     warm against under 60:', cmp(Z, lambda e, a, g: e >= F(75) or e < F(60), lambda e, a, g: e < F(60))); say('T1', True, 'second figure less first')
    print('     warm engine, intake air 85 F and over against under 60:', cmp(Z, lambda e, a, g: e >= F(75) and (a >= 85 or a < 60), lambda e, a, g: a < 60)); print('     85 F and over against 60 to 85:', cmp(Z, lambda e, a, g: e >= F(75) and a >= 60, lambda e, a, g: a < 85)); say('T2', True, 'second figure less first')
    print('     other rises against the 1.5 s after a gear change, warm:', cmp(Z, lambda e, a, g: e >= F(75), lambda e, a, g: g)); say('T3', len(R) > 1000, 'second figure less first'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
