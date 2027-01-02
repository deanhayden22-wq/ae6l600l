#!/usr/bin/env python3
"""Plan row 779, item 979: power at the wheels by tune.

  Speed comes from rpm / gear ratio (the logged mph is coarse).  Power = (mass x (1 + turning parts) x gain + air drag + rolling) x speed.  Mass 1600 kg with driver and fuel, turning parts 1.10 / 1.06 / 1.04 in 2nd / 3rd / 4th, drag area 0.80 m2, rolling 0.013: taken from general tables, NOT measured on this car, so the size is rough (10 %), the comparison between tunes is not.
  Full pedal hardly occurs (2 pulls), so all pulls over 20 psi absolute count: gear held, 0.5 s slope of rpm.  Hills are not known: they scatter single pulls (1 % grade = 7 to 10 hp) and do not favour a tune.
  W1  pulls by tune and gear      W2  power for each g/s of air, by gear      W3  the same by tune      W4  by intake air, timing, rpm, pressure      Logs are only read.
"""
import bisect, collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; VX, GY = (struct.unpack('>54f', M.ROMS['20.19c'][a:a + 216]) for a in (887748, 887964)); G = {2: (101.4, 1.10), 3: (82.9, 1.06), 4: (61.75, 1.04)}; key = lambda f: os.path.basename(os.path.dirname(f))


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def force(ms, a, k): return 1600 * k * a + .5 * 1.2 * .8 * ms * ms + 1600 * 9.81 * .013


def log(f):
    R = []; o = []; run = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'MAF(V)', 'MAP', 'IAT', 'Timing', 'wbo2', 'FBKC', 'ATM(psi)')])
        except Exception: pass
    for i in range(8, len(R) - 8):
        x = R[i]; g = next((g for g, (k, _) in G.items() if x[2] > 15 and abs(x[1] / x[2] / k - 1) < .05), None)
        if x[5] < 20 or g is None or x[1] < 2200 or R[i + 7][0] - R[i - 7][0] > .8: run = None; continue
        w = R[i - 7:i + 8]
        if min(y[5] for y in w) < 19: continue
        t = [y[0] for y in w]; n = [y[1] for y in w]; mt, mn = st.fmean(t), st.fmean(n); s = sum((a - mt) * (b - mn) for a, b in zip(t, n)) / sum((a - mt) ** 2 for a in t); r = st.pstdev(b - mn - s * (a - mt) for a, b in zip(t, n))
        if r > 40 or s < 50: continue
        if run is None: run = len(o); o.append([])
        ms = x[1] / G[g][0] * .44704; o[run].append((x[1], g, force(ms, s / G[g][0] * .44704, G[g][1]) * ms / 745.7, air(x[4]), x[5], x[6], x[7], x[8], x[9], x[10]))
    return f, [p for p in o if len(p) > 10]


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    P = [(key(f), p) for f, o in Z for p in o]; rev = lambda d: d.split()[-1]; RV = [r for r in M.ROMS if any(rev(d) == r for d, p in P)]; say('W1', len(P) > 20, f'{len(P)} pulls: ' + ', '.join(f'{r} {dict(sorted(collections.Counter(p[0][1] for d, p in P if rev(d) == r).items()))}' for r in RV))
    hp = lambda p: (md(y[2] / y[3] for y in p), md(y[0] for y in p), md(y[4] for y in p)); U = [(rev(d), p[0][1], *hp(p), md(y[7] for y in p), md(y[6] for y in p), md(y[5] for y in p), md(y[3] for y in p), md(y[2] for y in p)) for d, p in P]
    fit = {g: md(u[2] for u in U if u[1] == g) for g in (2, 3, 4)}; say('W2', all(.8 < v < 2 for v in fit.values()), 'hp for each g/s of air: ' + ', '.join(f'{g}. gear {v:.2f} ({sum(u[1] == g for u in U)} pulls, half of them {sorted(u[2] for u in U if u[1] == g)[sum(u[1] == g for u in U) // 4]:.2f} to {sorted(u[2] for u in U if u[1] == g)[sum(u[1] == g for u in U) * 3 // 4]:.2f})' for g, v in fit.items()))
    T = collections.defaultdict(list); [T[u[0]].append(100 * (u[2] / fit[u[1]] - 1)) for u in U]; r = random.Random(2); b = {k: (md(v), *(lambda z: (z[15], z[284]))(sorted(md(r.choices(v, k=len(v))) for _ in range(300))), len(v)) for k, v in T.items() if len(v) > 7}; say('W3', len(b) > 3, 'work for the same air against all tunes, %: ' + ', '.join(f'{k} {b[k][0]:+.0f} ({b[k][1]:+.0f} to {b[k][2]:+.0f}; {b[k][3]})' for k in RV if k in b))
    def halves(j, n): z = sorted(U, key=lambda u: u[j]); q = len(z) // 3; return n + ' ' + ', '.join(f'{md(u[j] for u in w):.0f}: {md(100 * (u[2] / fit[u[1]] - 1) for u in w):+.0f} %' for w in (z[:q], z[q:2 * q], z[2 * q:]))
    say('W4', len(U) > 60, '; '.join(halves(j, n) for j, n in ((7, 'air F'), (6, 'timing'), (3, 'rpm'), (4, 'psi')))); top = sorted(U, key=lambda u: -u[9])[:5]; print('     strongest pulls: ' + ', '.join(f'{u[0]} {u[1]}. gear {u[9]:.0f} hp at {u[3]:.0f} rpm, {u[4]:.0f} psi, {u[8]:.0f} g/s' for u in top))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
