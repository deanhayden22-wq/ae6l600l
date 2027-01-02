#!/usr/bin/env python3
"""Plan row 729, item 929: what plate opening does each rpm need for the boost it asks, and which cells hold it back at a quarter pedal?

  rows = plate held within 5 points for 1.4 s, pedal over 5 %, 20.19 to 20.19g logs.  Boost = MAP less outside pressure, as the logged target.
  T1  the maps in 20.19e: pedal -> torque -> plate and torque -> target, against the logged torque, target and plate (so the chain is the right one)
  L1  boost by plate opening and rpm      L2  by pedal: asked, got, and the plate that would be needed      L3  the torque at which the target leaves what the plate can give
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; R9 = M.ROMS['20.19e']; md = st.median
K = ('time', 'RPM', 'MAP', 'ATM(psi)', 'Trgt_Boost', 'Accelerator', 'wgdc', 'Throttle', 'RQTQ')
_d = defs.load().tables; TB = {t.name: t for t in (_d.values() if isinstance(_d, dict) else _d) if getattr(t, 'address', None)}


def ip(x, X, Y):
    if x <= X[0]: return Y[0]
    for a, b, c, d in zip(X, X[1:], Y, Y[1:]):
        if x <= b: return c + (d - c) * (x - a) / (b - a)
    return Y[-1]


def two(n, r=R9): t = TB[n]; x, y, v = t.axes[0].read(r), t.axes[1].read(r), t.read(r); return lambda a, b: ip(b, y, [ip(a, x, q) for q in v])
def one(n, r=R9): t = TB[n]; x, v = t.axes[0].read(r), t.read(r); return lambda a: ip(a, x, v)


TQ, BT = two('Requested Torque (Accelerator Pedal) SI-DRIVE Sport'), two('Target Boost_'); BS, PL = one('Requested Torque Base (RPM)'), two('Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(40, len(R), 5):
        v = R[i]; W = R[i - 35:i + 1]; p = [x[7] for x in W]
        if v[0] - W[0][0] > 1.8 or v[5] < 5 or max(p) - min(p) > 5: continue
        o.append((v[1], v[7], v[2] - v[3], v[4], v[6], v[8], v[5]))
    return o


if __name__ == '__main__':
    with Pool(8) as p: Z = {k: [x for z in p.map(log, sorted(glob.glob(LOGS + g)), 1) for x in z] for k, g in (('all', '*20.19*/log*.csv'), ('e', '*20.19[ef]*/log*.csv'))}
    O = Z['all']; e = [x for x in Z['e'] if 2000 < x[0] < 4400 and x[6] > 15]; a = [x[5] - TQ(x[6], x[0]) for x in e]; b = [x[1] - PL(x[5] / BS(x[0]), x[0]) for x in e]; c = [x[3] - BT(x[5], x[0]) for x in e]
    say('T1', abs(md(a)) < 5 and abs(md(c)) < 1, f'{len(e)} rows of 20.19e and f over 15 % pedal: torque off the pedal map by {md(a):+.1f}, plate off the plate map by {md(b):+.1f} points, target off its map by {md(c):+.1f} psi (middle)')
    P = (12, 17, 22, 27, 32, 37, 42, 50, 65); print('   boost got, middle (one in ten higher than), by plate opening:'); F = {}
    for r in range(2000, 4800, 400):
        F[r] = {}
        for q_ in P:
            w = 2.5 if q_ < 45 else 7.5; q = [x[2] for x in O if r - 200 <= x[0] < r + 200 and abs(x[1] - q_) < w]
            if len(q) >= 15: F[r][q_] = (md(q), sorted(q)[len(q) * 9 // 10], len(q))
        print(f'     {r} rpm: ' + ', '.join(f'{k} {v[0]:+.1f} ({v[1]:+.1f})' for k, v in F[r].items()))
    up = [[v[0] for v in F[r].values() if v[2] >= 60] for r in F]; say('L1', all(v == sorted(v) for v in up), 'boost rises with every step of plate that has 60 rows or more')
    off = [x[1] - PL(x[5] / BS(x[0]), x[0]) for x in e]; of = md(off); w = sum(abs(v - of) < 3 for v in off) / len(off); say('T2', w > .7, f'the plate stands {of:.1f} points over its map, within 3 in {w:.0%}: the share of the idle air and the stop (item 910); added below')
    print('   by pedal, logged: rows; torque, target, plate, boost; plate that gives the target in the middle'); G = {}
    for r in (2400, 2800, 3200, 3600, 4000):
        for a_, b_ in ((14, 18), (18, 22), (22, 26), (26, 32), (32, 42)):
            q = [x for x in O if r - 200 <= x[0] < r + 200 and a_ <= x[6] < b_]
            if len(q) < 30: continue
            m = [md(x[j] for x in q) for j in (5, 3, 1, 2)]; k = [x for x in F[r] if F[r][x][2] >= 15]; need = next((x for x in k if F[r][x][0] >= m[1]), None); G[r, a_] = m[1] - m[3]
            print(f'     {r} rpm, {a_} to {b_} %: {len(q):5}; {m[0]:.0f}, {m[1]:+5.1f}, {m[2]:.0f}, {m[3]:+5.1f}; {need if need else "over " + str(k[-1])}')
    gap = [G[r, 22] for r in (2400, 2800, 3200, 3600, 4000)]; say('L2', min(gap[1:]) > 3, 'at 22 to 26 % pedal the target stands over the boost by ' + ' / '.join(f'{x:.0f}' for x in gap) + ' psi at 2400, 2800, 3200, 3600, 4000 rpm')
    L = {}
    for r in (2400, 2800, 3200, 3600, 4000):
        k = list(F[r]); v = [F[r][x][1] for x in k]; pl = lambda t: PL(t / BS(r), r) + of; L[r] = next((t for t in range(120, 360, 5) if k[0] <= pl(t) and BT(t, r) > ip(pl(t), k, v) + 3), None)
        print(f'     {r} rpm: target over the best tenth by 3 psi or more from torque {L[r]}; at 170, 200, 240, 280 target ' + ', '.join(f'{BT(t, r):.0f}' for t in (170, 200, 240, 280)) + ' against best tenth ' + ', '.join(f'{ip(pl(t), k, v):+.0f}' for t in (170, 200, 240, 280)))
    say('L3', all(L.values()), 'the target map leaves the plate behind from torque ' + ' / '.join(str(t) for t in L.values()))
    d = [x[4] for x in O if 2600 < x[0] < 3800 and x[3] - x[2] > 4]; say('L4', md(d) > 65, f'then the wastegate duty stands at {md(d):.0f} (middle of {len(d)} rows over 4 psi short, 2600 to 3800 rpm)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
