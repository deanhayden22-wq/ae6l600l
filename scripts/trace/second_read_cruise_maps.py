#!/usr/bin/env python3
"""Plan row 714, item 914: second reading of when the Cruise maps are used, and whether the switch can be seen in the logs at all.

  T1  the constants of the rule in every bin against the ones the replay uses (items 151, 219)
  T2  Cruise against Non-Cruise map of timing, knock advance, cam and plate, 1000 to 3600 rpm
  L1  share of the time and length of a stay, all 20.18 and 20.19 logs       L2  what ends a stay
  L3  the switch with rpm and torque steady: does the air per turn at the same manifold pressure change? (the same flag drives the tumble valves, item 222)
Logs are only read.
"""
import csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H), os.path.join(os.path.dirname(H), 'analysis')]
import emu_editor_limits as M
from cruise_gate_replay import CLEAR, RPM, SET, lut
from second_read_injector_pulse import TAB as _T, grid
from second_read_duty import one
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
KEYS = ('time', 'RPM', 'MPH', 'MAF', 'RQTQ', 'MAP', 'Throttle', 'ECT', 'Timing', 'avcs'); SPEED = ((0, 20), (20, 35), (35, 50), (50, 60), (60, 70), (70, 80), (80, 200))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    tq = maf = cr = 0; dw = 0.; lock = 99.; R = []; last = None; share = [[0., 0.] for _ in SPEED]; stay = []; began = None; why = {'torque': 0, 'air': 0}
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if R and v == R[-1][0]: continue
        dt = v[0] - last if last is not None else 0; last = v[0]
        if not 0 <= dt < 1: tq = maf = cr = 0; dw = 0.; lock = 99.; dt = 0; began = None
        tq = 1 if v[4] < lut(SET, v[1]) else 0 if v[4] >= lut(CLEAR, v[1]) else tq; maf = 1 if v[3] < 45 else 0 if v[3] >= 50 else maf
        dw = dw + dt if tq and maf else 0.; new = int(dw >= 2 and (cr or lock >= 3)); lock = 0. if cr and not new else lock + dt
        if new and not cr: began = v[0]
        if cr and not new: why['torque' if not tq else 'air'] += 1; stay += [v[0] - began] if began is not None else []
        cr = new; R.append((v, cr)); k = next(i for i, (a, b) in enumerate(SPEED) if a <= v[2] < b); share[k][0] += dt; share[k][1] += dt * cr
    ev = []
    for i in range(30, len(R) - 90):                                               # 1 s before, and 1 s from 1.5 s after
        v, c = R[i]
        if v[7] < 165 or (c == R[i - 1][1] and i % 97): continue
        A, B, W = [x for x, _ in R[i - 25:i]], [x for x, _ in R[i + 37:i + 62]], [x for x, _ in R[i - 25:i + 62]]
        if W[-1][0] - W[0][0] > 4.5 or len({k for _, k in R[i + 1:i + 62]}) != 1 or max(x[1] for x in W) > 1.06 * min(x[1] for x in W) or min(x[4] for x in W) < 25: continue
        g = lambda Q, k: st.median(k(x) for x in Q)
        if abs(g(B, lambda x: x[4]) - g(A, lambda x: x[4])) < 8 and abs(g(B, lambda x: x[5]) - g(A, lambda x: x[5])) < .4:
            air = lambda x: x[3] / (x[1] * x[5]); ev.append((c - R[i - 1][1], g(B, air) / g(A, air) - 1, g(B, lambda x: x[8]) - g(A, lambda x: x[8]), g(B, lambda x: x[9]) - g(A, lambda x: x[9])))
    return share, stay, why, ev


if __name__ == '__main__':
    bad = [(n, a, x) for n, r in M.ROMS.items() for a, y in ((0xAF630, SET), (0xAF644, CLEAR)) for x in RPM for t in [one(r, a)] if abs(t(x) - y[RPM.index(x)]) > .01]
    f = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]; h = lambda r, a: struct.unpack('>H', r[a:a + 2])[0]
    say('T1', not bad and all((f(r, 0xD9B34), f(r, 0xD9B38), h(r, 0xD9AD8), h(r, 0xD9ADA)) == (45, 50, 250, 375) for r in M.ROMS.values()), f'torque lines, 45 and 50 g/s, 250 and 375 passes of 8 ms are the same in {len(M.ROMS)} bins {bad[:2]}')
    PAIR = {'timing': (0xAE31C, 0xAE338), 'knock advance': (0xAE680, 0xAE69C), 'cam': (0xAF8D8, 0xAF8F4), 'plate': (0xAF22C, 0xAF248)}; D = {}
    for n in ('stock', '20.18', '20.19c', '20.19e'):
        r = M.ROMS[n]; D[n] = {k: max(abs(grid(r, b)(l / 10, q) - grid(r, a)(l / 10, q)) for q in range(1000, 3601, 100) for l in range(2, 14)) for k, (a, b) in PAIR.items()}
        print(f'   {n}: largest difference of the pair, 1000 to 3600 rpm: ' + ', '.join(f'{k} {v:.2f}' for k, v in D[n].items()))
    say('T2', all(v < .36 for n in D if n != 'stock' for v in D[n].values()) and D['stock']['timing'] > 10, 'the pairs are equal in the tune (20.18: knock advance up to 0.35 degrees apart), not in stock')
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1)
    T = [[sum(z[0][i][j] for z in Z) for j in (0, 1)] for i in range(len(SPEED))]; stay = [x for z in Z for x in z[1]]; w = {k: sum(z[2][k] for z in Z) for k in ('torque', 'air')}
    say('L1', T[-1][1] / T[-1][0] < .01 and T[0][1] / T[0][0] > .7, f'{sum(t[0] for t in T) / 3600:.1f} h, share in Cruise by mph: ' + ', '.join(f'{a} to {b}: {t[1] / t[0]:.1%}' for (a, b), t in zip(SPEED, T)) + f'; middle stay {st.median(stay):.1f} s')
    say('L2', w['torque'] > 20 * w['air'], f'{w["torque"]} stays end by torque, {w["air"]} by airflow')
    E = [x for z in Z for x in z[3]]; G = {k: [x for x in E if x[0] == s] for k, s in (('into Cruise', 1), ('out of Cruise', -1), ('no switch', 0))}; err = {}
    for k, q in G.items():
        a = [x[1] for x in q]; err[k] = st.stdev(a) / len(a) ** .5; print(f'   {k}: {len(q)} steady cases; air per turn at the same pressure {100 * st.mean(a):+.2f} % (give or take {200 * err[k]:.2f}), timing {st.median(x[2] for x in q):+.1f}, cam {st.median(x[3] for x in q):+.1f}')
    say('L3', all(abs(st.mean(x[1] for x in G[k]) - st.mean(x[1] for x in G['no switch'])) < 2.5 * err[k] for k in ('into Cruise', 'out of Cruise')), 'no change of the air at the switch that stands out from rows without a switch')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
