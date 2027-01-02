#!/usr/bin/env python3
"""Plan row 725, item 925: mixture of a cold engine standing at idle, by seconds since the start, against what the ECU asks for.

  aim in closed loop = 14.7 + "CL Fueling Target Compensation A (Load)" + "CL Fueling Target Compensation Imm. Cruise (ECT)"   (0x033658 / 0x033460: [77BC])
  aim in open loop   = logged FFB
  L1  closed loop, coolant 40 to 110 F: front sensor against the closed-loop aim, and against FFB
  L2  the first seconds after the start (open loop, sensor awake): how much richer than FFB
  L3  is that extra fuel in the pulse?  logged pulse less dead time against the formula of item 902
  C1  the outside wideband in the first seconds, cold against warm starts
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
from second_read_injector_pulse import grid, interp, fl
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'AFR', 'wbo2', 'FFB', 'AFC', 'AFL', 'IPW', 'MAF', 'MAP', 'CL/OL')
R9 = M.ROMS['20.19e']; COMP = grid(R9, 0xAB004)
_d = defs.load().tables; _d = _d.values() if isinstance(_d, dict) else _d; TB = {t.name: t for t in _d if t.name.startswith('CL Fueling Target')}


def two(n):
    t = TB[n]; x, y, v = t.axes[0].read(R9), t.axes[1].read(R9), t.read(R9); return lambda a, b: interp(b, y, [interp(a, x, r) for r in v])


A, C = two('CL Fueling Target Compensation A (Load)'), two('CL Fueling Target Compensation Imm. Cruise (ECT)')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; out = []; s0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for p, x in zip(R, R[1:]):
        if p[1] < 300 and x[1] >= 400: s0 = x[0], x[2]
        if x[1] < 300 or x[0] - p[0] > 2: s0 = None
        if s0 is None or x[3] >= 1 or x[4] > .3 or x[10] <= 0 or x[11] <= 0: continue
        load = 60 * x[11] / x[1] * COMP(x[12] / .01933677, x[1]); base = load * fl(R9, 0xCBE0C) / 1000 * 14.7 / x[7] * (1 + (x[8] + x[9]) / 100)
        out.append((x[0] - s0[0], s0[1], x[2], x[5], x[6], x[7], x[8], x[9], x[10], base, 14.7 + A(load, x[1]) + C(x[2], load), load, x[13], (f[len(LOGS):], s0[0])))
    return out


if __name__ == '__main__':
    with Pool(8) as p: Z = [y for z in p.map(log, sorted(glob.glob(LOGS + '*20.19*/log*.csv')), 1) for y in z]
    md2 = lambda g, h: md(h(y) for y in g); cl = [y for y in Z if y[0] >= 40 and y[12] == 8 and y[1] < 120]; G = []
    print('   closed loop, 40 s or more after the start: coolant, rows, front sensor, its aim, FFB, outside wideband, AFC')
    for a in range(40, 170, 15):
        g = [y for y in cl if a <= y[2] < a + 15]
        if len(g) > 300: G.append([md2(g, lambda y, k=k: y[k]) for k in (3, 10, 5, 4, 6)]); print(f'     {a:3} to {a + 15} F {len(g):6}  ' + '  '.join(f'{v:6.2f}' for v in G[-1]))
    say('L1', all(abs(g[0] - g[1]) < .2 for g in G) and max(g[0] - g[2] for g in G) > .6, f'the front sensor is within {max(abs(g[0] - g[1]) for g in G):.2f} of the closed-loop aim in every band, and up to {max(g[0] - g[2] for g in G):.2f} leaner than FFB')
    E = lambda y: y[4] * (1 + (y[6] + y[7]) / 100); st_ = [y for y in Z if 24.5 <= y[0] < 30 and y[12] == 8 and y[4] < 18]; by = {}
    for y in st_: by.setdefault(y[-1], []).append(y)
    D = sorted((md2(g, lambda y: y[1]), md2(g, E) / md2(g, lambda y: y[5]) - 1, md2(g, lambda y: y[6])) for g in by.values() if len(g) > 30); cold = [x for x in D if x[0] < 120]
    say('L2', md(x[1] for x in cold) < -.05, f'24 to 30 s after {len(cold)} cold starts AFC is {md(x[2] for x in cold):.0f} %; with it taken out the wideband would read {-md(x[1] for x in cold):.0%} richer than FFB (middle; {sum(x[1] < 0 for x in cold)} of {len(cold)} richer)')
    late = [y for y in Z if y[12] != 8 and y[0] > 26 and y[3] > 14.6 and y[1] < 60 and 24.5 < y[0] < 50]; print(f'   front sensor still asleep after 25 s in {len({y[-1] for y in late})} starts; outside wideband against FFB there: ' + ', '.join(f'{a} s {md(y[4] - y[5] for y in late if a <= y[0] < a + 6):+.1f}' for a in (26, 32, 38, 44)))
    q = [md(y[8] - y[9] for y in Z if y[1] < 120 and a <= y[0] < b) for a, b in ((8, 13), (13, 20), (22, 30), (40, 60), (90, 200))]
    say('L3', all(.6 < v < 1.1 for v in q), 'pulse less formula at 8-13, 13-20, 22-30, 40-60, 90-200 s: ' + ', '.join(f'{v:.2f}' for v in q) + ' ms: the dead time and nothing more, so the extra fuel is not in the sum the ECU does')
    w = {}
    for y in Z: w.setdefault(y[-1], []).append(y)
    e = [(g[0][1], max((y[0] for y in g if y[4] > 20), default=0)) for g in w.values() if g[-1][0] > 26 and any(20 < y[4] and y[0] > 15 for y in g)]; h, c_ = [x[1] for x in e if x[0] > 140], [x[1] for x in e if x[0] < 80]
    say('C1', abs(md(h) - md(c_)) < 2, f'the outside wideband reads over 20 until {md(c_):.0f} s after {len(c_)} cold and {md(h):.0f} s after {len(h)} warm starts: its own warm-up, not air from the pump')
    print('   cols: s since start, rows; coolant; front sensor; wbo2; FFB; closed-loop aim; AFC; pulse; formula')
    T = (0, 4, 8, 10, 13, 16, 19, 22, 26, 30, 40, 60, 90, 130, 200, 400)
    for lo, hi in ((0, 60), (60, 80), (80, 120)):
        q = [y for y in Z if lo <= y[1] < hi]; print(f'   coolant at the start {lo} to {hi} F, {len({y[-1] for y in q})} starts')
        for a, b in zip(T, T[1:]):
            g = [y for y in q if a <= y[0] < b]
            if len(g) > 40: print(f'     {a:3}-{b:3} {len(g):6} ' + ' '.join(f'{md(y[k] for y in g):6.2f}' for k in (2, 3, 4, 5, 10, 6, 8, 9, 11, 12)))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
