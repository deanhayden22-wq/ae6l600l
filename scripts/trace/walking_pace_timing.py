#!/usr/bin/env python3
"""Plan row 724, item 924: logged timing with the pedal closed under 12 mph. Base as in item 922 plus the idle-speed term [7F74] of 0x040528
(path C: tables 0x0AE418 / 0x0AE434 on lagged rpm minus rpm, gate [7FA4]: on under 14 km/h, off from 20 km/h).

  T1  gate numbers, lag factor and the path C table in five bins
  L1  15 to 19 km/h, the same speeds with the gate on and off: only with the gate on is the term needed
  L2  under 14 km/h: rows on the rule without and with the term
  L3  the drops of 5 degrees or more under 12 mph: does the term predict a fall of that size?
  L4  which of the two tables: the end values differ, so timing shows the valve flag [647C]
  C1  control: the term with the sign turned round
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M, desc_types as D
from second_read_closed_pedal_timing import K, LOGS, FL, IB, F32, interp
OK = []; TS = (.5, 1, 2)   # lag speed: 1 = the ROM's, 0.0313 (0x0C31F4) every half turn (0x023286 at steps 0, 6, 12, 18); the others are controls
T, T2 = (D.read_table(M.ROMS['20.19e'], a) for a in (0xAE418, 0xAE434)); X = T['axes']['y']     # valve flag [647C] = 1, and not 1
V = [a + .2 * (b - a) for a, b in zip(*T['values'])]; PC = lambda d: interp(d, X, V)     # rows 750 and 1000 rpm, read at the warm idle target 800
PO = lambda d: interp(d, X, T2['values'][1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; out = []; dr = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    F = {t: None for t in TS}; gate = True; shut = None; W = []
    for i, x in enumerate(R):
        q = R[i - 1] if i else x; dt = x[0] - q[0]; kmh = round(x[2] / .62137); gate = None if kmh == 14 and not gate else kmh < 14 or (gate and kmh < 20)     # the log holds whole km/h: at 14 coming down the switch can be on or off (None)
        for t in TS: F[t] = x[1] if F[t] is None or dt > .5 else F[t] + (1 - .9687 ** (t * dt * (x[1] + q[1]) / 60)) * ((x[1] + q[1]) / 2 - F[t])
        W.append((gate, max(FL(x[1]), IB((x[6] - 32) / 1.8)), [F[t] - x[1] for t in TS]))
    for i in range(3, len(R) - 3):
        x, q = R[i], R[i - 1]
        if x[3] > .3 or x[0] - q[0] > .5: shut = None; continue
        shut = x[0] if shut is None else shut
        if x[0] - shut < 1.5 or x[6] < 170: continue
        fit = lambda g: min(g(w) for w in W[i - 2:i + 2]) - 1.2 <= x[4] <= max(g(w) for w in W[i - 2:i + 2]) + 1.2
        out.append((kmh := round(x[2] / .62137), W[i][0], fit(lambda w: w[1]), [fit(lambda w, k=k: w[1] + PC(w[2][k])) for k in range(len(TS))], fit(lambda w: w[1] - PC(w[2][1])), x[4] - W[i][1] if all(abs(w[2][1]) > 90 and w[2][1] * W[i][2][1] > 0 and abs(w[1] - W[i][1]) < .3 for w in W[i - 3:i + 2]) else None, W[i][2][1] > 0))
        if kmh > 1 and W[i][0] is not False and kmh <= 20 and x[1] > 1100 and q[4] - x[4] >= 5 and q[4] >= 15:
            p = [w[1] + (PC(w[2][1]) if w[0] or w[0] is None and j > 2 else 0) for j, w in enumerate(W[i - 3:i + 3])]; sw = any(not w[0] for w in W[i - 3:i + 1]); dr.append((f[len(LOGS):], x[0], q[4] - x[4], max(p[j] - p[k] for j in range(6) for k in range(j, 6)), x[1], x[4], max(FL(y[1]) for y in R[i - 2:i + 2]) - min(FL(y[1]) for y in R[i - 2:i + 2]), sw))
    return out, dr


if __name__ == '__main__':
    B = [M.ROMS[n] for n in ('stock', '20.11', '20.19c', '20.19e', '20.19g')]
    say('T1', all(F32(r, 0xD2B2C) == 14 and F32(r, 0xD2B30) == 20 and F32(r, 0xD2B28) == 2300 and abs(F32(r, 0xC31F4) - .0313) < 1e-6 and D.read_table(r, 0xAE418) == T and D.read_table(r, 0xAE434) == T2 for r in B), f'in all five bins: on under 14 km/h, off from 20 km/h, up to 2300 rpm; degrees {[round(v, 1) for v in V]} at lagged rpm minus rpm {[int(v) for v in X]}')
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')), 1)
    A = [y for z in Z for y in z[0]]; d = [y for z in Z for y in z[1]]; sh = lambda q, g: sum(map(g, q)) / max(1, len(q)); best = lambda y: y[3][1]
    for lo, hi, g in ((0, 1, True), (1, 8, True), (8, 14, True), (15, 20, True), (15, 20, False), (20, 30, False)):
        q = [y for y in A if lo <= y[0] < hi and y[1] == g]; print(f'   {lo} to {hi} km/h, gate {"on" if g else "off"}: {len(q)} rows; base alone {sh(q, lambda y: y[2]):.1%}; with the term ' + ', '.join(f'{sh(q, lambda y: y[3][k]):.0%} at {t} x lag speed' for k, t in enumerate(TS)))
    on, off = [y for y in A if 15 <= y[0] < 20 and y[1]], [y for y in A if 15 <= y[0] < 20 and y[1] is False]
    say('L1', sh(off, lambda y: y[2]) > .9 and sh(on, lambda y: y[2]) < .6 and sh(on, best) > .8, f'15 to 19 km/h: gate off {sh(off, lambda y: y[2]):.1%} on the base alone; gate on {sh(on, lambda y: y[2]):.1%} on the base alone, {sh(on, best):.1%} with the term')
    w = [y for y in A if 1 <= y[0] <= 14 and y[1]]; say('L2', sh(w, best) > .8, f'{len(w)} rows moving at up to 14 km/h: {sh(w, lambda y: y[2]):.1%} without the term, {sh(w, best):.1%} with it')
    g = [x for x in d if x[3] >= x[2] - 2]; cut = [x for x in d if x not in g and x[2] > 20]; say('L3', len(g) + len(cut) > .7 * len(d), f'{len(d)} drops of {st.median(x[2] for x in d):.1f} degrees at {st.median(x[4] for x in d):.0f} rpm: base plus term falls by as much (within 2) in {len(g)}; {sum(x[7] for x in g)} of these are the moment the car falls under 14 km/h and the term switches on; {len(cut)} more are the 25-degree pull when fuel returns (item 922)')
    for x in d:
        if x not in g + cut: print(f'     not explained: {x[0]} {x[1]:.1f} s, {x[4]:.0f} rpm, falls {x[2]:.1f}, predicted {x[3]:.1f}')
    say('C1', sh(w, lambda y: y[4]) < sh(w, lambda y: y[2]), f'term with the sign turned round: {sh(w, lambda y: y[4]):.1%}')
    for up in (True, False):
        q = [y[5] for y in w if y[5] is not None and y[6] == up]; e = X[-1] if up else X[0]; print(f'   rpm well {"under" if up else "over"} its lag, {len(q)} rows: timing minus base, middle {st.median(q):+.2f}; valve-shut table {PC(e):+.2f}, the other {PO(e):+.2f}')
        say('L4' + 'ab'[not up], abs(st.median(q) - PC(e)) < abs(st.median(q) - PO(e)), 'the valve-shut table is the nearer one')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
