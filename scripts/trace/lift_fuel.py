#!/usr/bin/env python3
"""Plan row 769, item 969: how much fuel do lifts burn before the cut starts, and what would an earlier cut save?

  Fuel flow = k x (injector time - 0.81 ms) x rpm, with k from steady cruise of all logs (airflow through one curve / wideband, the same way as item 943).  A lift = pedal closed for over 0.15 s, over 12 mph.
  U1  k and its spread, and the fuel sum against airflow / wideband over steady driving      U2  fuel of all driving      U3  fuel in lifts before the injectors stop      U4  fuel in lifts that never cut      U5  fuel with the pedal closed after the cut has ended (under 1800 rpm, rolling)
  U6  what an earlier cut saves: the wait cut to a half and to nothing, in % of all fuel      Logs are only read.
"""
import bisect, collections, csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; VX, GY = (struct.unpack('>54f', M.ROMS['20.19c'][a:a + 216]) for a in (887748, 887964)); DEAD = .81


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; K = []; U = collections.Counter(); W = []; down = None; cut = False
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'IPW', 'MAF(V)', 'wbo2')])
        except Exception: pass
    for i in range(30, len(R) - 8):
        x = R[i]; dt = R[i + 1][0] - x[0]
        if not 0 < dt < .3: continue
        q = max(x[4] - DEAD, 0) * x[1] * dt; U['all'] += q; U['miles'] += x[2] * dt / 3600; U['h'] += dt / 3600; w = R[i - 25:i + 1]
        if i % 10 == 0 and x[2] > 25 and min(y[4] for y in w) > 1.2 and max(y[4] for y in w) < 1.06 * min(y[4] for y in w) and 9.5 < R[i + 5][6] < 17: K.append((air(x[5]) / R[i + 5][6] / ((x[4] - DEAD) * x[1]), x[4]))
        if x[3] < .5 and x[2] > 12:
            if down is None: down = i; cut = False; U['lifts'] += 1; part = 0
            if x[4] == 0: 
                if not cut: W.append((x[0] - R[down][0], R[down][1], part)); U['before the cut'] += part; part = 0
                cut = True
            elif cut: U['after the cut, pedal still closed'] += q
            else: part += q
        else:
            if down is not None and not cut: U['lifts without a cut'] += part; U['n without'] += 1
            down = None
            if x[3] < .5: U['standing or under 12 mph, pedal closed'] += q
    return K, U, W


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    K = [k for z in Z for k in z[0]]; k = md(a for a, _ in K); lo, hi = (md(a for a, t in K if x <= t < y) / k for x, y in ((1.5, 3), (4, 8))); say('U1', abs(lo - hi) < .1, f'k {k * 1e6:.0f} g/s per million ms x rpm, {len(K)} rows; injector time 1.5 to 3 ms {lo:.2f}, 4 to 8 ms {hi:.2f} of it')
    U = sum((z[1] for z in Z), collections.Counter()); W = [w for z in Z for w in z[2]]; g = lambda n: k * U[n]; gal = lambda x: x / 2820; T = g('all'); say('U2', 15 < U['miles'] / gal(T) < 35, f'{U["h"]:.0f} hours, {U["miles"]:.0f} miles, {gal(T):.1f} gallons, {U["miles"] / gal(T):.1f} miles per gallon')
    w = sorted(x[0] for x in W); say('U3', len(W) > 5000, f'{len(W)} lifts with a cut: wait {md(w):.2f} s in the middle ({w[len(w) // 10]:.2f} to {w[len(w) * 9 // 10]:.2f}), {g("before the cut") / len(W):.3f} g each, {g("before the cut") / T:.2%} of all fuel'); say('U4', g('lifts without a cut') < .03 * T, f'{U["n without"]} lifts without a cut: {g("lifts without a cut") / T:.2%}'); say('U5', g('standing or under 12 mph, pedal closed') > g('before the cut'), f'pedal closed after a cut {g("after the cut, pedal still closed") / T:.2%}; under 12 mph with the pedal closed {g("standing or under 12 mph, pedal closed") / T:.2%}')
    b = g('before the cut') / T; say('U6', b < .05, f'half the wait saves {b / 2:.2%}, no wait at all {b:.2%}: {U["miles"] / gal(T):.2f} to {U["miles"] / gal(T * (1 - b)):.2f} miles per gallon'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
