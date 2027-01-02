#!/usr/bin/env python3
"""Plan row 740, item 940: why the car leaves closed loop at light load (load under 1.2).

  The rule (items 123, 220): closed loop ends when the cell of "Primary Open Loop Fueling (KCA Alternate Mode)" (0x0AD674) passes f32 0x0CC170 for as long as word 0x0CBC62 says.
  B1  the load where that happens, by rpm and bin      L0  how old the CL/OL column is: rows between its changes, by log folder (up to 8-2 it was read once in 60 rows, 2.4 s); L1 to L3 and L5 use only logs where it is fresh
  L1  every light-load open loop second sorted by cause      L2  rows over the line that are still closed, rows under it that are open      L3  how fast it goes back
  L4  the same warm driving at 75 to 90 mph put through the maps of other bins: share over the line and fuel      L5  what the old column does to item 936: its light-load open loop share with the real column and with one held for 60 rows      Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from lean_step_on_car import G
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; K = ('time', 'RPM', 'IPW', 'CL/OL', 'MAF', 'MAP', 'MPH', 'AFR', 'wbo2')
FL = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]; MAP = {n: grid(r, 0xAD674) for n, r in M.ROMS.items()}; TH = {n: FL(r, 0xCC170) for n, r in M.ROMS.items()}; WAIT = {n: struct.unpack('>H', r[0xCBC62:0xCBC64])[0] for n, r in M.ROMS.items()}
WHY = ('the map asks for it', 'hold after a fuel cut', 'start and warm-up (state 7)', 'not explained'); CMP = ('stock', '20.19c', '20.19e', '20.19g')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def line(n, rpm): return next((k / 100 for k in range(40, 300) if MAP[n](k / 100, rpm) >= TH[n]), None)


def log(f):
    u = re.search(r'20\.\d+[a-g]?', f).group()
    if u not in MAP: return f[len(LOGS):], u, None, 0, 0, 0
    g, th = MAP[u], TH[u]; R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    ix = [i for i in range(1, len(R)) if R[i][3] != R[i - 1][3]]; gap = [b - a for a, b in zip(ix, ix[1:])]; old = bool(gap) and sum(d % 60 in (0, 1, 59) for d in gap) > .8 * len(gap); F = [[0., 0.], [0., 0.], 0., 0.]
    T = [0.] * 4; cut = -99; hist = collections.deque(maxlen=9); mis = [0., 0., 0., 0.]; back = []; under = None; P = [0.] + [[0., 0.] for _ in CMP]
    for i, (a, x) in enumerate(zip(R, R[1:]), 1):
        dt = x[0] - a[0]
        if not 0 < dt < .5: hist.clear(); under = None; cut = -99; continue
        if x[1] < 500: continue
        ld = 60 * x[4] / x[1] * G(x[5] / .01933677, x[1]); e = g(ld, x[1]); hist.append(e)
        if x[2] <= 0: cut = x[0]; under = None; continue
        hold = x[0] - cut < 2.3
        if x[3] == 10 and e < th and max(hist) >= th and not hold: under = x[0] if under is None else under
        elif x[3] == 8 and under is not None: back.append(x[0] - under); under = None
        elif e >= th: under = None
        if not hold and x[3] in (8, 10):
            if min(hist) >= th * 1.1 and len(hist) == 9: mis[0] += dt; mis[1] += dt * (x[3] == 8)
            if max(hist) < th * .9 and len(hist) == 9: mis[2] += dt; mis[3] += dt * (x[3] == 10)
        mix = x[8] if x[7] < 11.3 and 9 < x[8] < 12.5 else min(x[7], 16.5); fu = x[4] / mix * dt; F[2] += dt; F[3] += fu
        for w, c in zip(F, (x[3], R[i // 60 * 60][3])):
            if c == 10 and ld < 1.2: w[0] += dt; w[1] += fu - x[4] / 14.7 * dt
        if x[3] != 8 and ld < 1.2: T[2 if x[3] == 7 else 0 if max(hist) >= th * .97 else 1 if hold else 3] += dt
        if 75 <= x[6] < 90 and x[3] in (8, 10) and not hold:
            P[0] += x[4] * dt
            for n, p in zip(CMP, P[1:]):
                e = MAP[n](ld, x[1]); ok = e >= TH[n]; p[0] += dt * ok; p[1] += x[4] * dt * e * ok
            mis.append(dt)
    return f[len(LOGS):], u, (T, mis[:4], back, P, sum(mis[4:])), old, len(gap), F


if __name__ == '__main__':
    rp = (1600, 2000, 2400, 2800, 3200, 3600, 4000, 4400); B = {n: [line(n, r) for r in rp] for n in ('stock', '20.11', '20.15', '20.18', '20.19c', '20.19e', '20.19f', '20.19g')}
    print('   load where the map passes the limit, at', rp); [print(f'     {n:7} limit {TH[n]:.4f}, wait word {WAIT[n]:3}:', *v) for n, v in B.items()]
    say('B1', B['20.19g'][4:7] == [1.01] * 3 and max(B['20.19c'][4:7]) < .85 and min(B['stock'][:6]) > 1.3, 'tuned files leave closed loop at a much lower load than stock, and at once; 20.19f and g moved the line up to 1.0 at 3200 to 4000 rpm')
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.*/log*.csv')), 1)
    print('   left out, no bin of that number:', sorted({z[1] for z in Z if z[2] is None})); Z = A = [z for z in Z if z[2]]; o = sorted({z[0].split('/')[0] for z in Z if z[3]}); Z = [z for z in Z if not z[3] and z[4] > 1]; fr = sorted({z[0].split('/')[0] for z in Z}); say('L0', not set(o) & set(fr), f'CL/OL read once in 60 rows in {len(o)} folders: {o}; fresh in {len(fr)}: {fr}; logs with fewer than 2 changes left out')
    T = [sum(z[2][0][k] for z in Z) for k in range(4)]; s = sum(T)
    say('L1', T[3] < .05 * s, f'{len(Z)} logs, {s / 3600:.1f} h open loop under load 1.2: ' + ', '.join(f'{w} {t / s:.1%}' for w, t in zip(WHY, T)))
    m = [sum(z[2][1][k] for z in Z) for k in range(4)]; say('L2', m[1] < .03 * m[0] and m[3] < .03 * m[2], f'map clearly over the limit for 9 rows: still closed in {m[1] / m[0]:.2%} of {m[0] / 3600:.1f} h; clearly under: open in {m[3] / m[2]:.2%} of {m[2] / 3600:.1f} h')
    b = sorted(v for z in Z for v in z[2][2]); say('L3', md(b) < .2, f'back in closed loop after the map falls under the limit: {len(b)} times, middle {md(b):.2f} s, 90 % within {b[int(.9 * len(b))]:.2f} s')
    Y = Z; Z = A; t = sum(z[2][4] for z in Z); a = sum(z[2][3][0] for z in Z); r = {n: (sum(z[2][3][k + 1][0] for z in Z) / t, sum(z[2][3][k + 1][1] for z in Z) / a) for k, n in enumerate(CMP)}
    say('L4', r['20.19g'][1] < r['20.19e'][1] < r['20.19c'][1], f'{t / 3600:.1f} h at 75 to 90 mph put through each map, time over the line and extra fuel: ' + '; '.join(f'{n} {x:.0%} {y:+.1%}' for n, (x, y) in r.items()) + ' (stock without its wait of 4 to 5 s, item 479)')
    q = [[sum(z[5][k][j] for z in Y) for j in (0, 1)] for k in (0, 1)]; h, fu = sum(z[5][2] for z in Y), sum(z[5][3] for z in Y); say('L5', abs(q[1][1] / fu - q[0][1] / fu) < .01, f'fresh logs: light-load open loop takes {q[0][0] / h:.1%} of the time and {q[0][1] / fu:.1%} extra fuel; the same rows with a column held for 60 rows: {q[1][0] / h:.1%} and {q[1][1] / fu:.1%}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
