#!/usr/bin/env python3
"""Plan row 709, item 909: second reading of engine load [63F8], the number every map is read by.

  W1, W2  whole program: a sudden rise and fall of airflow at 2000, 3000 and 5000 rpm; how long [63F8] needs, and what timing does meanwhile
  L1      logs, load standing still: the load that explains the logged injector time, over MAF x 60 / rpm, by manifold pressure, beside table 0x0AB004
  L2, L3  logs, load changing: which lag explains the logged injector time
The load is got back from the injector time: (time - 0.8 ms dead time) / (flow x mixture x correction x table A).  Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_injector_pulse import TAB, fl, grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; KS = (0, .5, 1, 1.33, 2, 3)          # lag as a multiple of the one in the ROM
KEYS = ('time', 'RPM', 'MAF', 'MAP', 'FFB', 'AFC', 'AFL', 'IPW', 'Accelerator', 'ECT')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def step(k):
    import whole_car as W
    from emu_cold_engine_pull import st as state
    rpm, a, b = k; name = '20.19e'; c = W.Car(name, state(name, rpm, a, 2.2, 70), force={0x6354: 90., 0x971C: 0, 0x9704: 0}); c.drive(6000); x0 = c.f(0x63F8)
    c.state(state(name, rpm, b, 2.2, 70)); v = []
    for _ in range(300): c.drive(4); v.append(c.f(0x63F8))
    c.drive(1500); x1 = c.f(0x63F8); part = lambda p: next(4 * (i + 1) for i, y in enumerate(v) if abs(y - x0) >= p * abs(x1 - x0))
    return k, x0, x1, part(.63), part(.95)


def log(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; comp = grid(r, 0xAB004); A = grid(r, TAB[0]); R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[x]) for x in KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    L = {}; now8 = []
    for i, (t, rpm, maf, mp, ffb, afc, afl, ipw, ped, ect) in enumerate(R):
        if rpm < 500: L = {}; now8 = []; continue
        raw = 60 * maf / rpm; c = comp(mp / .01933677, rpm); now = raw * c; dt = t - R[i - 1][0] if i else 9
        for m in KS: L[m] = now if m == 0 or m not in L or not 0 < dt < .5 else now + (L[m] - now) * .91 ** (dt * rpm / 30 / m)
        now8 = (now8 + [now])[-8:]
        if len(now8) < 8 or ipw < .4 or ect < 165 or ffb < 5 or ped < 3 or not 1500 <= rpm <= 5500: continue
        mix = fl(r, 0xCBE0C) / 1000 * 14.7 / ffb * (1 + (afc + afl) / 100)
        if mix * now >= 1: o.append((rpm, mp, raw, c, (ipw - .8) / (A(1000 * mix * now, rpm) * mix), [L[m] for m in KS], max(now8) - min(now8), now - now8[-4]))
    return o


if __name__ == '__main__':
    with Pool(8) as p:
        w = p.map_async(step, [(n, a, b) for n in (2000, 3000, 5000) for a, b in ((.5, 1.5), (1.5, .5))], 1); Z = [x for o in p.imap(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv'))) for x in o]; w = w.get()
    for (n, a, b), x0, x1, t63, t95 in w: print(f'   {n} rpm, airflow for load {a} to {b}: [63F8] {x0:.2f} to {x1:.2f}, 63 % after {t63} ms, 95 % after {t95} ms (0.09 twice a turn: {30000 / n / .0943:.0f} ms)')
    say('W1', all(abs(t63 - 30000 / n / .0943) < 45 for (n, *_), _, _, t63, _ in w), '63 % of a change is there after about 11 half turns of the crank: 1/10 s at 3000 rpm, rising and falling')
    say('W2', all(t95 < 30000 / n / .0943 * 3 + 90 for (n, *_), _, _, _, t95 in w), '95 % after three times that')
    S = [x for x in Z if x[6] < .04 * x[5][0]]; med = lambda X, g: st.median(map(g, X)); T = []
    for lo in range(4, 26, 2):
        q = [x for x in S if lo <= x[1] < lo + 2]
        if len(q) > 200: T.append((lo, len(q), med(q, lambda x: x[4] / x[2]), med(q, lambda x: x[3])))
    print('   manifold psi absolute, rows, load used / MAF load, table: ' + '; '.join(f'{a}-{a + 2}: {n}, {u:.3f}, {t:.3f}' for a, n, u, t in T))
    say('L1', all(abs(u - t) < .016 for _, _, u, t in T), f'{len(S)} steady rows: the load used is MAF load times table 0x0AB004 within 1.6 % in every pressure band, most over MAF load at 12 to 14 psi')
    for n, name, F in (('L2', 'rising', lambda x: x[7] > .3), ('L3', 'falling', lambda x: x[7] < -.3)):
        q = [x for x in Z if F(x)]; E = [med(q, lambda x: abs(x[4] - x[5][j])) for j in range(len(KS))]; best = KS[E.index(min(E))]
        say(n, best in (1, 1.33) and min(E) < E[0] / 4, f'load {name} by over 0.3 in 3 log rows, {len(q)} rows: middle error {E[0]:.3f} without a lag, {E[2]:.3f} with the lag of the ROM; best of {KS} times that lag: {best}')
    print('   load rising by over 0.5 in 3 rows (about 0.12 s): ' + '; '.join(f'{lo} rpm: airflow {med(q, lambda x: x[5][0]):.2f}, used {med(q, lambda x: x[4]):.2f}' for lo in range(1500, 4500, 500) for q in [[x for x in Z if lo <= x[0] < lo + 500 and x[7] > .5]] if len(q) > 30))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
