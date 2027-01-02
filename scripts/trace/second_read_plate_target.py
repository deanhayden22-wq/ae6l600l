#!/usr/bin/env python3
"""Plan row 710, item 910: second reading of the throttle plate target, and what the 1 to 2 points are that the logs still missed.

  W1      whole program at a steady light pedal: plate target with nothing added, with the load air [8A50] and with the learned idle air [345C] set
  L1      logs, steady pedal: plate against pedal table + air floor (outside pressure factor in); how much is left
  L2..L4  the leftover turned back into demanded air (units of the floor table), log by log
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as DT
import emu_editor_limits as M
from second_read_duty import one
from second_read_injector_pulse import grid, interp
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
KEYS = ('time', 'RPM', 'RQTQ', 'ATM(psi)', 'ECT', 'Throttle', 'Accelerator')
CELLS = dict(air_demand=0x87B0, floor=0x88EC, pedal_table=0x8550, air_plate=0x8798, target=0x842C, plate=0x62D4)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def car(k):
    import struct
    import whole_car as W
    from emu_cold_engine_pull import st as state
    c = W.Car('20.19c', state('20.19c', 2800, .5, 1.2, 90), force={0x6354: 90., 0x971C: 0, 0x9704: 0})
    for a, v in k: n = struct.unpack('>I', struct.pack('>f', v))[0]; c.e.c.flen[a] = 4; c.e.c.fval[a] = n; c.e.put(a, 4, n)
    c.drive(15000); return {n: c.f(a) for n, a in CELLS.items()}


def solve(f, want, hi):
    lo = 0.
    for _ in range(22):
        m = (lo + hi) / 2; lo, hi = (m, hi) if f(m) < want else (lo, m)
    return lo


def log(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    T, base, F, fac, G = grid(r, 0xAF248), one(r, 0xAF144), grid(r, 0xAF090), one(r, 0xAF194), grid(r, 0xAF398); d = DT.read_table(r, 0xAF1CC); X, V = d['axes']['x'], d['values']
    for i in range(6, len(R) - 1, 2):
        t, rpm, tq, at, ect, th, ped = R[i]; W = R[i - 6:i + 2]; wide = lambda j: max(x[j] for x in W) - min(x[j] for x in W)
        if ped < 3 or rpm < 1600 or ect < 165 or t - W[0][0] > .6 or wide(1) > 60 or wide(6) > .5 or wide(2) > 4: continue
        k = fac(at / .01933677); air = max(F(rpm, (ect - 32) / 1.8), 3.); plate = lambda dem: solve(lambda a: G(a, rpm), G(interp(dem, X, V), rpm) * k, 75.)
        p = T(tq / base(rpm), rpm); left = th / 1.25 - p
        if left < .3: continue
        o.append((t, left - plate(air), interp(solve(lambda a: G(a, rpm), G(left, rpm) / k, 40.), V, X) - air, rpm))
    return f[len(LOGS):], o


def two(D):
    """split into two groups: (low middle, high middle, share high, rows halfway between them against the smaller group)"""
    c = [min(D), max(D)]
    for _ in range(30): m = sum(c) / 2; A, B = [x for x in D if x <= m], [x for x in D if x > m]; c = [st.mean(A), st.mean(B)]
    a, b = st.median(A), st.median(B); mid = (a + b) / 2; near = lambda q, D: sum(abs(x - q) < .15 for x in D)
    return a, b, len(B) / len(D), near(mid, D) / max(1, min(near(a, D), near(b, D)))


if __name__ == '__main__':
    with Pool(8) as p: w = p.map_async(car, [(), ((0x8A50, 1.1),), ((0x345C, 2.),), ((0x8A50, 1.1), (0x345C, 2.))], 1); Z = dict(p.imap(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')))); w = w.get()
    print('   2800 rpm, light pedal:', *(f"[{n}] air demand {x['air_demand']:.2f}, target {x['target']:.2f} = {1.25 * x['target']:.1f} % logged" for n, x in zip(('nothing added', 'load air 1.1', 'learned 2.0', 'both'), w)), sep='\n      ')
    say('W1', all(abs(x['air_demand'] - w[0]['air_demand'] - v) < .02 and abs(x['target'] - x['pedal_table'] - x['air_plate']) < .01 for x, v in zip(w, (0, 1.1, 2., 3.1))), 'load air and learned idle air are added to the floor while driving; target = pedal table + air plate')
    A = [x for o in Z.values() for x in o]; hit = lambda D, t=1.: sum(abs(1.25 * d) < t for d in D) / len(D)
    L = {f: o for f, o in Z.items() if len(o) > 300}; best = []; kind = {}
    for f, o in L.items():
        a, b, s, v = two([x[2] for x in o]); m = st.median(x[2] for x in o); kind[f] = (m, a, b, s, v) if .1 < s < .9 and v < .6 and b - a > .8 else (m,)
    for f, o in L.items():
        k = kind[f]; c = k[1:3] if len(k) > 1 else k
        best += [min((x[1] * (1 - q / x[2]) if x[2] else 0 for q in c), key=abs) for x in o]
    say('L1', hit([x[1] for x in A]) < .6 and hit(best) > .97, f'{len(A)} steady rows: within 1 logged % with the floor alone {hit([x[1] for x in A]):.1%}, with one air value per log (two where it switches) {hit(best):.1%}')
    for f, k in kind.items(): print(f'   {f:34}{len(L[f]):6} rows  added air {k[0]:5.2f}' + (f'   two levels {k[1]:.2f} and {k[2]:.2f}, upper {k[3]:.0%}' if len(k) > 1 else ''))
    g = [k[2] - k[1] for f, k in kind.items() if len(k) > 1]; say('L2', len(g) >= 5 and all(f.startswith('8-') for f, k in kind.items() if len(k) > 1) and 1.05 < st.median(g) < 1.35, f'{len(g)} logs, all of August, switch between two levels {min(g):.2f} to {max(g):.2f} apart, middle {st.median(g):.2f}: air conditioning 1.1 + blower 0.18 = 1.28')
    low = {f: k[1] if len(k) > 1 else k[0] for f, k in kind.items()}; c_ = [v for f, v in low.items() if '20.19c' in f]; e_ = [v for f, v in low.items() if '20.19e' in f]
    say('L3', min(c_) > max(e_) + .5, f'lowest level of each log: 20.19c (to 11-20) {min(c_):.2f} to {max(c_):.2f}, 20.19e (from 11-24) {min(e_):.2f} to {max(e_):.2f}; no floor table differs between the two')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
