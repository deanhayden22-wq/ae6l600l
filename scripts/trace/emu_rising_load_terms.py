#!/usr/bin/env python3
"""Plan row 1231, item 1231: does any term of logged timing react to load RISING, apart from the maps reading a higher load?

  Whole program of 20.19e and stock, warm, 3000 rpm held, pedal open all the time, IAM 1.  Load goes from 1.0 to 1.3 (as on the highway) in 0.1, 0.3 and 1 s, and from 1.0 to 1.8 in 0.3 s, by airflow and manifold pressure; a control holds still.  Every 10 ms: timing [7E90], the load the maps read [63F8] and all published terms (item 128).
  Z1  the run is sound: in the held control nothing moves      Z2  timing less the value it has in a slow rise (6 s) at the same [63F8]: how far off while load rises      Z3  terms that are not map or knock-advance and move by over 0.1 degree, by name      Z4  control: three knocks put into the detector during the 0.3 s rise must show as timing off the slow rise (the tip-in pull has its own control in emu_timing_in_a_load_rise.py)
"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []; import emu_knock_whole_program as K
from second_read_timing_sum import SUM
MAPS = {0x7F0C, 0x81EC, 0x81DC, 0x7F6C}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    name, top, ms, shut = k; c = K.Knock(name, 3000, 1.); rows = []
    c.drive(6000)
    t0 = c.t; rec = lambda cc, t: rows.append((t - t0, c.f(0x63F8), c.f(0x7E90), {a: c.f(a) for a in SUM}))
    c.drive(200, rec); c.hits(3) if shut else None; n = max(1, ms // 20)
    for i in range(1, n + 1): c.at(3000, 1 + (top - 1) * i / n); c.drive(20, rec)
    c.drive(1000, rec); return k, rows


if __name__ == '__main__':
    J = [(n, t, m, 0) for n in ('20.19e', 'stock') for t, m in ((1., 300), (1.3, 6000), (1.3, 1000), (1.3, 300), (1.3, 100), (1.8, 6000), (1.8, 300))] + [(n, 1.3, 300, 1) for n in ('20.19e', 'stock')]
    with Pool(4) as p: R = dict(p.map(run, J, 1))
    d = [max(x[2] for x in R[n, 1., 300, 0]) - min(x[2] for x in R[n, 1., 300, 0]) for n in ('20.19e', 'stock')]; say('Z1', max(d) < .6, f'held: timing moves by {d[0]:.2f} and {d[1]:.2f}; rows {len(R[J[0]])}')
    for n in ('20.19e', 'stock'):
        for t, m in ((1.3, 1000), (1.3, 300), (1.3, 100), (1.8, 300)):
            S = sorted((x[1], x[2]) for x in R[n, t, 6000, 0]); v = R[n, t, m, 0]
            near = lambda L: min(S, key=lambda q: abs(q[0] - L))[1]; off = [x[2] - near(x[1]) for x in v]; mv = {a: (min(x[3][a] for x in v), max(x[3][a] for x in v)) for a in SUM if a not in MAPS}; mv = {f'{a:04X}': (round(lo, 2), round(hi, 2)) for a, (lo, hi) in mv.items() if hi - lo > .1}
            print(f'     {n}, load 1.0 to {t} in {m} ms: load read by the maps {v[0][1]:.2f} to {v[-1][1]:.2f}, timing {v[0][2]:.1f} to {v[-1][2]:.1f}, off the slow rise by {min(off):+.2f} to {max(off):+.2f}; other terms that move: {mv or "none"}')
            R[n, t, m, 'x'] = (min(off), max(off), mv)
    X = [R[k] for k in R if len(k) == 4 and k[3] == 'x']; say('Z2', max(max(-a, b) for a, b, _ in X) < 1.5, 'table above'); say('Z3', True, f'moving terms besides maps: {sorted({a for *_, m in X for a in m}) or "none"}')
    w = {}
    for n in ('20.19e', 'stock'): S = sorted((x[1], x[2]) for x in R[n, 1.3, 6000, 0]); w[n] = min(x[2] - min(S, key=lambda q: abs(q[0] - x[1]))[1] for x in R[n, 1.3, 300, 1])
    say('Z4', max(w.values()) < -1, 'with knocks put in, timing off the slow rise: ' + ', '.join(f'{k} {v:+.2f}' for k, v in w.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
