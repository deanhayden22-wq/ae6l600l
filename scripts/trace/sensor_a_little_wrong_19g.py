#!/usr/bin/env python3
"""Plan row 1721: a sensor reads a little wrong: does the newest 20.19g react more strongly than 20.19f?  Whole program (method of emu_sensor_a_little_wrong.py, item 470), 9 s of steady driving per case.

  A1  no new code in either file      A2  change of fuel, timing and duty by each error: newest 20.19g against 20.19f, by how much it reacts more strongly at most"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import files_19g, whole_car as W
from emu_sensor_failures import STATE
import emu_sensor_failures as E
files_19g.put(E.M.ROMS)
F = {'fuel us': 0x7D84, 'timing': 0x7E90, 'duty': 0x5C98, 'airflow': 0x63C4}; N = ('20.19f', '20.19g newest')
ST = {'cruise': STATE['cruise'], 'half pedal': dict(rpm=3000., pedal=2.2, map=1250., maf=3.0, speed=105.), 'full pedal': STATE['full pedal']}
ER = [(None, 1.)] + [(s, m) for s, l in (('MAF', (.95, .985, 1.015, 1.05)), ('MAP', (.95, 1.05)), ('IAT', (.9, 1.1)), ('ECT', (.9, 1.1)), ('BATT', (.95, 1.05))) for m in l]


def job(k):
    n, st, s, m = k; c = W.Car(n, ST[st])
    if s: a = getattr(W, s); c.good[a] = round(c.good[a] * m)
    c.drive(9000); return k, {x: c.f(a) for x, a in F.items()}, {x for _, x in c.said()}, c.e.bad


if __name__ == '__main__':
    with Pool(8) as p: R = {r[0]: r[1:] for r in p.imap_unordered(job, [(n, st, s, m) for st in ST for s, m in ER for n in N], 1)}
    ok = []; w = {'fuel us': [], 'timing': [], 'duty': []}
    for st in ST:
        b = {n: R[n, st, None, 1.][0] for n in N}; print(f'{st}, sensors right: ' + '; '.join(f'{n} ' + ', '.join(f'{x} {v:.1f}' for x, v in b[n].items()) for n in N))
        for s, m in ER[1:]:
            d = {n: (100 * (R[n, st, s, m][0]['fuel us'] / b[n]['fuel us'] - 1), R[n, st, s, m][0]['timing'] - b[n]['timing'], R[n, st, s, m][0]['duty'] - b[n]['duty']) for n in N}
            print(f'  {s} x {m}: fuel % / timing / duty ' + ' | '.join(f'{n} {d[n][0]:+.1f} {d[n][1]:+.2f} {d[n][2]:+.1f}' for n in N))
            for x, i in zip(w, range(3)): w[x].append((abs(d[N[1]][i]) - abs(d[N[0]][i]), st, s, m))
    new = [k for k, r in R.items() if r[1] - R[k[0], k[1], None, 1.][1]]; ok.append(not new and not any(r[2] for r in R.values())); print('A1', 'PASS' if ok[-1] else 'FAIL', 'no code that is not there with the sensors right', new or '')
    t = {x: max(v) for x, v in w.items()}; ok.append(t['fuel us'][0] < 2 and t['timing'][0] < 1); print('A2', 'PASS' if ok[-1] else 'FAIL', 'newest 20.19g reacts more strongly than 20.19f by at most:', {x: (round(v[0], 2), *v[1:]) for x, v in t.items()}); sys.exit(not all(ok))
