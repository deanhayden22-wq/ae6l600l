#!/usr/bin/env python3
"""Row 284: how full is the processor, by task list and engine speed, and what may a patch cost.  Clock counts per instruction from the SH-2E pipeline
(fast_emu.c: lo = no waits, hi = every possible wait).  80 MHz, one tick = 80,000 clocks.  About 1 minute."""
import ctypes, os, sys
from collections import defaultdict
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import fast_emu as Q, whole_car as W
from emu_sensor_failures import STATE
MHZ = 80e6
FULL = lambda rpm: {**STATE['full pedal'], 'rpm': float(rpm), 'speed': rpm / 35.}
IDLE = {**STATE['cruise'], 'pedal': 0.7, 'rpm': 800., 'speed': 0., 'map': 300., 'maf': 1.2}


def job(k):
    rom, rpm = k; c = W.Car(rom, FULL(rpm) if rpm > 900 else IDLE); E = c.e; N = {}
    for *_, r, f in E.order: N[f] = r
    use = defaultdict(lambda: [0, 0, 0, 0, 0]); on = [False]         # list: clocks lo, hi, runs, worst lo, worst hi
    one = {}; ms = []; now = defaultdict(lambda: [0, 0])

    hist = [0]

    def go(l, r4=None):
        kind = '30 degrees' if l is E.fine else 'half turn' if l is E.crank else 'converter' if l is E.sensor else None
        for f in l:
            if f not in one: one[f] = E.fns([f])
            E.c.lo = E.c.hi = 0; Q.Fast.go(E, one[f], r4)
            k = kind or f'{N[f]} ms'; hist[0] += 0 if not kind and N[f] >= 16 else E.c.hi; now[k][0] += E.c.lo; now[k][1] += E.c.hi
        if on[0]:
            for k, (a, b) in now.items():
                u = use[k]; u[0] += a; u[1] += b; u[2] += 1; u[3] = max(u[3], a); u[4] = max(u[4], b)
        now.clear()
    E.go = go; c.drive(3000); on[0] = True; c.drive(4096, lambda c, t: (ms.append(hist[0]), hist.__setitem__(0, 0)))
    return k, {x: tuple(v) for x, v in use.items()}, E.bad, max(sum(ms[i:i + 8]) for i in range(1, len(ms) - 8))


if __name__ == '__main__':
    R_ = (800, 2000, 3500, 5000, 6700, 7500)
    J = [('20.19e', r) for r in R_] + [('stock', 6700)]
    with Pool(min(10, os.cpu_count())) as p: R = {r[0]: r[1:] for r in p.map(job, J, chunksize=1)}
    L = ['30 degrees', 'half turn', 'converter', '1 ms', '4 ms', '8 ms', '16 ms', '32 ms', '64 ms', '128 ms', '256 ms', '512 ms', '1024 ms']; sec = 4.096
    print('per cent of the processor, lo..hi'); print('list'.ljust(11), *(f'{r} rpm'.rjust(11) for r in R_))
    for l in L: print(l.ljust(11), *(f"{100 * R[('20.19e', r)][0][l][0] / sec / MHZ:.1f}..{100 * R[('20.19e', r)][0][l][1] / sec / MHZ:.1f}".rjust(11) for r in R_))
    tot = {k: tuple(round(100 * sum(v[i] for v in r[0].values()) / sec / MHZ, 1) for i in (0, 1)) for k, r in R.items()}
    print('all'.ljust(11), *(f"{tot[('20.19e', r)][0]}..{tot[('20.19e', r)][1]}".rjust(11) for r in R_))
    w = R[('20.19e', 7500)][0]; us = lambda x: round(x / 80, 0)
    print('one run at 7500 rpm, microseconds: mean lo, worst hi'); [print(l.ljust(11), us(w[l][0] / w[l][2]), us(w[l][4])) for l in L]
    ok = []

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    report('T0', not any(r[1] for r in R.values()), 'every function ran')
    report('T1', all(tot[('20.19e', a)][1] <= tot[('20.19e', b)][1] + .5 for a, b in zip(R_, R_[1:])), f'load by rpm, per cent lo and hi: { {k[1]: v for k, v in tot.items() if k[0] != "stock"} }; stock at 6700: {tot[("stock", 6700)]}')
    d = 60 / 7500 / 12 * 1e6; report('T2', us(w['30 degrees'][4]) < d, f"30 degrees at 7500 rpm last {d:.0f} us; its list takes at most {us(w['30 degrees'][4])}")
    top = {k[1]: us(r[2] + max(r[0][l][4] for l in L[6:])) for k, r in R.items() if k[0] != 'stock'}
    report('T3', max(top.values()) < 6000, f'fullest 8 ms in 4 s, with the longest slow list (item 403: never two in one pass), microseconds of 8000, every wait counted: {top}')
    rate = {'30 degrees': 7500 / 5, 'half turn': 7500 / 30, '1 ms': 1000, '4 ms': 250, '8 ms': 125, '64 ms': 1000 / 64}
    print('100 more instructions at two clocks each, per cent of the processor at 7500 rpm:', {k: round(200 * v / MHZ * 100, 3) for k, v in rate.items()})
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
