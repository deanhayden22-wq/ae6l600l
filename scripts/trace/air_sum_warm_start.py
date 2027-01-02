#!/usr/bin/env python3
"""Plan row 741, item 941: what the air added up since the start [78B0] does to fuel, after a cold and after a warm start.  Whole program, steady 2400 rpm at load 0.5, warm engine, rear sensor held at 0.3 V (lean).

  A1  every RAM word is compared after 8 s with the sum held at 0, at the head start of a warm start (29000, table 0x0AD054) and at its end stop (76800): which cells differ
  A2  the result for fuel: rear trim [7904], closed-loop aim [77C8], injector time [7D94], in stock and in the tune      A3  the five tables that read it, in all 22 bins      A4  what one unit of the sum is in grams
"""
import os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as DT, emu_editor_limits as M
from emu_fuel_learning_maf import Fuel, bits
OK = []; SUM = (0., 29000., 76800.); FUEL = (0x7904, 0x77C8, 0x7D94)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    n, s = k; c = Fuel(n, 2400, .5)
    for a, w, v in ((0x6354, 4, bits(90.)), (0x43FC, 4, bits(.3)), (0x7912, 1, 1)): c.hold(a, w, v); c.e.put(a, w, v)
    c.run(6000)
    if s is not None: c.hold(0x78B0, 4, bits(s)); c.e.put(0x78B0, 4, bits(s))
    else: a = c.f(0x78B0), c.f(0x63CC)
    c.run(8000)
    if s is None: return k, (c.f(0x78B0) - a[0]) / (8 * a[1])
    return k, ([c.u16(x) for x in range(0x4000, 0xBFA0, 2)], [c.f(x) for x in FUEL])


if __name__ == '__main__':
    J = [(n, s) for n in ('stock', '20.19c') for s in SUM] + [('20.19c', None)]
    with Pool(7) as p: R = dict(p.map(run, J, 1))
    for n in ('stock', '20.19c'):
        a = R[n, SUM[0]][0]; d = sorted({0x4000 + 2 * i & ~3 for s in SUM[1:] for i, (x, y) in enumerate(zip(a, R[n, s][0])) if x != y}); print(f'   {n}: {len(d)} cells differ:', ' '.join(f'{x:04X}' for x in d[:60]))
        for s in SUM: print(f'     sum {s:7.0f}: ' + ', '.join(f'[{x:04X}] {v:.4f}' for x, v in zip(FUEL, R[n, s][1])))
        R[n] = d
    t = [R['20.19c', s][1] for s in SUM]; q = [R['stock', s][1] for s in SUM]
    say('A1', len(R['20.19c']) < len(R['stock']), 'see the two lists')
    say('A2', t[0] == t[1] == t[2] and q[0][0] != q[2][0], f'tune: aim and injector time the same with all three sums; stock: rear trim {q[0][0]:+.4f} with 0, {q[1][0]:+.4f} warm start, {q[2][0]:+.4f} at the end stop')
    T = {a: [DT.read_table(r, a)['values'] for r in M.ROMS.values()] for a in (0xAD054, 0xAC558, 0xAC580, 0xAC4FC, 0xAC510)}; say('A3', all(all(v == w[0] for v in w) for w in T.values()) and len(set(T[0xAC4FC][0])) == 1 and not any(T[0xAC510][0]), f'the tables hold the same in all {len(M.ROMS)} bins; 0x0AC4FC is 1 and 0x0AC510 is 0 in every cell, so the air pump pair does not follow the sum')
    u = R['20.19c', None]; say('A4', 10 < u < 150, f'the sum grows by {u:.1f} per g/s and second: head start of 29000 = {29000 / u:.0f} g, end stop = {76800 / u:.0f} g')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
