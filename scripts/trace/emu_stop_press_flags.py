#!/usr/bin/env python3
"""Plan row 1218, item 1218: which one number would stop knock flags after a fuel cut if they are noise, and what else does it move?

  The detector of 20.19e, run as in emu_baseline_in_a_cut.py with a made-up signal (spread 11 counts): level L, a cut of 2 s at L / 4 or L / 8, then L again, or L rising to 4 x L over 130 firings (load coming up).  One number at a time changed in memory.
  F1  as shipped: flags after the cut and the last one, with a level and with a rising signal; rising without a cut (control)      F2  each candidate: flags after the cut, and how much louder than normal a real knock must then be to raise a flag in steady running
"""
import math, os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as D, emu_baseline_in_a_cut as B
OK = []; BASE = B.ROM


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def scale(r, recs, f):
    for a in recs:
        n, m = struct.unpack_from('>HH', BASE, a); p = struct.unpack_from('>I', BASE, a + 12)[0]
        for i in range(n * m): struct.pack_into('>f', r, p + 4 * i, f(struct.unpack_from('>f', BASE, p + 4 * i)[0]))


def rom(c):
    r = bytearray(BASE)
    if c == 'threshold x 1.25': scale(r, (0xAE6D4, 0xAE6E8, 0xAE6FC, 0xAE710), lambda x: x * 1.25)
    if c == 'level follows 6 % (0x0D2D74)': struct.pack_into('>f', r, 0xD2D74, .0625)
    if c == 'level follows 15 % (0x0D2D74)': struct.pack_into('>f', r, 0xD2D74, .15)
    if c == 'cylinder share x 4 (0x0D2D6C)': struct.pack_into('>f', r, 0xD2D6C, .25)
    return bytes(r)


C = ('as shipped', 'threshold x 1.25', 'level follows 6 % (0x0D2D74)', 'level follows 15 % (0x0D2D74)', 'cylinder share x 4 (0x0D2D6C)')


def run(k):
    c, drop, rise, seed = k; B.ROM = rom(c); d = B.Det(seed, 11); L = .02
    for _ in range(240): d.fire(L)
    s = [d.fire(L) for _ in range(80)]; gap = sum(x[2] - x[1] for x in s) / 80; t = 0
    while drop < 1 and t < 2: t += d.fire(L * drop, -.6)[4] / 1000
    a = [d.fire(L * (1 + 3 * min(i / 130, 1) if rise else 1), 2.) for i in range(150)]; return k, sum(x[0] for x in s), gap, [i + 1 for i, x in enumerate(a) if x[0]]


if __name__ == '__main__':
    J = [(c, d, r, s) for c in C for d, r in ((.25, 0), (.125, 0), (.25, 1), (.125, 1), (1, 1)) for s in range(2)]
    with Pool(4) as p: R = p.map(run, J, 1)
    def show(c, d, r): q = [x for x in R if x[0][:3] == (c, d, r)]; n = sum(len(x[3]) for x in q) / len(q); late = sum(sum(i > 45 for i in x[3]) for x in q) / len(q); return n, late, max([i for x in q for i in x[3]] or [0])
    N = {(.25, 0): 'signal / 4 in the cut, level after', (.125, 0): '/ 8, level', (.25, 1): '/ 4, rising after', (.125, 1): '/ 8, rising', (1, 1): 'no cut, rising'}; T = {c: {k: show(c, *k) for k in N} for c in C}
    for k in N: print(f'     {N[k]}: flags {T[C[0]][k][0]:.1f}, later than firing 45: {T[C[0]][k][1]:.1f}, last at firing {T[C[0]][k][2]}')
    say('F1', T[C[0]][(1, 1)][0] < 4, 'as shipped, above; the control is the last line')
    for c in C:
        g = [x[2] for x in R if x[0][0] == c]; g = sum(g) / len(g); print(f'     {c}: flags after the cut ' + ', '.join(f'{T[c][k][0]:.1f}' for k in N) + f'; steady flags {sum(x[1] for x in R if x[0][0] == c)} in {80 * 10}; threshold {g:.0f} counts over the level = knock {2 ** (g / 32):.1f} times normal')
    say('F2', True, 'table above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
