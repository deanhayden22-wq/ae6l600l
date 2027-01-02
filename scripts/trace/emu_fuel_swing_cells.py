#!/usr/bin/env python3
"""Plan row 1604: what [76D8], [76DC] and [94B4] stand for.  0x032204 run as its caller does, then 0x067A00's two copies, then 0x069B10.

    python3 scripts/trace/emu_fuel_swing_cells.py          (a few seconds)"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E, emu_requested_torque as T                                                   # noqa: E402
A = lambda a: 0xFFFF0000 | a; RES = []
BINS = {n: open('rom/' + f, 'rb').read() for n, f in (('20.19c', 'AE5L600L 20g rev 20.19c.bin'), ('20.19g', 'AE5L600L 20g rev 20.19g.bin'), ('stock', 'ae5l600l.bin'))}


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def call(img, test=1, done=0, phase=0, lam=1.0, target=1.0, shift=0.0, closed=1, hi=1.3, lo=0.7, n=2):
    """returns AFC multiplier [76D4], middle [76D8], step [76DC], side [94B4]"""
    e = E.Emu(img); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x6000, 0xA000, 4): e.write(A(a), 4, 0)
    for a, v in ((0x93E4, 1.), (0x9418, shift), (0x653C, lam), (0x77C8, target), (0x7710, hi), (0x7714, lo), (0x63C4, 15.), (0x6624, 2000.), (0x7570, 1. / lam), (0x7574, 1.), (0x76F8, 1. / lam), (0x76FC, 1.)):
        e.write(A(a), 4, T.f2b(v))
    for a, v in ((0x94B1, test), (0x94B9, done), (0x94B3, phase), (0x7448, closed), (0x7701, 1 - phase)): e.write(A(a), 1, v)
    for _ in range(n): e.call(0x32204, regs={4: 0x639C4, 5: 0x639B0, 6: 0x63984, 7: 0})
    f = lambda a: round(T.b2f(e.read(A(a), 4)), 4); out = [f(a) for a in (0x76D4, 0x76D8, 0x76DC)]
    for s, d in ((0x76DC, 0x950C), (0x76D8, 0x9510)): e.write(A(d), 4, e.read(A(s), 4))             # what 0x067A34..0x067A40 does
    e.call(0x69B10); return tuple(out) + (e.read(A(0x94B4), 1),)


for n, img in BINS.items():
    r = {p: call(img, phase=p) for p in (0, 1)}
    tell('A ' + n, r == {0: (1.03, 1.0, 1.03, 0), 1: (.97, 1.0, .97, 1)}, f'(AFC factor, middle [76D8], step [76DC], side [94B4]) by phase [94B3]: {r}')
C = BINS['20.19c']
r = {l: call(C, lam=l)[1:] for l in (.9, 1., 1.1)}
tell('B', len(set(r.values())) == 1, f'front lambda 0.9 / 1.0 / 1.1 changes neither cell nor the side: {r}')
r = {s: call(C, shift=s) for s in (-.01, 0., .01)}
tell('C', all(abs(v[1] - 1 - s) < 2e-4 and abs(v[2] - v[1] - .03) < 2e-4 for s, v in r.items()), f'the shift [9418] moves the middle, and the step with it: {r}')
r = {'test off': call(C, test=0), 'test finished': call(C, done=1), 'open loop': call(C, closed=0)}
tell('D', r['test off'][2] == r['test finished'][2] == 1. and r['open loop'][0] == 1., f'no test: step cell back to 1.0; open loop: AFC factor 1.0 {r}')
r = call(C, hi=1.02)
tell('E', r[0] == 1.02 and r[2] == 1.03, f'AFC limit 1.02: the fuel gets {r[0]}, the cell still says {r[2]}: it is the step asked for, not the one given')
print('ALL PASS' if all(RES) else 'FAILED', len(RES)); sys.exit(not all(RES))
