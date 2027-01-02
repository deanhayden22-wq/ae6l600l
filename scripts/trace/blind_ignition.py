#!/usr/bin/env python3
"""Plan row 936, item 1133: the large ignition and knock functions read blind.  The points where a reader differed, run on the ROM.

    python3 scripts/trace/blind_ignition.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)


src = open('scripts/trace/second_read_knock_answer.py').read().split('def fbkc(')[0]
exec(src.replace('os.path.abspath(__file__)', "os.path.abspath('scripts/trace/x.py')")); c = Box('20.19c'); e = c.e   # noqa: F821


def fb(v, knock, gate=1, old33=0, learn=1):
    e.stub(0x1CF22, r0=0); e.stub(0x2F8FE, r0=0)
    for a, q in ((0x63F8, 1.5), (0x6624, 3000.), (0x81F0, v), (0x81FC, 0.), (0x7F10, 1.), (0x653C, 1.)): c.f(a, q)
    for a, q in ((0x81BA, knock), (0x81BB, 0), (0x7BE2, 0), (0x8234, gate), (0x970E, 0), (0x9718, 0), (0x7E76, 0), (0x3244, 2), (0x8278, learn), (0x822D, 0), (0x822C, 0), (0x8237, 0), (0x8233, old33), (0x824A, 0), (0x824B, 1), (0x824C, 1)): c.b(a, q)
    c.w(0x8224, 0); e.call(0x4438C); return round(c.f(0x81F0), 3), c.b(0x8233)


a, b = fb(0., 1)[0], fb(-2., 1)[0]; v = -1.4; s = []
for _ in range(4): v = fb(v, 0)[0]; s.append(v)
tell('K1', (a, b, s) == (-1.4, -3.05, [-1.05, -.7, -.35, 0.]), 'FBKC while IAM is learned: a knock from 0 shows -1.4 (not -1.05), from -2.0 it goes to %.2f; then %s' % (b, s))
tell('K2', (fb(-1., 0, 0, 1)[1], fb(-1., 0, 0, 0)[1]) == (1, 0), '[8233] keeps its old value while the knock steps are not allowed ([8234] = 0)')


def fl(knock, kc, m970=0, v=-1., n=0, iam=1.):
    c.rec(0x3248 + 24, v); c.rec(0x3234, iam); c.f(0x8258, kc); c.f(0x8290, 77.)
    for a, q in ((0x8233, 0), (0x829E, 1), (0x7D18, 0), (0x81BA, knock), (0x81BB, 0), (0x3244, 1), (0x829C, 1), (0x8298, 3), (0x82AA, 3), (0x82A1, 0), (0x82A0, 0), (0x970E, m970), (0x829D, 0)): c.b(a, q)
    c.w(0x8294, n); e.call(0x463BA); return round(c.f(0x3248 + 24), 3), round(c.f(0x8290), 3)


r = fl(1, 7.38), fl(0, 7.38, n=90), fl(1, 7.38, 1), fl(1, 150.); print('    cell and [8290] (77 before): knock %s, quiet %s, [970E] = 1 %s, knock with a knock advance of 150 %s' % r)
tell('K3', r == ((-2.01, 77.), (-.75, 77.), (-1., 77.), (-2.01, -1.4)), '[8290] is NOT the last FLKC step: as tuned nobody writes it.  Any [970E] other than 0 blocks the step')


def det(seq, rpm=3000.):
    d = Box('20.19c'); q = d.e                         # noqa: F821
    for a, z in ((0x6624, rpm), (0x8108, 0.), (0x810C, 0.), (0x81F4, 1.), (0x81F8, 0.)): d.f(a, z)
    for slot, g in seq: d.b(0x81AC, slot); d.b(0x81BA, g); q.call(0x43D68)
    return [d.b(a) for a in range(0x81AD, 0x81B1)], round(d.f(0x8128), 2)


x, y = det(((0, 1), (1, 1), (2, 0), (3, 1)))[0], {n: det(((0, 0),), float(n))[1] for n in (3000, 3600, 3800, 4000, 4400, 4800, 6000)}
tell('K4', sum(x) == 2, 'three knocks, two of them on firings right after each other: the counters [81AD]..[81B0] count %d' % sum(x))
tell('K5', (y[3600], y[3800], y[4000], y[4400], y[4800]) == (35., 37.5, 40., 45., 50.), 'knock window in degrees by rpm: %s' % y)
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
