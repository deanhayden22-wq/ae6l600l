#!/usr/bin/env python3
"""Plan row 935, item 1132: the large fuel functions read blind.  The points where a reader differed from the label or trace, run on the ROM.

    python3 scripts/trace/blind_fuel.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
import emu_names_fuel_cut as N                         # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; ok = []


def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)


# F1 extra fuel while the air pump runs, by seconds since the start
T = (.5, 1., 2., 5., 8., 11.5, 15., 17.9, 18.); g = {s: [N.pump(s, s + 5, t)[-1] for t in T] for s in (0., 10., 15., 20., 60.)}
for s, v in g.items(): print('    coolant at start %2.0f C:' % s, '  '.join('%gs %.3f' % x for x in zip(T, v)))
say('F1', .29 < max(g[20.]) < .30 and g[20.][3] < .22 and max(g[10.]) == 0 and g[20.][-1] == 0, 'the air pump fuel goes up to +0.297, not 0.21: 0.21 is its value at 5 s; the top is at 11.5 to 18 s')
# F2 which cylinders a torque cut takes
pat = {}
for n in (2, 4, 6, 8):
    for ph in (0, 6, 12, 18):
        e = N.rig(((0x65F0, ph), (0x65F1, 0), (0x7D10, n), (0x7D1E, 0), (0x7D1F, 0), (0x7D20, 1)), (), N.C, ((0x7D0A, 255),)); e.stub(0x3D2FC, r0=0); o = set()
        for _ in range(32):
            e.steps = 0; e.call(0x3C516, max_steps=9000)
            if e.read(A(0x7D1E), 1) in (0, 4): o.add(tuple(e.read(A(0x7D14 + i), 1) for i in range(4)))
        pat[n, ph] = o
for n in (2, 4, 6, 8): print('    index %d: flags [7D14]..[7D17] by crank position at the start %s' % (n, {ph: sorted(pat[n, ph]) for ph in (0, 6, 12, 18)}))
say('F2', all(len(v) == 1 for v in pat.values()) and all(len(next(iter(pat[n, ph]))) - sum(next(iter(pat[n, ph]))) == k for n, k in ((2, 1), (4, 2), (6, 3), (8, 4)) for ph in (0, 6, 12, 18)), 'a torque cut always takes the SAME cylinders; index 2 leaves one cylinder with fuel, 4 two, 6 three, 8 all')


# F3 idle fuel balance: one step for both picked cylinders
def idle(trim, rough=(1., 2., 3., 4.), ready=(1, 1, 1, 1), gate=1, was=(3, 0)):
    e = E.Emu(IMG); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    for i in range(4): e.ram_f32(A(0x6764 + 4 * i), 1000.); e.ram_f32(A(0x6774 + 4 * i), rough[i]); e.ram_u8(A(0x6784 + i), ready[i]); e.ram_f32(A(0x31BC + 8 * i), trim[i])
    e.ram_u8(A(0x7B62), gate); e.ram_u8(A(0x7B61), was[0]); e.ram_u8(A(0x7B60), was[1]); e.call(0x389C4); r = (round(e.read_f32(A(0x7B54)), 5), e.read_u8(A(0x7B64)), e.read_u8(A(0x7B60)), e.read_u8(A(0x7B61)))
    e.steps = 0; e.call(0x38BD2); return r + tuple(round(e.read_f32(A(0x31BC + 8 * i)) - trim[i], 5) for i in range(4))
a, b, c, d = idle((0., 0., 0., 0.)), idle((0., 0., 0., .03)), idle((-.03, 0., 0., 0.)), idle((0., 0., 0., 0.), rough=(1., 1.1, 3., 4.))
print('    normal %s | roughest at its limit %s | steadiest at its limit %s | two alike %s' % (a, b, c, d)); print('    (step [7B54], hold [7B64], steadiest [7B60], roughest [7B61], change of the four trims)')
say('F3', a[:4] == (.001, 0, 0, 3) and a[4:] == (-.001, 0., 0., .001) and b[0] == c[0] == 0 and not any(b[4:] + c[4:]) and d[1] == 1 and d[2] == d[3] == 255 and not any(d[4:]), '[7B64] is a HOLD flag, [7B60] does get a trim (minus), and when one of the two is at 0.03 neither moves')


# F4 the counter after a lean episode
def cnt(n, h7464=0, b7867=0, edge=0):
    e = E.Emu(IMG)
    for k, v in ((0xA4DD, 0), (0x7912, 1), (0x7464, h7464), (0x786B, 1), (0x7866, edge), (0x7867, b7867), (0x7868, 0)): e.ram_u8(A(k), v)
    e.ram_f32(A(0x7830), 90.); e.ram_f32(A(0x7834), .1); e.ram_u16(A(0x7856), 0); e.ram_u16(A(0x7854), 1000); e.ram_u16(A(0x7824), n); e.call(0x33AD4, regs={4: 0x63A4C, 5: 0}); return e.read_u16(A(0x7824))
v = (cnt(100), cnt(100, 50), cnt(100, 0, 1), cnt(0, edge=1), cnt(234, edge=1), cnt(600, edge=1)); print('    100 ->', v[0], '| during the hold after a cut', v[1], '| while lean', v[2], '| episode ends from 0, 234, 600 ->', v[3:])
say('F4', v == (99, 100, 100, 234, 468, 654), 'the counter [7824] waits while the hold after a cut runs, and a second episode ADDS 234 passes, up to 654')
print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
