#!/usr/bin/env python3
"""Plan row 955, item 1154: 49 medium sensor functions read blind, the points that differed.

    python3 scripts/trace/blind_medium_sensors.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
import glob
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk(u8=(), u16=(), f=(), lo=0x2100, hi=0xA800):
    """fresh machine: memory 0, then the given cells"""
    e = E.Emu(IMG); e.init[:] = b'\x01' * len(e.init)
    for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    put(e, u8, u16, f); return e


def put(e, u8=(), u16=(), f=()):
    for a, v in dict(u8).items(): e.ram_u8(A(a), v)
    for a, v in dict(u16).items(): e.ram_u16(A(a), v)
    for a, v in dict(f).items(): e.ram_f32(A(a), float(v))


def go(e, a, **k): e.steps = 0; e.call(a, **k); return e


# X1 the pedal block at a start
e = mk(f={0x4118: 15.5, 0x411C: 16.5, 0x21D4: 12.25, 0x21DC: 13.25}); go(e, 0x2121C); F = lambda c: round(e.read_f32(A(c)), 3)
r = {c: F(int(c, 16)) for c in ('64C0', '6490', '64C4', '6494', '64CC', '64C8')}
tell('X1', r['64C0'] == r['6490'] == 15.5 and r['64C4'] == r['6494'] == 16.5 and r['64CC'] == .84 and r['64C8'] == .28, f'live readings 15.5 / 16.5, kept zeros 12.25 / 13.25: {r}')
# X2 front sensor flags
def front(read, ohm=45., n=3, pre=0):
    e = mk(u8={0x6557: pre}, f={0x77C8: 1., 0x6540: read, 0x40C8: ohm}, u16={0x67EC: 900}); e.stub(0x297E0, r0=0); e.stub(0x297F0, r0=0)
    for _ in range(n): go(e, 0x21B64)
    return {c: e.read_u8(A(int(c, 16))) for c in ('6557', '6553', '6558', '6552')}
r = {'reading on target, 45 ohm': front(1.), 'reading 0.03 off target, 45 ohm': front(1.03), 'back on target after that': front(1., pre=1), '30 ohm': front(1., 30.)}
tell('X2', [v['6557'] for v in r.values()][:3] == [0, 1, 1] and [v['6553'] for v in r.values()][:3] == [0, 1, 1] and r['30 ohm']['6552'] == r['30 ohm']['6558'] == 1, str(r))
# X3 tumble valve ends at key-on
def ends(flag, n=3):
    e = mk(u8={0x21CE: flag, 0x21D0: flag}, f={0x21AC: 20., 0x21B4: 20., 0x21BC: 130., 0x21C4: 130.})
    for _ in range(n): go(e, 0x20E6A)
    return [round(e.read_f32(A(c)), 1) for c in (0x21AC, 0x21BC)]
r = [ends(0), ends(1)]
tell('X3', r[0] == [20., 130.] and r[1] == [21.7, 120.8], f'(closed end, open end) from 20 / 130 after three key-ons in a row: marks [21CE], [21D0] clear {r[0]}; set once {r[1]}')
# X4 "pedal moving down" is a latch
e = mk(f={0x4118: 40., 0x411C: 40., 0x6490: 40., 0x6494: 40.}); e.stub(0x717B2, r0=0); v = []
def ped(x, n):
    for _ in range(n): put(e, f={0x4118: x, 0x411C: x}); go(e, 0x21338)
    return e.read_u8(A(0x6537))
r = {'steady': ped(40., 5), 'down to 20': ped(20., 3), 'steady at 20 for 1000 passes': ped(20., 1000), 'up to 40': ped(40., 6)}
tell('X4', list(r.values()) == [0, 1, 1, 0], f'[6537]: {r}')
# X5 wide open: how far, and the other conditions
def wide(rpm, plate, est=760., mp=740., fault=0, n=65):
    e = mk(f={0x6624: rpm, 0x62DC: plate, 0x2240: est, 0x620C: mp, 0x6350: 80.}); e.stub(0x29AA0, r0=fault)
    for _ in range(n): go(e, 0x24EE8)
    return e.read_u8(A(0x68B5))
need = lambda rpm: next((p for p in range(int(rpm / 120) + 5, 100) if wide(rpm, float(p), est=700., mp=760.)), None)
r = {n: need(n) for n in (2000., 4000., 6000.)}; s = [wide(4000., 60., 760., 760.), wide(4000., 60., 760., 600.), wide(4000., 60., 760., 760., 1)]
tell('X5', r == {2000.: 25, 4000.: 43, 6000.: 58} and s == [1, 0, 0], f'first whole per cent of plate that counts, by rpm: {r}; manifold equal to the estimate, 160 mmHg under it, fault byte: {s}')
# X6 coasting: only with a low estimate
def coast(est, kmh=50., gear=4, n=200):
    e = mk(u8={0x6810: gear, 0x6254: 1}, f={0x65FC: kmh, 0x2240: est})
    for _ in range(n): go(e, 0x250FC)
    return e.read_u8(A(0x68B8))
r = {'estimate 700': coast(700.), 'estimate 740': coast(740.), '90 km/h': coast(700., 90.), '1st gear': coast(700., 50., 1)}
tell('X6', list(r.values()) == [1, 0, 0, 0], f'[68B8]: {r}')
# X7 "catalyst hot": one long cut blocks it, 90 s hot frees it; one pass is 0.512 s
def hot(seq):
    e = mk(); out = []
    for cut, rel, temp, n in seq:
        e.stub(0x3AB20, r0=cut); k = 0; first = None
        for k in range(n):
            put(e, u8={0x85D7: rel}, f={0x6B30: temp}); go(e, 0x2B0D0); x = e.read_u8(A(0x6B62))
            if first is None and out and x != out[-1][0]: first = k + 1
        out.append((x, first))
    return out
r = {'hot, no cut, first pass': hot([(0, 0, 500., 1)]), 'ten cuts of 20 s': hot([(0, 0, 500., 5)] + [(1, 0, 500., 39), (0, 0, 500., 1)] * 10)[-1], 'one cut of 26 s after 3 s hot, then hot': hot([(0, 0, 500., 5), (1, 0, 500., 51), (0, 0, 500., 300)])[1:], 'the same after 100 s hot': hot([(0, 0, 500., 200), (1, 0, 500., 51), (0, 0, 500., 300)])[1:]}
v = list(r.values()); tell('X7', v[0][0][0] == 1 and v[1][0] == 1 and v[2][0][0] == 0 and v[2][1][0] == 1 and 100 < v[2][1][1] < 140 and v[3][1][1] == 1, f'([6B62], pass of its change): {r}')
# X8 [9724] without any code
def b9724(x):
    e = mk(u8={0x24F6: x}); e.steps = 0; e.call(0x28210, max_steps=400000); return e.read_u8(A(0x9724))
r = [b9724(0), b9724(1)]
tell('X8', r == [0, 1], f'[9724] with no stored code: [24F6] = 0 -> {r[0]}, [24F6] = 1 -> {r[1]}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
