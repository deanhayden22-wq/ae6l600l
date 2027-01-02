#!/usr/bin/env python3
"""Plan row 942, item 1141: what the blind readers called wrong or missing in the large boost, network and cruise functions, run here.

    python3 scripts/trace/blind_boost_cruise.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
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


import struct
fb = lambda v: struct.unpack('>I', struct.pack('>f', float(v)))[0]


def keep(e, a, v): e.write(A(a), 4, fb(v)); e.write(A(a + 4), 4, ~fb(v) & 0xFFFFFFFF)


def quiet(e):
    for s in (0xE6E4, 0x9ED90, 0x9EDEC, 0x9A0C0, 0x9A0E6): e.stub(s, r0=0)
    e.stub(0x5EA4, r0=1)          # mailbox read: no new message
    return e


# N1 silent unit is counted but not stored
e = quiet(mk(u8={0x5E42: 1, 0x5F00: 0}, f={0x4130: 13.5, 0x6624: 2000.}))
for _ in range(70): go(e, 0x17AB8)
a = e.read_u8(A(0x5F50)), e.read_u8(A(0x5F51)), e.read_u8(A(0x5F4A)); put(e, {0x5F00: 1}); go(e, 0x17AB8); b = e.read_u8(A(0x5F4A))
tell('N1', a == (70, 70, 0) and b == 1, f'silent cruise unit, no unit fitted: counts and fault byte after 70 passes {a}; on the first pass with the unit byte set: {b}')
# N2 low battery leaves the sender bytes at 1
r = []
for v in (8.0, 13.5):
    e = quiet(mk(u8={0x5E42: 1, 0x5F58: 0 if v < 9 else 1}, f={0x4130: v})); go(e, 0x17F1C); r.append([e.read_u8(A(0x5F95 + i)) for i in range(6)])
tell('N2', r == [[1, 1, 0, 0, 0, 0], [0] * 6], f'bytes [5F95]..[5F9A]: battery at 8 V {r[0]}, frames lost {r[1]}')
# N3 cruise speed update every fourth call
e = quiet(mk(u8={0x5F96: 1}, f={0x5FA0: 90., 0x6624: 3000.})); n = []; last = 0.
for k in range(1, 17):
    go(e, 0x18DC0); v = e.read_f32(A(0x5FFC))
    if v != last: n.append(k)
    last = v
tell('N3', len(n) >= 3 and {b - a for a, b in zip(n, n[1:])} == {4}, f'cruise speed changes on calls {n}')
# N4 added torque step repeats while the integral is short
e = quiet(mk(u8={0x6155: 1, 0x6129: 1, 0x5FC0: 4}, f={0x5FFC: 60., 0x61B0: 70., 0x6094: 12., 0x6080: 0., 0x6054: 0.})); r = []
for i in (0., 3., 6., 3.9, 4.1): put(e, f={0x6080: i}); go(e, 0x19720); r.append(round(e.read_f32(A(0x6098)), 2))
tell('N4', r[0] > 0 and r[3] == r[0] and r[1] == r[0] and r[2] == r[4] == 0, f'step [6098] with road load 12 and the integral at 0, 3, 6, 3.9, 4.1, target unchanged: {r}')
# N5 resume climb needs no button
e = quiet(mk(u8={0x6155: 1, 0x6157: 1, 0x6159: 1}, f={0x5FFC: 80., 0x613C: 300.})); keep(e, 0x20CC, 110.); go(e, 0x1AB1A); put(e, {0x6157: 0}); r = []
for v in (80., 95., 107., 108.): put(e, f={0x5FFC: v}); go(e, 0x1AB1A); r.append(e.read_u8(A(0x6158)))
tell('N5', r == [1, 1, 0 if r[2] == 0 else 1, 0], f'[6158] after one resume press, no button held, set speed 110, car at 80, 95, 107, 108 km/h: {r}')
# N6 ramps of the cruise target
def ramp(p, t, v, n):
    e = quiet(mk(u8={0x6155: 1}, f={0x5FFC: v, 0x61B0: p})); keep(e, 0x20C4, t); keep(e, 0x20CC, t); o = []
    for _ in range(n): go(e, 0x1B828); o.append(round(e.read_f32(A(0x61B0)), 1))
    return o
u, d = ramp(80, 100, 80, 5), ramp(100, 80, 100, 33)
tell('N6', u == [82., 82.2, 82.4, 82.6, 82.8] and d[0] == 97. and d[32] == 91., f'cruise target going up {u}; going down by pass 1, 17, 33: {d[0]}, {d[16]}, {d[32]}')
# N7 where the reason of a drop-out goes
import emu_cruise_off_reasons as O
r = {}
for name, b in (('brake', {0x5FCD: 1}), ('resume with no set speed', {})):
    e = O.mk(); e.stub(0x22CF4, r0=1)
    put(e, {0x6155: 1, 0x5FC0: 4}, f={0x5FFC: 90., 0x6624: 2500., 0x6134: 37., 0x6138: 144.}); keep(e, 0x20CC, 100. if b else 0.)
    put(e, {0x5FCA: 1, 0x5FD2: 1}); O.run(e); put(e, {**b, 0x6155: 0} if b else {0x615E: 1}); r[name] = [f'{x:02X}' for x in O.run(e)[:3]], e.read_u8(A(0x20DA))
tell('N7', r['brake'][0][0] == '40' and r['resume with no set speed'][0][1] == '08' and all(x[1] == 0 for x in r.values()), f'[61CC] [61CD] [61CE] and [20DA]: {r}')
# N8 manifold pressure mean is half of highest plus lowest
e = quiet(mk(f={0x6214: 300., 0x6218: 500., 0x42FC: 410., 0x6624: 2000., 0x63F8: .5})); e.stub(0x297D0, r0=0); e.stub(0x2F8EA, r0=0); go(e, 0x1CF80)
r = [round(e.read_f32(A(a))) for a in (0x61FC, 0x6214, 0x6218)]
tell('N8', r == [400, 410, 410], f'[61FC] from extremes 300 and 500 with 410 now: {r[0]}; both extremes restart at {r[1:]}')
# B1 heater of the front sensor: a loop on the sensor's resistance
def heat(ohm):
    e = quiet(mk(u8={0x5C44: 1, 0x5C6C: 0, 0x5C6D: 0}, f={0x5C50: 75., 0x5C54: 1., 0x5C58: 40., 0x5C14: 40., 0x5C4C: ohm})); d = []
    for _ in range(60): go(e, 0x12B16, regs={4: 0x63608}, fregs={4: 30., 5: ohm}); d.append(round(e.read_f32(A(0x5C14)), 1))
    return d
r = {o: heat(o)[-1] for o in (20., 31., 45.)}
tell('B1', r[20.] == 0 and r[45.] > r[31.] > 0, f'heater duty after 60 passes by sensor resistance in ohm (target 31): {r}')
# B2 tumble valve motor: [5C75] is a "do not judge" byte
r = {}
for n in (0, 10, 19, 20, 24):
    e = quiet(mk(u8={0x5C74: 1, 0x5C87: 1}, u16={0x5C8A: n})); e.mmio(0xFFFFF74E, 0); go(e, 0x13534); r[n] = e.read_u8(A(0x5C75))
tell('B2', r == {0: 0, 10: 0, 19: 0, 20: 1, 24: 1}, f'[5C75] by motor on-time of 24: {r}')
# B3 indicator bit of frame 0x600
def lamp(kmh, n=25):
    e = quiet(mk(u8={0x5D24: 20, 0x65C5: 1, 0x65BD: 1, 0x5EDE: 1}, f={0x65FC: kmh, 0x6624: 2000., 0x63F8: .3, 0x64D8: 10.})); o = []
    for _ in range(n): go(e, 0x15AD2); o.append(e.read_u8(A(0x5D84)))
    return o.index(1) + 1 if 1 in o else 0, e.read_u8(A(0x5D24))
r = lamp(80.), lamp(130.)
tell('B3', 18 <= r[0][0] <= 22 and r[1] == (0, 20), f'indicator bit comes on at pass (0 = never), count left: 80 km/h {r[0]}, 130 km/h {r[1]}')
# B4 pedal cut of the A/C compressor only after it has run 2 s
def cut(n):
    e = quiet(mk(u8={0x5BE3: 1, 0x5BE4: 1, 0x5BFA: n, 0x5BE5: 0}, u16={0x67EC: 5000, 0x5BDA: 500}, f={0x64D8: 90., 0x65FC: 50.})); e.stub(0x297A0, r0=0); go(e, 0x1229E); return e.read_u16(A(0x5BDA))
r = {n: cut(n) for n in (5, 20, 40)}
tell('B4', r[5] > 400 and r[20] > 400 and r[40] < 5, f'pedal to 90 %: cut timer [5BDA] (0 = cut starts) with the compressor on for 5, 20, 40 passes of 64 ms: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
