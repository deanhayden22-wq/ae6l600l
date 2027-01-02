#!/usr/bin/env python3
"""Plan row 940, item 1139: what the blind readers called wrong or missing in the large sensor functions, run here.

    python3 scripts/trace/blind_sensors.py"""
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


# S1 pedal zero, first learning after a memory loss
def pedal(first, n=60):
    e = mk(u8={0x21FE: first, 0x6536: 1, 0x64F4: 1, 0x653A: 1, 0x6539: 1}, u16={0x6534: 20, 0x67EC: 500}, f={0x6490: 5.3, 0x6494: 6.0, 0x64C0: 5.3, 0x6530: 5.3, 0x65FC: 0., 0x4130: 13.5})
    for a, v in ((0x21D4, 5.795), (0x21DC, 6.535), (0x21E4, 6.535), (0x21EC, 6.535), (0x21F4, 0.)): e.ram_f32(A(a), v); e.write(A(a + 4), 4, ~E_bits(v) & 0xFFFFFFFF)
    for _ in range(n): go(e, 0x21416)
    return [round(e.read_f32(A(a)), 3) for a in (0x21D4, 0x21DC, 0x21E4, 0x21EC)]
import struct
E_bits = lambda v: struct.unpack('>I', struct.pack('>f', v))[0]
r = [pedal(0), pedal(1)]
tell('S1', 5.62 < r[0][0] < 5.67 and abs(r[1][0] - 5.7305) < .002, f'pedal zero after one release, never learned before / learned before: {r[0][:2]} / {r[1][:2]}; kept extremes {r[0][2:]} = minima')
# S2 tumble valve position with a sensor fault
def valve(fault, cmd):
    e = mk(u8={0x9719: fault, 0x90BB: cmd}, f={0x6624: 1000., 0x4130: 13.5, 0x21AC: 20., 0x21B4: 20., 0x21BC: 90., 0x21C4: 90.}); go(e, 0x209DC)
    return round(e.read_f32(A(0x6458))), e.read_u8(A(0x647C)), e.read_u8(A(0x647D))
r = [valve(0, 1), valve(1, 1), valve(1, 0)]
tell('S2', r[1] == (100, 0, 1) and r[2] == (0, 1, 0) and r[0][0] == 0, f'valve position, sensor wire at 0 V: no code yet {r[0]}; code stored, last command open {r[1]}, closed {r[2]}')
# S3 gear bytes
def gear(neutral, fault):
    e = mk(u8={0x65C5: 1, 0x65C0: neutral, 0x9704: fault}, f={0x65FC: 60., 0x6624: 3000.}); go(e, 0x23EB8); return e.read_u8(A(0x6810)), e.read_u8(A(0x6811))
r = [gear(0, 0), gear(1, 0), gear(0, 1)]
tell('S3', r == [(3, 3), (6, 0), (6, 0)], f'gear bytes [6810] [6811] at 60 km/h, 3000 rpm: in gear {r[0]}, neutral {r[1]}, speed fault {r[2]}')
# S4 start stumble score
e = mk(u8={0x85D7: 1, 0x6808: 1, 0x65C5: 1, 0x65C0: 1}, u16={0x67EC: 300}, f={0x6350: 20., 0x6354: 20., 0x65FC: 0., 0x895C: 1000., 0x67F8: 1000., 0x620C: 400., 0x6624: 500.})
v = [(go(e, 0x23BA4).read_u16(A(0x67F0)), e.read_u8(A(0x67FD))) for _ in range(5)]
tell('S4', v[0][0] == 300 and v[3][1] == 1 and v[2][1] == 0, f'start stumble, 500 rpm short: score and flag over five passes {v}')
# S5 secondary air sensor: kept pressure and its slow reading, not offsets
e = mk(u8={0x6587: 0, 0x6588: 0, 0x6596: 0}, u16={0x2F80: 400, 0x402E: 36000}, f={0x2210: 700., 0x4108: 760., 0x4130: 13.5, 0x6578: 700.}); e.write(A(0x2214), 4, ~E_bits(700.) & 0xFFFFFFFF); e.ram_u16(A(0x2218), 31775); e.ram_u16(A(0x221A), ~31775 & 0xFFFF)
for _ in range(3000): go(e, 0x22292)
r = round(e.read_f32(A(0x2210)), 1), round(e.read_f32(A(0x6580)), 1)
tell('S5', abs(r[0] - 760) < 1 and abs(r[1] - (300 + 36000 * .0125885)) < 5, f'[2210] follows the pressure of 760 mmHg: {r[0]}; [6580] the slow sensor reading: {r[1]} mmHg')
# S6 reference voltage check: one steady step is enough
def ref(x, v0=2.625):
    e = mk(u8={0x6A84: 1}, f={0x6A74: v0, 0x6A88: v0}); e.write(A(0x6A78), 4, ~E_bits(v0) & 0xFFFFFFFF); e.write(A(0x6A8C), 4, ~E_bits(v0) & 0xFFFFFFFF)
    for a in (0x6A64, 0x6A68, 0x6A6C, 0x6A70): e.ram_f32(A(a), v0)
    e.ram_f32(A(0x8DE8), x)
    for k in range(1, 60):
        go(e, 0x27E34)
        if e.read_u8(A(0x6A97)): return k
    return 0
r = {x: ref(x) for x in (2.625, 2.635, 2.66)}
tell('S6', r[2.625] == r[2.635] == 0 and r[2.66] == 26, f'reference check: fault at call (0 = never) for a steady reading after 2.625 V: {r}')
# S7 catalyst estimate remembers
def cat(seq):
    e = mk(f={0x6624: 2000., 0x6354: 90., 0x6350: 90.}, u16={0x67EE: 60000})
    for p in seq:
        e.ram_f32(A(0x61FC), p)
        for _ in range(1500): go(e, 0x2ACD4)
    return round(e.read_f32(A(0x6B30)))
r = [cat(x) for x in ((300.,), (760., 300.), (760., 250.))]
tell('S7', abs(r[0] - 310) < 3 and abs(r[1] - 450) < 3, f'catalyst estimate after: 300 mmHg since the reset {r[0]}; 760 then 300 {r[1]}; 760 then 250 {r[2]}')
# S8 secondary air line pressure
e = mk(f={0x658C: 800., 0x6590: 740., 0x2200: 760., 0x655C: 770., 0x4108: 770., 0x6624: 2000., 0x6570: 760., 0x6568: 760.}); go(e, 0x21FE0); r = [round(e.read_f32(A(a)), 1) for a in (0x6568, 0x6570)]
tell('S8', r[0] == 770.0, f'[6568] from a highest of 800 and a lowest of 740: {r[0]}; [6570] {r[1]}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
