#!/usr/bin/env python3
"""Plan row 947, item 1145: points the blind reading of the large fault-test functions turned up.

    python3 scripts/trace/blind_faults.py"""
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


def cell(o): return struct.unpack('>I', IMG[o:o + 4])[0]


import struct
REC = lambda n: (0xADAC + IMG[0x9A834 + 20 * n + 2], IMG[0x9A834 + 20 * n + 3])


# F1 misfire sign A: needs manifold pressure while driving
def sign(rpm, press, kmh=60., manual=1):
    e = mk(u8={0xA176: 1, 0xA164: 1, 0xA165: 1, 0xA160: 0}, f={0x65FC: kmh, 0x620C: press, 0xA198: rpm, 0x98F8: 50., 0x9900: -50.}); e.stub(0x22CEA, r0=manual); go(e, 0x78446); return e.read_u8(A(0xA21E)) & 1
def least(rpm): return next((p for p in range(150, 900, 2) if sign(rpm, float(p))), None)
r = {n: least(float(n)) for n in (900, 1500, 2500, 4000, 6000)}; r['standing still, 900'] = least(900.) if sign(900., 150., kmh=0.) == 0 else 'any pressure'
tell('F1', all(isinstance(r[n], int) and 240 < r[n] < 520 for n in (900, 1500, 2500, 4000, 6000)) and r['standing still, 900'] == 'any pressure', f'misfire sign A counts from this manifold pressure (mmHg absolute) up, by rpm: {r}')
# F2 crank learning: samples carry over; the count is the length of a round
def store(left, spoiled=0):
    e = mk(u16={0x9FAC: left}, u8={0xA16A: spoiled, 0xA01E + 5: 20, 0xA01E + 6: 30}, f={0x6624: 3000., 0x63F8: 1., 0x9A94 + 24: 2.})
    for a in (0x317C, 0x3190, 0x7C81A): e.stub(a, r0=0)
    go(e, 0x7B05A); return e.read_u8(A(0xA01E + 5)), e.read_u8(A(0xA01E + 6)), e.read_u16(A(0x9FAC)), round(e.read_u16(A(0x25CC + 24)) * .0152588 - 500, 1)
r = {'round not over': store(7), 'round over': store(0), 'round over, spoiled': store(0, 1)}
tell('F2', r['round not over'][:3] == (20, 30, 7) and r['round over'] == (20, 0, 31, 2.0) and r['round over, spoiled'][:3] == (0, 0, 31), f'crank learning, samples in a cell with 20 / with 30, steps left, kept value: {r}')
# F3 front sensor: fuel side, not sensor side
def side(a, b): e = mk(u8={0x94B1: 1}, f={0x950C: a, 0x9510: b}); go(e, 0x69B10); return e.read_u8(A(0x94B4))
tell('F3', (side(1.1, 1.0), side(.9, 1.0)) == (0, 1), '[94B4] compares the fuel step [950C] (copy of [76DC]) with its middle [9510] (copy of [76D8]): above 0, below 1')
# F4 the allowance by rpm and air flow is added to the delay
def delay(rpm, flow, n=20):
    e = mk(u8={0x94B1: 1, 0x94A4: 9, 0x94B3: 1}, f={0x93FC: 1., 0x93F8: 1., 0x93F4: .95, 0x9424: 1., 0x9428: 1., 0x9434: flow, 0x9438: rpm, 0x942C: flow}, u16={0x948C: n}); go(e, 0x6A2E0); return e.read_u16(A(0x9492)), e.read_u16(A(0x9494))
r = {k: delay(*k) for k in ((1500., 12.), (2500., 20.), (4000., 40.))}
tell('F4', all(b == a + 20 for a, b in r.values()) and any(a for a, b in r.values()), f'front sensor delay of 20 passes plus the table 0x0ABED0, by (rpm, g/s): (table, sum) {r}')
# F5 every kept throttle fault byte has its code
def code(c):
    e = mk(u8={c: 1}); out = []; e.stub(0x9ED90, fn=lambda m: out.append(m.R[4] if hasattr(m, 'R') else m.r[4])); e.stub(0x9EDEC, r0=0); go(e, 0x707A8); return out
L = [0x2508, 0x2E38, 0x2560, 0x2E3C, 0x2E3E, 0x2F48, 0x2EB8, 0x2E2C, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x30B0, 0x249C, 0x249E, 0x24A0, 0x24A2, 0x2498, 0x2E28, 0x2E24, 0x2540, 0x30BC, 0x2570, 0x233C, 0x307C, 0x2EB0, 0x2F1C, 0x2F1E, 0x2F44, 0x2F46]
r = {c: code(c) for c in L + [0x96B0]}
tell('F5', all(len(v) == 1 for v in r.values()), f'{len(L)} kept bytes and [96B0] each store one code; [2EB0] {r[0x2EB0]}, [96B0] {r[0x96B0]}, {len({v[0] for v in r.values() if v})} different codes')
# F6 P0131: one pin low, or the two pins nearly equal
def pins(a, b, batt=12., n=60):
    e = mk(u8={0x5C44: 1}, u16={0x4056: a, 0x403E: b}, f={0x40D0: batt}); out = []
    for x in (0x582D2, 0x584C8): e.stub(x, r0=1)
    e.stub(0x9ED90, fn=lambda m: out.append(m.R[4] if hasattr(m, 'R') else m.r[4])); e.stub(0x9EDEC, r0=0)
    for _ in range(n): go(e, 0x6C00A)
    return sorted(set(out))
r = {'usual 33000 / 26000': pins(33000, 26000), 'first low 12000 / 26000': pins(12000, 26000), 'equal 30000 / 29000': pins(30000, 29000)}
tell('F6', r['usual 33000 / 26000'] == [] and r['equal 30000 / 29000'] == r['first low 12000 / 26000'] == [42], f'front sensor pins, record stored (42 = P0131): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
