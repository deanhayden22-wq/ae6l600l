#!/usr/bin/env python3
"""Plan rows 959 and 960, item 1158: 71 functions of 0x010000 to 0x01FFFF read blind, the points that differed.

    python3 scripts/trace/blind_cruise_network.py"""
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


# L1 front sensor permit: a stored front sensor code clears it too, while driving
def permit(fault, v=14.):
    e = mk(u8={0x9708: fault}, f={0x4130: v, 0x6350: 85., 0x40C8: 20.}); [go(e, 0x12928) for _ in range(5)]; return e.read_u8(A(0x5C44))
r = {'no code': permit(0), 'front sensor code': permit(1), 'battery 8.5 V': permit(0, 8.5)}
tell('L1', list(r.values()) == [1, 0, 0], f'[5C44], warm engine running, 14 V: {r} (0 = logged AFR is forced to 14.70)')
# L2 compressor: the pedal cut is a level, not a pulse
e = mk(f={0x65FC: 100., 0x6624: 3000.}); v = []
for p in (20.,) * 2 + (80.,) * 4 + (72.,) * 3 + (69.,) * 2: put(e, f={0x64D8: p}); go(e, 0x12198); v.append(e.read_u8(A(0x5BE4)))
tell('L2', v == [0, 0] + [1] * 7 + [0, 0], f'[5BE4] at 100 km/h, pedal 20 20 80 80 80 80 72 72 72 69 69: {v}')
# L3 compressor wait: 255 (no wait) with the switch off; starts at 0 only when rpm falls under 500 with the compressor on
e = mk(u8={0x65C4: 0}, f={0x6624: 800.}); go(e, 0x12432); a = e.read_u8(A(0x5BDE)); put(e, u8={0x65C4: 1, 0x5BE2: 1}); go(e, 0x12432); b = e.read_u8(A(0x5BDE))
put(e, f={0x6624: 400.}); go(e, 0x12432); c = e.read_u8(A(0x5BDE)); put(e, f={0x6624: 800.}, u8={0x5BE2: 0}); [go(e, 0x12432) for _ in range(61)]; d = e.read_u8(A(0x5BDE))
tell('L3', (a, b, c, d) == (255, 255, 0, 61), f'[5BDE]: switch off {a}, just switched on {b}, rpm 400 with the compressor on {c}, 61 passes of 64 ms later {d} (62 needed)')
# L4 kept upper stop of the throttle: a learning step can go over 105.616
def top(measured):
    e = mk(u8={0x628A: 12}, f={0x6300: measured}); w = []
    go(e, 0x1EACA); first = e.read_f32(A(0x2138)); put(e, u8={0x628A: 12}); go(e, 0x1EACA); return round(first, 3), round(e.read_f32(A(0x2138)), 3)
r = {m: top(m) for m in (90., 100., 110., 120.)}
tell('L4', r[120.][1] > 105.62, f'[2138] after the first call (damaged record) and after a learning step, by measured position: {r}')
# L5 coolant cell [217C]: written again at key-off
e = mk(u8={0x65BD: 1, 0x65C2: 1}, f={0x4144: 15.}); go(e, 0x1F6E0); put(e, f={0x217C: 15., 0x4144: 90.}); [go(e, 0x1F6E0) for _ in range(5)]; a = e.read_f32(A(0x217C)); put(e, u8={0x65BD: 0}); go(e, 0x1F6E0); b = e.read_f32(A(0x217C))
tell('L5', (a, b) == (15., 90.), f'[217C]: 15 C before, coolant 90 C, running: {a}; ignition switched off: {b}')
# L6 cruise lamps: both on for the first 3 s of cranking
def lamp(n): e = mk(u8={0x726C: 1, 0x65A9: 1, 0x5FD2: 1}, u16={0x61BE: n}); go(e, 0x1BAB0); return e.read_u8(A(0x61B8)), e.read_u8(A(0x61B9))
r = {n: lamp(n) for n in (0, 374, 376)}; tell('L6', r[0] == r[374] == (1, 1) and r[376] == (0, 0), f'(SET lamp, CRUISE lamp) while cranking, by passes of 8 ms: {r}')
# L7 cruise main switch: high from the 4th pass
e = mk(u16={0x4484: 16}); v = []
for _ in range(5): go(e, 0x1871E); v.append(e.read_u8(A(0x5FD2)))
tell('L7', v == [0, 0, 0, 1, 1], f'[5FD2] by pass with [5FD3] = 1: {v}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
