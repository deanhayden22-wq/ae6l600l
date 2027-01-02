#!/usr/bin/env python3
"""Plan row 967, item 1166: 106 small functions of air conditioning, network and cruise read blind, the points that differed.

    python3 scripts/trace/blind_small_air_network_cruise.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
import struct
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



# Q1 bit 2 of the last byte of frame 0x411: on BELOW the resume speed, not above
def below(rpm, cut):
    e = mk(u8={0x7C9D: cut}, f={0x6624: rpm, 0x7C78: 1800., 0x7C6C: 200., 0x6638: 20.}); go(e, 0x15672); return e.read_u8(A(0x5DD9))
r = {c: {n: below(n, c) for n in (900, 1799, 1810, 1830, 1999, 2000, 3000)} for c in (0, 1)}
tell('Q1', r[0] == {900: 1, 1799: 1, 1810: 1, 1830: 1, 1999: 1, 2000: 0, 3000: 0} and r[1] == {900: 1, 1799: 1, 1810: 1, 1830: 0, 1999: 0, 2000: 0, 3000: 0},
     f'[5DD9] with [7C78] = 1800 and [7C6C] = 200, by overrun cut [7C9D] and rpm: {r}')
# Q2 the second cruise wait runs from the START of a resume request
def waits(cell, seq):
    """passes after which the flag is 1, counted from the last change of the input"""
    e = mk(); n = 0
    for v in seq: e.write(A(cell), 1, v); go(e, 0x187F0)
    while not e.read_u8(A({0x6155: 0x5FF5, 0x6157: 0x5FF6}[cell])) and n < 200: go(e, 0x187F0); n += 1
    return n
r = {'[6155] on 20 passes, then off': waits(0x6155, [0] * 60 + [1] * 20 + [0]), '[6155] goes on': waits(0x6155, [0] * 60 + [1]),
     '[6157] goes on': waits(0x6157, [0] * 60 + [1]), '[6157] on 20 passes, then off': waits(0x6157, [0] * 60 + [1] * 20 + [0])}
tell('Q2', list(r.values()) == [38, 0, 38, 18], f'passes until [5FF5] / [5FF6] are 1 again: {r}')
# Q3 flags, not counts
def chan(m): e = mk(u16={0x7D80: m}); go(e, 0x15624); return e.read_u8(A(0x5DDD)), e.read_u8(A(0x5DDE))
r = {bin(m)[2:]: chan(m) for m in (0, 1, 3, 7, 15, 0xFFFF)}
tell('Q3', list(r.values()) == [(0, 0), (0, 0), (0, 1), (0, 1), (1, 0), (1, 0)], f'([5DDD], [5DDE]) by cut mask [7D80]: {r}')
# Q4 own torque sent
def tq(i, cut): e = mk(u8={0x7D10: i, 0x7C68: cut}, f={0x5D50: 100., 0x5D90: 20.}); go(e, 0x14DA8); return e.read_f32(A(0x5DA8))
r = {(i, c): tq(i, c) for i in (8, 4, 2) for c in (0, 1)}
tell('Q4', list(r.values()) == [120., 0., 60., 60., 30., 30.], f'[5DA8] of 120 by ([7D10], any cut [7C68]): {r}')
# Q5 the 120 C air conditioning cut cannot come: 0x012232 runs before it in the same list
def hot(temps, fault=0):
    e = mk(u8={0x7A28: 1, 0x9705: fault}); out = []
    for t in temps: e.write(A(0x6350), 4, struct.unpack('>I', struct.pack('>f', t))[0]); go(e, 0x12232); go(e, 0x1278C); out.append((e.read_u8(A(0x5BE5)), e.read_u8(A(0x5BEA))))
    return out
up = hot([90 + .5 * i for i in range(80)] + [129 - .5 * i for i in range(80)]); ft = hot([80., 125.], 1)
tell('Q5', not any(b for a, b in up) and any(a for a, b in up) and ft == [(1, 0), (1, 0)], f'coolant 90 to 129.5 C and back in 0.5 C steps: [5BE5] on in {sum(a for a, b in up)} of {len(up)} passes, [5BEA] in {sum(b for a, b in up)}; with a coolant sensor code ([9705] = 1) at 80 and 125 C: {ft}')
# Q6 compressor count: what resets it
def cnt(k, *steps):
    e = mk(u8={0x366E: k, 0x5BE2: 1}); e.write(A(0x20AC), 2, 500); e.write(A(0x20AE), 2, 0xFFFF ^ 500)
    for s in steps: e.write(A(0x65BD), 1, s); go(e, 0x12728)
    return e.read_u16(A(0x20AC))
r = {'key-off finished, ignition comes on': cnt(1, 0, 1), 'key-off not finished, ignition comes on': cnt(0, 0, 1)}
tell('Q6', r['key-off finished, ignition comes on'] == 0 and r['key-off not finished, ignition comes on'] == 502, f'[20AC] from 500 after two passes with the compressor on: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
