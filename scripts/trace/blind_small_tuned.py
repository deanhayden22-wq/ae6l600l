#!/usr/bin/env python3
"""Plan row 964, item 1162: 131 small functions of the tuned area read blind, the points that differed.

    python3 scripts/trace/blind_small_tuned.py"""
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


# M1 the one-shot coil byte needs a very HOT engine, not a cold one
def hot(t): e = mk(u8={0x65F6: 1}, f={0x6350: t, 0x4130: 12.}); go(e, 0x3EA62); return e.read_u8(A(0x7E75))
r = {t: hot(t) for t in (-10., 20., 90., 118., 119., 120.)}; tell('M1', list(r.values()) == [0, 0, 0, 0, 1, 1], f'[7E75] with the engine stopped, by coolant C: {r}')
# M2 rear sensor target
def target(b):
    e = mk(u8={0x7941: b}, f={0x6624: 2500., 0x63C4: 20.}); [go(e, 0x35218) for _ in range(300)]; return round(e.read_f32(A(0x78B8)), 3)
r = {b: target(b) for b in (0, 1)}; tell('M2', r[0] == .7 and .67 < r[1] < .69, f'[78B8] in V after 300 calls, by test byte [7941]: {r}')
# M3 0x035DE4 only keeps a counter
def count(b7912, b7951, v):
    e = mk(u8={0x7912: b7912, 0x7951: b7951}, u16={0x7948: 5, 0x7944: v}, f={0x7944: 20. if v else 0., 0x318C: .25}); go(e, 0x35DE4); return e.read_u16(A(0x7948)), e.read_f32(A(0x318C))
r = {'counting': count(1, 0, 20), 'trim not allowed': count(0, 0, 20), 'cleared': count(1, 1, 20)}
tell('M3', r == {'counting': (6, .25), 'trim not allowed': (5, .25), 'cleared': (0, .25)}, f'([7948], [318C]), before (5, 0.25): {r}')
# M4 [7E68]: copy of [2240] only for the first 16 passes, then slow copy of [7E64]
def press(n): e = mk(u16={0x68A0: n}, f={0x2240: 700., 0x7E64: 800., 0x7E68: 750.}); e.stub(0x5CC9A, r0=0); go(e, 0x3E77E); return round(e.read_f32(A(0x7E68)), 1)
r = {n: press(n) for n in (5, 15, 16, 20)}; tell('M4', r[5] == r[15] == 700. and 750 < r[20] < 753, f'[7E68] from 750, [2240] = 700, [7E64] = 800, by pass count: {r}')
# M5 "last start worked" is only cleared while cranking with the ignition on
def last(crank, ign): e = mk(u8={0x726C: crank, 0x65BD: ign, 0x3202: 1}); e.write(A(0x3203), 1, 0xFE); go(e, 0x3EA0C); return e.read_u8(A(0x3202)), e.read_u8(A(0x3203))
r = {(c, i): last(c, i) for c in (0, 1) for i in (0, 1)}; tell('M5', r[1, 1] != r[1, 0] == (1, 0xFE), f'bytes [3202], [3203] by (cranking, ignition): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
