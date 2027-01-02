#!/usr/bin/env python3
"""Plan row 965, item 1164: 150 small functions of idle, throttle, torque and cams read blind, the points that differed.

    python3 scripts/trace/blind_small_idle.py"""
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


# P1 network codes: setting and clearing are not under the same conditions
def net(volt, crank, wait):
    e = mk(u8={0x65AE: crank, 0x5DBC: wait, 0x95D8: 9, 0x95D9: 9}, f={0x4130: volt}); e.stub(0x584BE, r0=1); e.stub(0x22F92, r0=0); go(e, 0x6D222); return e.read_u8(A(0x95D8)), e.read_u8(A(0x95D9))
r = {'12 V': net(12., 0, 0), '10 V': net(10., 0, 0), 'cranking': net(12., 1, 0), '[5DBC] = 1': net(12., 0, 1)}
tell('P1', r == {'12 V': (1, 1), '10 V': (0, 1), 'cranking': (0, 1), '[5DBC] = 1': (0, 0)}, f'(may set [95D8], may clear [95D9]): {r}')
# P2 starter given up after 63 passes without a pulse, but not while byte [96A0] is 1
def starter(b):
    e = mk(u8={0x65C2: 1, 0x96A0: b, 0x8DEC: 0, 0x8DED: 0}); n = 0
    while n < 100: go(e, 0x5FE08); n += 1; 
    return e.read_u8(A(0x905D)), e.read_u16(A(0x9064))
r = {b: starter(b) for b in (0, 1)}; tell('P2', r == {0: (1, 100), 1: (0, 0)}, f'([905D], count [9064]) after 100 passes of cranking without a pulse, by [96A0]: {r}')
# P3 cam error: at a sign change only the slow part is cleared
def cam(err, last): e = mk(f={0x9184: err, 0x92D8: last, 0x92C4: 1., 0x92BC: 3.}); go(e, 0x632A8); return round(e.read_f32(A(0x92C4)), 3), round(e.read_f32(A(0x92BC)), 3)
r = {'same sign': cam(4., 4.), 'sign change': cam(-4., 4.)}; tell('P3', r['sign change'] == (0., 3.) and abs(sum(r['same sign']) - 4) < .01, f'(slow [92C4], fast [92BC]), before (1, 3), error 4 or -4: {r}')
# P4 "lagged copy of lambda" has no lag
def lam(x): e = mk(f={0x654C: x, 0x93D0: 1.}); go(e, 0x68C62); return round(e.read_f32(A(0x93D0)), 3)
r = {x: lam(x) for x in (.7, .9, 1.3, 2.5)}; tell('P4', r == {.7: .75, .9: .9, 1.3: 1.3, 2.5: 2.}, f'[93D0] after one call from 1.0, by [654C]: {r}')
# P5 second radiator fan: how many passes after the request
def fan(level, first=0):
    e = mk(u8={0x8E06: first}); e.stub(0x281DC, r0=0)
    for _ in range(200 if first else 0): go(e, 0x58F08)
    e.write(A(0x8E06), 1, level); s = []
    for _ in range(120): go(e, 0x58F08); s.append(e.read_u8(A(0x8E09)))
    e.write(A(0x8E06), 1, 0); go(e, 0x58F08); return s[0], s.index(level) + 1, e.read_u8(A(0x8E09))
r = {'both asked, fans off': fan(2), 'both asked, one on for long': fan(2, 1)}
tell('P5', r['both asked, fans off'][0] == 1 and 90 < r['both asked, fans off'][1] < 100 and r['both asked, one on for long'][1] == 1 and r['both asked, fans off'][2] == 0, f'(output [8E09] at pass 1, pass at which 2 comes, output one pass after the request ends): {r}')
#MORE
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
