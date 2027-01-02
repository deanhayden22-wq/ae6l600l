#!/usr/bin/env python3
"""Plan row 966, item 1165: 77 small functions of the sensor area read blind, the points that differed.

    python3 scripts/trace/blind_small_sensor_area.py"""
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


# Q1 P2101: bad passes add up although they are not in a row
def p2101(pattern, n=600):
    e = mk(u8={0x6AB4: 1, 0x65A1: 0}); i = 0
    for i in range(n):
        e.write(A(0x65A1), 1, pattern[i % len(pattern)]); go(e, 0x29CBA)
        if e.read_u16(A(0x2560)) & 0xFF == 1 or e.read_u8(A(0x2560)) == 1: return i + 1
    return None
r = {'bad all the time': p2101([1]), '1 bad, 9 good': p2101([1] + [0] * 9), '1 bad, 100 good': p2101([1] + [0] * 100, 6000), '1 bad, 130 good': p2101([1] + [0] * 130, 6000)}
tell('Q1', r['bad all the time'] == 32 and r['1 bad, 9 good'] == 311 and r['1 bad, 100 good'] and r['1 bad, 130 good'] is None, f'pass of 16 ms at which [2560] is set: {r}')
# Q2 the two reset marks stay
def reset(*causes):
    e = mk()
    for c in causes: e.write(A(0x414C), 1, c); go(e, 0x2A428)
    return e.read_u16(A(0x256A)), e.read_u16(A(0x256C)), e.read_u8(A(0x6B1A)), e.read_u8(A(0x6B1B))
r = {c: reset(*c) for c in ((1,), (2,), (1, 2), (2, 1))}; tell('Q2', all(r[1, 2][:2]) and r[1, 2] == r[2, 1] and r[1,][1] == 0 and r[2,][0] == 0, f'[256A], [256C], [6B1A], [6B1B] after causes: {r}')
# Q3 grams of air since the start: held while cranking and during any cut
def grams(crank, cut):
    e = mk(u8={0x726C: crank, 0x7C68: cut}, f={0x63CC: 20., 0x63D4: 100.}); [go(e, 0x204F8) for _ in range(100)]; return round(e.read_f32(A(0x63D4)) - 100, 1)
r = {'running': grams(0, 0), 'cranking': grams(1, 0), 'cut [7C68] = 1': grams(0, 1)}
tell('Q3', 60 < r['running'] < 68 and r['cranking'] == r['cut [7C68] = 1'] == 0, f'[63D4] grams added in 100 passes of 32 ms at 20 g/s: {r}')
# Q4 0x021F90 averages as the key-off state goes back to 0, not at key-off
def mean(now, before):
    e = mk(u8={0x8E98: now, 0x6597: before, 0x6595: 0}, f={0x6578: 700., 0x4108: 760.}); go(e, 0x21F90); return round(e.read_f32(A(0x6578)), 1), e.read_u8(A(0x6595))
r = {(n, b): mean(n, b) for n, b in ((0, 0), (1, 0), (1, 1), (0, 1), (0, 2))}
tell('Q4', r[0, 1] == r[0, 2] == (730., 1) and r[0, 0] == r[1, 0] == r[1, 1] == (700., 0), f'([6578] from 700 with [4108] = 760, done flag [6595]) by ([8E98] now, before): {r}')
#MORE
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
