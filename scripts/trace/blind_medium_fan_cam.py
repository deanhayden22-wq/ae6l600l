#!/usr/bin/env python3
"""Plan row 952, item 1151: points the blind reading of the fan, key-off timer and cam functions turned up.

    python3 scripts/trace/blind_medium_fan_cam.py"""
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


# F1 fan step 1: which cell is the limit to go on, which to go off
e = mk(f={0x6350: 80.}); r = []
for c in (80., 93., 95.5, 93., 90.): put(e, f={0x6350: c}); go(e, 0x58E28); r.append((c, e.read_u8(A(0x8E12))))
lim = round(e.read_f32(A(0x8DF8)), 1), round(e.read_f32(A(0x8DF0)), 1)
tell('F1', [x[1] for x in r] == [0, 0, 1, 1, 0] and lim == (95., 91.), f'coolant C -> fan step by coolant [8E12]: {r}; [8DF8], [8DF0] = {lim}')
# F2 rev counter: how much of each new value is taken
def share(pedal_up, kmh, rpm, out_longer=0, since=0):
    e = mk(u8={0x85D7: pedal_up}, u16={0x67EC: 60000, 0x4494: 40000 if out_longer else 5000, 0x9090: since}, f={0x6624: rpm, 0x65FC: kmh, 0x895C: 750., 0x7FBC: 0., 0x6354: 80., 0x9088: 90000.}); e.stub(0x2F8EA, r0=0); go(e, 0x60392)
    return round(e.read_f32(A(0x9080)), 4)
r = {'pedal down': share(0, 50., 2000., 1, 700), 'up, rolling, under idle': share(1, 50., 700.), 'up, standing, 900': share(1, 0., 900.), 'up, rolling, above idle, output behind': share(1, 50., 2000., 1, 700), 'same, neutral switch just moved': share(1, 50., 2000., 1, 100), 'same, output not behind': share(1, 50., 2000., 0, 700)}
tell('F2', list(r.values()) == [1, .005, .125, .05, 1, 1], f'share of each new value [9080]: {r}')
# F3 an early stop of the cold-start air pump
def early(run, before, left):
    e = mk(u8={0x8E46: 0, 0x8E59: 1, 0x8E45: 1}, u16={0x365C: run, 0x3664: 0x0100 * before | (255 - before), 0x3660: run, 0x8E3C: run + left, 0x8E3E: run + left}); go(e, 0x59564); return e.read_u8(A(0x3666)), e.read_u8(A(0x3664))
r = {x: early(*x) for x in ((500, 0, 2000), (500, 1, 2000), (4000, 0, 2000), (500, 0, 20))}
tell('F3', [v[0] for v in r.values()] == [0, 1, 1, 1], f'(passes run, earlier stops, passes left) at a stop -> ([3666] = no more pumping, stops counted): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
