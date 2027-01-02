#!/usr/bin/env python3
"""Plan row 958, item 1157: cam and spark driver functions read blind, the points that differed.

    python3 scripts/trace/blind_rest_cams.py"""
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


# K1 the kick on a cam that stays a fixed angle short of its target; both functions run every 16 ms
def kick(err, n=60, ch=0):
    sp, kk, er, out = (0x632A8, 0x63150, 0x9184, 0x92AC) if not ch else (0x63312, 0x631FC, 0x9188, 0x92B0)
    e = mk(u8={0x91F9: 1, 0x91FA: 1}, f={0x6624: 3000., 0x912C: 80., 0x6350: 85.}); v = []
    for _ in range(n): put(e, f={er: err}); go(e, sp); go(e, kk); v.append(round(e.read_f32(A(out)), 2))
    return v
for ch in (0, 1):
    r = {x: kick(x, ch=ch) for x in (4., 8., 12., 13., -13., 20.)}
    tell(f'K{ch + 1}', not any(r[4.] + r[8.] + r[12.]) and r[13.][0] > 0 and not any(r[13.][1:]) and r[-13.][0] < 0 and not any(r[20.][2:]), f'cam {ch}, kick in % duty by pass, error held: ' + '; '.join(f'{k:g} deg: {v[:6]} ... last {v[-1]}' for k, v in r.items()))
# K4 the error growing steadily: how many degrees a pass (16 ms) until the kick comes at all
def ramp(step):
    e = mk(u8={0x91F9: 1}, f={0x6624: 3000., 0x912C: 80.}); hit = 0
    for k in range(12): put(e, f={0x9184: step * k}); go(e, 0x632A8); go(e, 0x63150); hit += e.read_f32(A(0x92AC)) != 0
    return hit
r = {s: ramp(s) for s in (1., 3., 5., 7., 8., 10.)}
tell('K4', not any(r[s] for s in (1., 3., 5., 7.)) and r[8.] > 0, f'passes with a kick, of 12, by growth of the error in degrees a pass: {r}')
# K3 both the error and its fast part must be over 5 degrees; the sign is that of the fast part
def raw(err, fast):
    e = mk(u8={0x91F9: 1}, f={0x6624: 3000., 0x912C: 80., 0x9184: err, 0x92BC: fast}); go(e, 0x63150); return round(e.read_f32(A(0x92AC)), 2)
r = {k: raw(*k) for k in ((8., 8.), (8., 4.), (4., 8.), (8., -8.), (-8., -8.))}
tell('K3', r[8., 8.] > 0 and r[8., 4.] == r[4., 8.] == 0 and r[8., -8.] < 0 and r[-8., -8.] < 0, f'kick by (error, fast part): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
