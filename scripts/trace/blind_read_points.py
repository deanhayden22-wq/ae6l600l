#!/usr/bin/env python3
"""Plan row 953, item 1152: what tonight's blind readers only read, run here.

    python3 scripts/trace/blind_read_points.py"""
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


# S1 the starter has no time limit on this car
def starter(n, man=1):
    e = mk(u8={0x69A9: 0, 0x69AA: 1, 0x65C5: man, 0x65C0: 1, 0x36C6: 1}); on = 0; e.stub(0x6BC4, r0=0); e.stub(0x6BF0, r0=0)
    for _ in range(n): go(e, 0x5F954); on += e.read_u8(A(0x905A))
    return on
r = starter(4000)
tell('S1', r >= 3999, f'starter output on in 4000 passes in a row with the engine not running: {r}')
# S2 the two "cannot give torque" bytes
def cannot(batt=14., ect=80., clutch=1, **k):
    e = mk(u8={**{0x5F95: 1, 0x7448: 1, 0x5DA4: 1, 0x5E25: 1}, **{int(a[1:], 16): v for a, v in k.items()}}, f={0x4130: batt, 0x6350: ect})
    for s, v in ((0x2F8EA, 0), (0x299BC, 0), (0x22CF4, clutch), (0x163A6, 0), (0x164BA, 0)): e.stub(s, r0=v)
    go(e, 0x1511C); return e.read_u8(A(0x5DDF)), e.read_u8(A(0x5DB4)), e.read_u8(A(0x5D9C))
r = {'all well': cannot(), 'battery 7.5 V': cannot(batt=7.5), 'coolant 145 C': cannot(ect=145.), '[5F95] = 0': cannot(x5F95=0), 'automatic': cannot(clutch=0), 'cranking [65C2]': cannot(x65C2=1)}
tell('S2', r['all well'][:2] == (0, 0) and r['battery 7.5 V'][:2] == (1, 1) and r['coolant 145 C'][:2] == (1, 0) and r['automatic'][:2] == (0, 1), f'([5DDF], [5DB4], reasons [5D9C]): {r}')
# S3 stored codes for the dash, four in turn
def shown(rows, lamp=1, test=0, n=8):
    e = mk(); e.stub(0x582AC, r0=0); e.stub(0x5852A, r0=lamp); e.stub(0x58504, r0=test); v = []; cells = {}
    for i in rows: o = 0x9A834 + 20 * i; cells[IMG[o + 2]] = cells.get(IMG[o + 2], 0) | IMG[o + 3]
    for k, b in cells.items(): e.ram_u8(A(0x3B06 + 2 * k), b)
    for _ in range(n): go(e, 0x153D0, max_steps=200000); v.append(e.read_u16(A(0x5D20)))
    return [x & 0x3FFF for x in v], [x >> 14 for x in v]
code = lambda i: int.from_bytes(IMG[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6], 'big') & 0x3FFF
r = {'two stored': shown((1, 20)), 'six stored': shown((1, 5, 20, 60, 80, 100)), 'lamp byte 0': shown((1, 20), lamp=0)}
w = [code(i) for i in (1, 5, 20, 60, 80, 100)]
tell('S3', r['two stored'][0][:4] == [w[0], w[2], 0x3FFF, 0x3FFF] and len(set(r['six stored'][0])) == 4 and set(r['lamp byte 0'][0]) == {0x3FFF}, f'(code, place 0 to 3) in eight passes, 0x3FFF = none: ' + str({k: ([f"{x:04X}" for x in v[0]], v[1]) for k, v in r.items()}))
# S4 the plate pressed against a stop
def stop(duty, move=0., mode=1, n=10):
    lo = duty < 0; e = mk(u8={0x8CA9: mode}, f={0x8D4C: duty, 0x6300: 10., 0x6304: 10., 0x842C: -1. if lo else 99., 0x44B4: -1. if lo else 99., 0x8CE0: 0. if lo else 20.})
    for k in range(n): put(e, f={0x6300: 10. + move * k, 0x6304: 10. + move * k}); go(e, 0x1E816)
    return e.read_u16(A(0x6288)), e.read_u16(A(0x628A))
r = {'closing 97 %': stop(-97.), 'opening 97 %': stop(97.), 'closing 90 %': stop(-90.), 'closing 97 %, plate moving': stop(-97., 2.), '[8CA9] = 0': stop(-97., 0., 0)}
tell('S4', r['closing 97 %'][0] >= 9 and r['closing 97 %'][1] == 0 and r['opening 97 %'] == (0, 9) and not any(r['closing 90 %'] + r['[8CA9] = 0']), f'([6288] closing side, [628A] opening side) after 10 passes: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
