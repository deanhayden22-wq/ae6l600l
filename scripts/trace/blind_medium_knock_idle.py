#!/usr/bin/env python3
"""Plan row 951, item 1150: points the blind reading of the knock learning, throttle and idle functions turned up.

    python3 scripts/trace/blind_medium_knock_idle.py"""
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


# K1 when a far-off knock cell arms the wipe
def arm(corr, iam, n4=0):
    e = mk(u8={0x829D: 1, 0x8277: 1, 0x829F: n4}, f={0x3234: iam, 0x8258: 8., 0x828C: corr}); hit = []; e.stub(0x46A3A, fn=lambda m: hit.append(1), r0=0); go(e, 0x45DF8); return len(hit)
r = {(c, i): arm(c, i) for c in (-5., 5., -3.) for i in (.2, .5)}
tell('K1', r == {(-5., .2): 0, (-5., .5): 1, (5., .2): 1, (5., .5): 1, (-3., .2): 0, (-3., .5): 0}, f'(correction now, IAM) -> wipe armed: {r}')
r = {i: arm(-1., i, 1) for i in (.25, .35, .65, .75)}
tell('K2', list(r.values()) == [0, 1, 1, 0], f'second way, four or more raised cells: IAM -> armed: {r}')
# K3 the idle pressure regulator acts on every 8th pass only
def reg(fn, clock, out):
    e = mk(u8={0x8910: 1}, u16={0x8912: clock}, f={0x6624: 800., 0x6634: 0., 0x895C: 750., 0x89A0: 300., 0x89AC: 800., 0x89B8: 7., 0x89CC: 7., 0x89D0: 7.}); e.stub(0x22CF4, r0=1); go(e, fn); return any(e.read_f32(A(o)) != 7. for o in out)
r = {(hex(f), c): reg(f, c, o) for f, o in ((0x51D70, (0x89B8,)), (0x51E34, (0x89CC, 0x89D0))) for c in (8, 7, 1)}
tell('K3', all(v == (k[1] == 8) for k, v in r.items()), f'(function, clock [8912]) -> wrote a result: {r}')
def flt(fb):
    e = mk(u8={0x8910: fb}, u16={0x8912: 3}, f={0x42FC: 210., 0x89A0: 200., 0x6624: 800.}); go(e, 0x51B06); return round(e.read_f32(A(0x89A0)), 1)
r = {x: flt(x) for x in (0, 1)}
tell('K4', all(200. < v <= 210. for v in r.values()), f'steadied pressure [89A0] from 200 towards 210 on a pass with clock 3, by idle feedback: {r}')
# K5 pressing the throttle shut at key-off
def shut(plate, last, n=400):
    e = mk(u8={0x8CA3: 1}, f={0x20F4: 10.384, 0x6228: plate, 0x842C: last}); v = []
    for _ in range(n): go(e, 0x55BD8); v.append(round(e.read_f32(A(0x8C7C)), 2))
    return v[0], v[-1]
r = {(p, l): shut(p, l) for p, l in ((22., 20.), (20., 20.), (14., 3.))}
tell('K5', r[22., 20.][0] == r[22., 20.][1] and r[20., 20.][1] == 0 and r[14., 3.] == (13.38, 0.), f'key off, closed stop learned at 10.38: (plate, last target above the stop) -> wanted position at the start and after 400 passes: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
