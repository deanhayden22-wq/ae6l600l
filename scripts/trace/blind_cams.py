#!/usr/bin/env python3
"""Plan row 941, item 1140: what the blind reader called wrong or missing in the large air pump, cam and starter functions, run here.

    python3 scripts/trace/blind_cams.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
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


# C1 hold duty is learned while the target sweeps
def sweep(step, n=120):
    e = mk(u8={0x91F9: 1}, f={0x9288: 40., 0x928C: 40., 0x9280: 40., 0x9284: 40., 0x91C4: 45., 0x91C8: 45., 0x91E0: 3., 0x91E4: 3.})
    for k in range(n):
        t = 10. + step * k
        put(e, f={0x9230: t, 0x9234: t, 0x9238: t, 0x923C: t, 0x9164: t, 0x9168: t, 0x916C: t, 0x9170: t}); go(e, 0x62F08)
    return round(e.read_f32(A(0x9288)), 2)
r = {s: sweep(s) for s in (0., .1, 1., 1.8, 2.5)}
tell('C1', r[0.] > 40.5 and r[.1] == r[1.] == r[1.8] == r[0.] and r[2.5] == 40., f'hold duty after 120 passes by target movement in degrees a pass: {r}')
# C2 / C3 starter
def starter(man, ne=0, n=200):
    e = mk(u8={0x69A9: 0, 0x69AA: 1, 0x65C5: man, 0x65C0: ne, 0x36C6: 1}); on = 0
    e.stub(0x6BC4, r0=0); e.stub(0x6BF0, r0=0)
    for _ in range(n): go(e, 0x5F954); on += e.read_u8(A(0x905A))
    return on
r = [starter(1, 0), starter(0, 0), starter(0, 1)]
tell('C2', r[0] >= 199 and r[1] == 0 and r[2] >= 199, f'starter output on in 200 passes: manual car not in neutral {r[0]}, automatic not in P/N {r[1]}, in P/N {r[2]}')
def second(a9, aa, n=200):
    e = mk(u8={0x69A9: a9, 0x69AA: aa, 0x65C5: 1, 0x9071: 1, 0x905A: 1, 0x9072: 1}, u16={0x9074: 5}); on = 0; e.stub(0xE6E4, r0=0)
    for _ in range(n): go(e, 0x60044); on += e.read_u8(A(0x9070))
    return on
r = [second(0, 1), second(0, 0)]
tell('C3', r[0] == 0 and r[1] > 190, f'second starter output with the equipment bits of this car: on {r[0]} of 200; with both bits 0: {r[1]}')
# C4 air pump ends with air flow
def pump(maf, n=80):
    e = mk(u8={0x8E44: 1, 0x8E45: 1, 0x8E46: 1, 0x65A9: 1, 0x8E66: 0, 0x36F4: 0, 0xA733: 1}, f={0x6624: 2000., 0x63C4: maf, 0x2200: 760., 0x620C: 500.}); e.stub(0xDCE4, r0=0); e.stub(0xE6E4, r0=0); e.stub(0x582AC, r0=0); e.stub(0x281DC, r0=0)
    for k in range(n):
        go(e, 0x5A066); go(e, 0x59C3A)
        if not e.read_u8(A(0x8E46)): return k + 1
    return 0
r = {m: pump(m) for m in (20., 29., 31.)}
tell('C4', r[20.] == r[29.] == 0 and r[31.] > 0, f'air pump off at pass (0 = stays on) by air flow in g/s: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
