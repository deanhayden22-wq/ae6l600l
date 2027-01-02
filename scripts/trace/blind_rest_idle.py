#!/usr/bin/env python3
"""Plan row 957, item 1156: idle, torque and throttle functions read blind, the points that differed.

    python3 scripts/trace/blind_rest_idle.py"""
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


# J1 extra idle air while cranking: which tables a manual car reads
def crank(ect, kind, cruise, man=1):
    e = mk(u8={0x65C5: man, 0x72A1: kind, 0x90BE: cruise}, f={0x6350: ect}); e.stub(0x2F8EA, r0=1); used = []
    go(e, 0x53CEA); return round(e.read_f32(A(0x8AEC)), 2)
T_ = (-20., 0., 20., 50., 80., 90.)
r = {n: [crank(t, *k) for t in T_] for n, k in {'manual, normal start, cruise maps': (0, 1), 'manual, normal start, other maps': (0, 0), 'manual, repeated start': (1, 1), 'NOT manual, normal start': (0, 1, 0), 'NOT manual, repeated start': (1, 1, 0)}.items()}
v = list(r.values()); tell('J1', v[0] == [11., 5., 3., 1.75, 2.75, 2.75] and v[2][0] == 6.5 and v[3][3] == 2.5, f'[8AEC] at {T_} C: {r}')
# J2 a change in a table of the other gearbox does nothing
def patched(rec, man=1):
    p = int.from_bytes(IMG[rec + 8:rec + 12], 'big'); img = bytearray(IMG); img[p:p + 32] = b'\x40\x00' * 16; out = []
    for c, k in ((0, 0), (1, 0), (1, 1)):
        e = E.Emu(bytes(img)); [e.write(A(a), 4, 0) for a in range(0x6000, 0x9100, 4)]; e.stub(0x2F8EA, r0=1)
        for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
        put(e, u8={0x65C5: man, 0x72A1: k, 0x90BE: c}, f={0x6350: 20.}); go(e, 0x53CEA); out.append(round(e.read_f32(A(0x8AEC)), 2) != crank(20., k, c, man))
    return any(out)
r = {f'0x{a:06X}': patched(a) for a in (0xAED48, 0xAED5C, 0xAED98, 0xAED70, 0xAED84, 0xAEDAC)}
tell('J2', list(r.values()) == [False] * 3 + [True] * 3, f'does an edit of the table change the air on a manual car: {r}')
# J3 the warmth-by-speed term: falls under 11, holds to 19, rises from 20 km/h
import desc_types
t = desc_types.read_table(IMG, 0xAEF3C); print('      table 0x0AEF3C by km/h:', t)
# J4 fault tests allowed: [8CAA] needs ignition too
def allow(v, ign):
    e = mk(u8={0x65A9: ign}, f={0x63B0: v}, u16={0x8C98: 60000}); go(e, 0x56502, max_steps=20000); return e.read_u8(A(0x8CAA)), e.read_u8(A(0x8CAC))
r = {(v, i): allow(v, i) for v in (5.5, 12.) for i in (0, 1)}
tell('J4', r[12., 1] == (1, 1) and r[12., 0] == (0, 1) and r[5.5, 1] == (0, 0), f'([8CAA], [8CAC]) by (battery, ignition): {r}')
# J5 how long the extra air of a manual car stays, engine at its idle target (as check A2 of item 284, but with [65C5] = 1)
def fade(ect):
    e = mk(u8={0x65C5: 1, 0x90BE: 1}, f={0x6350: ect, 0x6354: min(ect, 40.), 0x6624: 200., 0x895C: 1200.}); e.stub(0x2F8EA, r0=1); go(e, 0x53BFC); a0 = e.read_f32(A(0x8AE4))
    e.stub(0x2F8EA, r0=0); put(e, f={0x6624: 2000.}); half = low = None
    for n in range(1, 4000):
        put(e, u16={0x67EC: n}); go(e, 0x53C16); v = e.read_f32(A(0x8AE4))
        if half is None and v <= a0 / 2: half = round(n * .008, 1)
        if v < .1: low = round(n * .008, 1); break
    return round(a0, 2), half, low
r = {t: fade(t) for t in (-10., 20., 50., 90.)}
tell('J5', all(v[1] and v[2] for v in r.values()), f'(air at the start, half after s, under 0.1 after s) by coolant C: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
