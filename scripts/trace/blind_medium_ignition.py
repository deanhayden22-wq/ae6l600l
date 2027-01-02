#!/usr/bin/env python3
"""Plan row 950, item 1149: points the blind reading of the injector and ignition functions turned up.

    python3 scripts/trace/blind_medium_ignition.py"""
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


# I1 idle balance: what the 5 s is counted from
def gate(since):
    e = mk(u8={0x8910: 1, 0x65C0: 1, 0x80AE: 0}, u16={0x80AC: since}, f={0x6624: 800., 0x895C: 750., 0x6350: 85.}); e.stub(0x278D2, r0=0); go(e, 0x42A78); return e.read_u8(A(0x8098)) >> 5 & 1
r = {n: gate(n) for n in (600, 625, 626, 3000)}
tell('I1', list(r.values()) == [0, 0, 1, 1], f'idle balance gate on the FIRST pass the idle conditions hold, by passes since the switch bit changed: {r}')
# I2 the second way into the gearbox cut
def cut(torque):
    e = mk(u8={0x5E96: 3, 0x5D85: 1}, f={0x5E64: 5., 0x5E68: torque, 0x6624: 900., 0x6350: 80.}); go(e, 0x3C82E); return e.read_u8(A(0x7D2D)), e.read_f32(A(0x7D24))
r = {t: cut(t) for t in (.5, 1.5)}
tell('I2', r[1.5] == (1, 0.) and r[.5][0] == 0, f'gearbox message 3: [5E68] -> (cut asked, firings of eight kept), at 5 % and 900 rpm: {r}')
# I3 clutch lift request drops with the pedal still closed
def lift(running):
    e = mk(u8={0x64F5: 1, 0x65D0: 1, 0x7EEC: 1, 0x7EED: running, 0x7F07: 1}, f={0x6624: 3000., 0x6634: 0., 0x6350: 85., 0x65FC: 60.}); e.stub(0x22CF4, r0=1); go(e, 0x3EEB2); return e.read_u8(A(0x7EEC))
r = {x: lift(x) for x in (1, 0)}
tell('I3', r == {1: 1, 0: 0}, f'clutch lift request [7EEC] with the pedal closed and rpm no longer rising, by [7EED] = pull still running: {r}')
# I4 learned advance is added at once, whatever IAM is
def adv(iam, n):
    e = mk(u8={0x7BE2: 1, 0x7BE1: 1, 0x7BE0: 1, 0x80C0: n}, f={0x3234: iam, 0x322C: .8, 0x80B8: 0., 0x8258: 5., 0x8260: 5. * iam, 0x6364: 30.}); e.stub(0xBDBCC, r0=0); go(e, 0x42F48); return round(e.read_f32(A(0x80B8)), 2)
r = {(i, n): adv(i, n) for i in (.5, .7, 1.) for n in (10, 60)}
tell('I4', r[1., 10] == .8 and r[1., 60] == 0 and r[.5, 10] == 0, f'term [80B8] with a kept advance of 0.8, by (IAM, count since [7BE2] came on): {r}')
# I5, I6 the retard another unit can ask for
def retard(shift):
    e = mk(u8={0x5DD8: 1, 0x65C5: shift}, f={0x5E64: 5., 0x8258: 5., 0x81EC: 5.}); go(e, 0x41E00); return round(e.read_f32(A(0x803C)), 2)
tell('I5', retard(1) < 0, f'asked retard [803C] with the permit [5DD8] = 1 forced: {retard(1)}; the permit is never given on a manual car (0x014EB6)')
def permit(manual):
    e = mk(u8={0x65C5: manual, 0x5DD8: 1}); go(e, 0x14EB6); return e.read_u8(A(0x5DD8))
tell('I6', permit(1) == 0, f'permit [5DD8] after 0x014EB6 on a manual car: {permit(1)}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
