#!/usr/bin/env python3
"""Emulation checks for the injector pulse placing 0x009B2C / 0x009A72 / 0x009C38 / 0x009D48 / 0x009DEE (item 336)."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
F = lambda e, a, v: e.write(A(a), 4, T.f2b(float(v)))


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


class Inj:
    """Crank at a steady speed; one count of the channel timer = 4 us."""
    def __init__(s, rpm, lat=0):
        e = s.e = T.machine(C); plain = e.write
        for a in list(range(0xFFFFF440, 0xFFFFF44C, 2)) + list(range(0xFFFFF640, 0xFFFFF648, 2)) + [0xFFFFF666, 0xFFFFF66A, 0xFFFFF66C]: e.mmio(a, 0)
        e.write = lambda a, n, v: e.mmio(a, v & 0xFFFF) if a in e.mmios else plain(a, n, v)
        s.rpm = rpm; s.dpc = rpm * 6 * 4e-6
        for a in range(0x4280, 0x4300, 4): e.write(A(a), 4, 0)
        for f in (0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(f, r0=0)
        s.mask = 0; e.stub(0xE6E4, fn=lambda m: setattr(s, 'mask', (s.mask | (m.R[5] & 0xFFFF)) if m.R[6] else (s.mask & ~m.R[5])))
        e.write(A(0x4280), 4, lat); s.deg = 0.; s.now(0.)

    def now(s, deg):
        e = s.e; s.deg = deg; half = int(30 / s.rpm * 4e6)
        e.write(A(0x4158), 4, half); e.write(A(0x4154), 4, half // 6); s.cnt = (int(deg / s.dpc) + 1000) & 0xFFFFFFFF
        e.write(A(0x416C), 4, s.cnt << 4 & 0xFFFFFFFF); F(e, 0x4168, deg % 720); e.mmio(0xFFFFF440, s.cnt & 0xFFFF)

    def call(s, f, r4=0, r5=0, r6=0, fr4=0.):
        s.e.steps = 0; s.e.call(f, regs={4: r4, 5: r5 & 0xFFFFFFFF, 6: r6}, fregs={4: fr4})

    st = lambda s, o: s.e.read(A(0x4284 + o), 1)

    def armed(s):
        """(start degree, end degree) as programmed in the timer registers"""
        at = s.e.read(0xFFFFF444, 2); d = (at - s.cnt) & 0xFFFF
        d = d - 65536 if d > 40000 else d
        w = s.e.read(0xFFFFF640, 2)
        return s.deg + d * s.dpc, s.deg + (d + w) * s.dpc

    def steps(s, to):
        while s.deg < to and s.st(23):
            s.now(s.deg + 30); s.call(0x9A14)
        return s


def place(rpm, us, end, flag=0, lat=0):
    i = Inj(rpm, lat); i.call(0x9B2C, 0, int(us * 4), flag, end); i.steps(end + 60); return i


def main():
    same = all(b[0x9860:0xA592] == C[0x9860:0xA592] and b[0x11A7C:0x11AAC] == C[0x11A7C:0x11AAC] for b in BINS.values())
    report('I1', same, 'code and register list are the same in every bin compared')
    r = {(n, us): tuple(round(x, 1) for x in place(n, us, 540.).armed()) for n, us in ((800, 2500), (3000, 6000), (6000, 8000), (6700, 11000))}
    report('E1', all(abs(b - 540) < 1.5 for _, b in r.values()), f'(rpm, pulse us): (start, end) degree for a wanted end at 540: {r}')
    q = place(6700, 11000, 200.).armed(); report('L1', abs(q[0]) < 1 and q[1] > 400, f'6700 rpm, 11 ms, wanted end only 200 degrees ahead: starts at once ({q[0]:.0f}) and ends late at {q[1]:.0f}')
    i = Inj(6700); i.call(0x9B2C, 0, 44000, 1, 200.); report('L2', i.st(23) == 0 and i.e.read(0xFFFFF640, 2) == 0, 'the same with the flag r6 = 1: the pulse is not placed at all')
    out = {}
    for new in (3000, 9000):
        i = Inj(3000); i.call(0x9B2C, 0, 24000, 0, 540.); i.steps(150); i.call(0x9C38, 0, new * 4); i.steps(600); out[new] = tuple(round(x, 1) for x in i.armed())
    report('W1', all(abs(b - 540) < 1.5 for _, b in out.values()), f'pulse changed from 6 ms while waiting: the start moves, the end stays: {out}')
    out = {}
    for new in (3000, 9000, 0):
        i = place(3000, 6000, 540.); s0, _ = i.armed(); w0 = i.e.read(0xFFFFF640, 2)
        i.now(s0 + 36); gone = int(36 / i.dpc); i.e.mmio(0xFFFFF640, w0 - gone); i.call(0x9C38, 0, new * 4); out[new] = i.e.read(0xFFFFF640, 2) * 4 + gone * 4
    report('W2', abs(out[9000] - 9000) < 20 and abs(out[3000] - 3000) < 20 and out[0] < 2100, f'pulse changed from 6 ms after 2 ms of it: total length becomes (us) {out}')
    i = Inj(3000); i.call(0x9B2C, 0, 24000, 0, 540.); i.steps(100); i.call(0x9D48, 0); report('C1', i.st(23) == 0, 'cancel while waiting: nothing is injected')
    i = place(3000, 6000, 540.); i.e.mmio(0xFFFFF666, 1); i.call(0x9D48, 0); a = i.e.read(0xFFFFF640, 2); i.call(0x9DEE, 0); b = i.e.read(0xFFFFF640, 2)
    report('C2', a > 0 and b == 0, f'pulse already open: cancel leaves it running ({a * 4} us left), the forced stop closes it ({b})')
    i = place(3000, 300000, 540.); hi = i.e.read(A(0x4294), 4); w = i.e.read(0xFFFFF640, 2)
    report('B1', w == 65535 and hi == 75000 - 65535, f'a pulse over 262 ms is split: register {w}, rest {hi} counts')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
