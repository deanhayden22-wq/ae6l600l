"""Item 388: what the ECU does when the vehicle network is cut or shorted, and whether it comes back.  Runs the real code."""
import sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
from emu_output_duty_drivers import ports
import emu_requested_torque as T
GSR = 0xFFFFD002
def start(rom=C):
    e = mk(rom); ports(e)
    for a in range(0xFFFFD000, 0xFFFFD500, 2): e.mmio(a, 0)
    e.mmio(GSR, 8); e.mmio(0xFFFFD000, 0xFFFF)
    for a in (0xBE81C, 0xBE82C, 0xBEAB8, 0x3190): e.stub(a)
    e.stub(0x317C, r0=0); e.stub(0xFBC0, r0=1)
    e.write(A(0x5E40), 2, 0x00FF); e.write(A(0x4130), 4, T.f2b(13.5)); e.write(A(0x65BD), 1, 1); return e
def go(e, f, **r): e.steps = 0; e.call(f, regs={int(k[1:]): v for k, v in r.items()}, max_steps=10**6)
def speed(e):
    e.stub(0x297A0, r0=0); e.stub(0x299BC, r0=0); e.write(A(0x67EC), 2, 5000); e.write(A(0x6600), 4, T.f2b(100.)); go(e, 0x2303E); return T.b2f(e.read(A(0x65FC), 4))
def run(e, ms, bits):
    e.mmio(GSR, 8 | bits); n = None
    for k in range(ms):
        go(e, 0x16580)
        if n is None and e.read(A(0x5E40), 1) == 1: n = k + 1
    return n
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {}
    for n, rom in BINS.items():
        e = start(rom); e.mmio(0xFFFFD000, 0xFFFF)
        go(e, 0x113B4, r4=0, r5=0); go(e, 0x113EC, r4=0, r5=0); go(e, 0x11428, r4=0, r5=0); e.mmio(0xFFFFD006, 0); r[n] = hex(e.mmios[0xFFFFD000])
    P('N1', set(r.values()) == {'0xff5b'}, f'control register after the three set-up steps, all bits set before: {r} (bits 2, 5 and 7 cleared, bit 6 untouched)')
    e = start(); run(e, 7000, 0); v0 = speed(e); t = run(e, 3000, 1); v1 = speed(e); run(e, 5000, 0); v2 = speed(e); live = e.read(A(0x5E44), 1)
    P('N2', v0 == 100 and v1 == 10 and v2 == 10 and 300 < t < 600, f'real speed 100 km/h: used speed before {v0}, fault after {t} ms, used speed {v1}, 5 s after the network is back {v2} (live fault flag {live})')
    e2 = start(); run(e2, 7000, 0); s = run(e2, 400, 1); run(e2, 2000, 0); P('N3', s is None and speed(e2) == 100, f'disturbance of 400 ms: fault {s}, used speed {speed(e2)}')
    go(e, 0x16776); P('N4', speed(e) == 100, f'after 0x016776 (run by "clear codes"): used speed {speed(e)}')
    e = start(); n = []; e.stub(0x16544, fn=lambda m: n.append(1)); out = {}
    for k in (0, 1):
        e.write(A(0x8E98), 1, k); e.mmio(GSR, 10); n.clear()
        for _ in range(50): go(e, 0x1672C)
        out[k] = len(n)
    P('N5', out == {0: 0, 1: 1}, f'network set up again by software in 50 ms, by key-off state [8E98]: {out}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
