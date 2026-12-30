#!/usr/bin/env python3
"""Row 233: what kept cells 0xFFFF2064..3D1C hold; writers run with known inputs."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))
B = lambda e, a, v: e.write(A(a), 1, v)
b = lambda e, a: e.read(A(a), 1)
def run(e, f, n=1, **k):
    for _ in range(n): e.steps = 0; e.call(f, max_steps=60000, **k)
def new():
    e = mk(C)
    for a in (0x317C, 0x3190): e.stub(a, r0=0)
    return e
if __name__ == '__main__':
    e = new()
    for a in (0x316C, 0x3174, 0x317C, 0x3184): run(e, 0xBDBCC, regs={4: A(a)}, fregs={4: .1})
    x = [round(G(e, a), 3) for a in (0x316C, 0x3174, 0x317C, 0x3184)]; run(e, 0x344BA)
    y = [G(e, a) for a in (0x316C, 0x3174, 0x317C, 0x3184)]
    report('K1', x == [.1] * 4 and y == [0.] * 4, f'four learned fuel cells {x} -> {y}')
    e = new(); run(e, 0x45874); report('K2', (G(e, 0x3234), G(e, 0x323C)) == (T.b2f(int.from_bytes(C[0xD2EE0:0xD2EE4], 'big')), .25), f'defaults: IAM [3234] = {G(e, 0x3234)}, step [323C] = {G(e, 0x323C)}')
    e = new()
    for k in range(35): run(e, 0xBDBCC, regs={4: A(0x3248 + 8 * k)}, fregs={4: -1.}); e.write(A(0x3360 + 2 * k), 2, 0x05FA)
    run(e, 0x460B4); report('K3', all(G(e, 0x3248 + 8 * k) == 0 and e.read(A(0x3360 + 2 * k), 2) == 0xFF for k in range(35)), '35 knock cells [3248].. and 35 flag bytes [3360].. go to 0')
    e = new(); e.stub(0x22F92, r0=0); F(e, 0x6350, 88.)
    e.stub(0x2F8F4, r0=0); B(e, 0x8E98, 0); B(e, 0x8E61, 0); e.stub(0x22F92, r0=1); run(e, 0x597D4); first = G(e, 0x3654); F(e, 0x6350, 40.); run(e, 0x597D4)
    report('K4', first == 88., f'engine stops at 88 C: [3654] = {first}; next pass at 40 C: {G(e, 0x3654)}')
    e = new(); B(e, 0xAF71, 77); run(e, 0xA4576, regs={4: 5}); report('K5', b(e, 0x3718) == 77, 'stored values: [3718] = coolant byte [AF71]')
    e = new(); run(e, 0x10800, regs={4: 0x31, 5: 0x1234}); report('K6', e.read(A(0x20A0), 2) == 0x31 and e.read(A(0x2064), 2) == 0x31 and b(e, 0x2060) == 1, f'fault log: last code [20A0] = 0x{e.read(A(0x20A0), 2):X}, first entry [2064] = 0x{e.read(A(0x2064), 2):X}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
