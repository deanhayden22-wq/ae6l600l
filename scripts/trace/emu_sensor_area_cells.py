#!/usr/bin/env python3
"""Row 231: what cells 0xFFFF6130..6BDC hold; writers run with known inputs."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda a: struct.unpack('>f', C[a:a+4])[0]
F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))
B = lambda e, a, v: e.write(A(a), 1, v)
b = lambda e, a: e.read(A(a), 1)
def run(e, f, n=1, **k):
    for _ in range(n): e.steps = 0; e.call(f, max_steps=20000, **k)
if __name__ == '__main__':
    e = mk(C); run(e, 0x1A694)
    report('S1', abs(G(e, 0x6134) - 37) < .1 and abs(G(e, 0x6138) - 144) < .1, f'cruise set speed limits [6134], [6138] = {G(e, 0x6134)}, {G(e, 0x6138)} km/h')
    e = mk(C); run(e, 0x1A946); report('S2', G(e, 0x613C) > 0, f'cruise steps [613C], [6140], [6144] = {[round(G(e, a), 2) for a in (0x613C, 0x6140, 0x6144)]} km/h')
    e = mk(C)
    for a in (0x655C, 0x658C, 0x6590): F(e, a, 760.)
    for p in (700., 820.):
        F(e, 0x4108, p); run(e, 0x21EF6, 3000)
    report('S3', abs(G(e, 0x655C) - 820) < 2 and abs(G(e, 0x658C) - 820) < 2 and abs(G(e, 0x6590) - 700) < 2, f'pump pressure 700 then 820: slow value [655C] = {G(e, 0x655C):.0f}, highest [658C] = {G(e, 0x658C):.0f}, lowest [6590] = {G(e, 0x6590):.0f}')
    out = []
    for raw, st in ((2, 0), (2, 1), (0, 0)):
        e = mk(C); B(e, 0x4483, raw); B(e, 0x8E98, st); B(e, 0x65A9, 0); B(e, 0x65BD, 0); run(e, 0x22CB6); out.append((raw, st, b(e, 0x65A8), b(e, 0x65BD)))
    report('S4', [x[2:] for x in out] == [(1, 1), (1, 0), (0, 0)], f'(key bit, key-off state, [65A8], [65BD]): {out}')
    out = []
    for step in (0, 5, 6, 13, 23):
        e = mk(C); e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); e.write(A(0x4154), 4, 40000); run(e, 0x22DB0, regs={4: step}); out.append((step, b(e, 0x65F1), b(e, 0x65F2)))
    report('S5', [x[1] for x in out] == [0, 5, 0, 1, 5], f'(crank step, step inside the half turn [65F1], [65F2]): {out}')
    e = mk(C); run(e, 0x1CF0C); report('S6', b(e, 0x61F4) == C[0xC303A] == 0, f'[61F4] is loaded with {b(e, 0x61F4):#04x}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
