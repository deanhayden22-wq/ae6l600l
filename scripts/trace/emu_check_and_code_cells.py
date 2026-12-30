#!/usr/bin/env python3
"""Row 232: what cells 0xFFFF933C..B71C hold; writers run with known inputs."""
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
    for _ in range(n): e.steps = 0; e.call(f, max_steps=20000, **k)
if __name__ == '__main__':
    e = mk(C); s = []
    for r in (3000., 3100., 2950.): F(e, 0x6624, r); B(e, 0xA1F0, 255); run(e, 0x77538); s.append((round(G(e, 0xA19C)), round(G(e, 0x9A50))))
    report('K1', [x[0] for x in s[1:]] == [3100, 2950] and s[1][1] == 100 and s[2][1] == 150, f'rpm 3000, 3100, 2950: [A19C], [9A50] = {s}')
    e = mk(C); B(e, 0xAF71, 77); run(e, 0x74770); report('K2', b(e, 0x9854) == 77, '[9854] is a copy of [AF71], coolant for the scan tool')
    e = mk(C); e.write(A(0x2250), 4, 0); F(e, 0x63A0, .7); F(e, 0x6548, 1.01); run(e, 0x73244)
    report('K3', abs(G(e, 0x98A0) - 1.01) < 1e-4, f'catalyst test start: [98A0] = {G(e, 0x98A0):.3f} from [6548]')
    e = mk(C); B(e, 0xB71C, 1)
    before = {a: b(e, a) for a in range(0xAD00, 0xAD80)}; run(e, 0x9ED90, regs={4: 24}); after = {a: b(e, a) for a in range(0xAD00, 0xAD80)}
    report('K4', before == after, 'with [B71C] = 1 a report of a code is dropped')
    e = mk(C); B(e, 0xABF4, 50); B(e, 0x65F6, 1); run(e, 0x900B8); report('K5', b(e, 0xABF4) == 0, '[ABF4] back to 0 with the engine stopped')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
