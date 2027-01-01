#!/usr/bin/env python3
"""Row 230: what the network and input cells 0xFFFF5BD8..5FFC hold; writers run with known inputs."""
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
def blank(lo, hi):
    e = mk(C)
    for a in range(lo, hi): e.write(A(a), 1, 0)
    return e
if __name__ == '__main__':
    r = {}
    for bit in range(8):
        e = blank(0x5F90, 0x5FA0); e.call(0x183DC, regs={4: 1 << bit}, max_steps=5000)
        r[bit] = [f'{a:04X}' for a in range(0x5F90, 0x5FA0) if b(e, a)]
    report('N1', r[3] == ['5F97'] and r[2] == ['5F98'] and r[1] == ['5F99'], f'frame 0x512 byte 1, bit to cell: {r}')
    r = {}
    for bit in range(8):
        e = blank(0x5F90, 0x5FA0); e.call(0x1841C, regs={4: 1 << bit}, max_steps=5000)
        r[bit] = [f'{a:04X}' for a in range(0x5F90, 0x5FA0) if b(e, a)]
    report('N2', [k for k, v in r.items() if v == ['5F9D']] == [4], f'frame 0x512 byte 2, bit to cell: {r}')
    r = {}
    for con, cnt, rpm in ((1, 0, 3000.), (0, 0, 3000.), (1, 60000, 3000.), (1, 0, 100.)):
        e = blank(0x5BD0, 0x5C20); B(e, 0x65C1, con); e.write(A(0x20AC), 2, cnt); F(e, 0x6624, rpm); e.call(0x126D8, max_steps=5000); r[(con, cnt, rpm)] = b(e, 0x5BE1)
    report('N3', list(r.values()) == [1, 0, 0, 0], f'[5BE1] by (test connector, kept count, rpm): {r}; count limit {int.from_bytes(C[0xC0210:0xC0212], "big")}')
    out = []
    for clr, on in ((0, 1), (0, 0), (1, 1)):
        e = blank(0x5BD0, 0x5C20); B(e, 0x366E, clr); B(e, 0x65BD, 1); B(e, 0x5BE2, on); e.write(A(0x20AC), 4, 0x000AFFF5); e.stub(0x281DC, r0=0); e.call(0x12728, max_steps=5000); out.append((clr, on, e.read(A(0x20AC), 2)))
    report('N4', [x[2] for x in out] == [11, 10, 0], f'kept count [20AC] from 10, by (reset flag [366E] at key-on, compressor output [5BE2]): {out}')
    out = []
    for v in (0, 1, 2, 3):
        e = blank(0x5D70, 0x5DC0); B(e, 0x5DB6, v); B(e, 0x5DB7, v); e.call(0x15C3A, max_steps=5000); e.steps = 0; e.call(0x15C6E, max_steps=5000)
        out.append((v, b(e, 0x5D7E), b(e, 0x5D7F), b(e, 0x5D80), b(e, 0x5D81)))
    report('N5', len({x[1:] for x in out}) > 1, f'number, [5D7E], [5D7F], [5D80], [5D81]: {out}')
    e = blank(0x5DC0, 0x5E40); B(e, 0x5DD1, 2); s = []
    for _ in range(4): e.steps = 0; e.call(0x156F6, max_steps=5000); s.append(e.read(A(0x5DC0), 2))
    B(e, 0x5DD1, 0); e.steps = 0; e.call(0x156F6, max_steps=5000)
    report('N6', s == [0, 1, 2, 3], f'[5DC0] while the shift hint is on: {s}, afterwards {e.read(A(0x5DC0), 2)}')
    e = blank(0x5D70, 0x5DC0)
    for a in (0x5D7D, 0x5DB5, 0x5DB6, 0x5DB7): B(e, a, 1)
    e.call(0x15C14, max_steps=5000)
    report('N7', [b(e, a) for a in (0x5D7D, 0x5DB5, 0x5DB6, 0x5DB7)] == [0] * 4, '0x015C14 sets [5D7D], [5DB5], [5DB6], [5DB7] to 0')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
