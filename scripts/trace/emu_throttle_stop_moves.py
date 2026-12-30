#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_stop_moves_trace.txt -- how the plate is moved while the engine is being stopped
(Batch 14 row 60, corrections item 255).

    python3 scripts/trace/emu_throttle_stop_moves.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x055D10, [8CA2] = 1: opening wanted [8C88] over the kept zero while the engine runs down
  A2  [8CA2] = 0: 0
  B1  0x055BD8, [8CA3] = 1: position wanted [8C7C], with a plate that follows it, closes in steps down to the lower limit
  C1  0x0BD914 uses [8C88] and [8C7C] only while [8CA2] / [8CA3] = 1
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for a in range(0x8C70, 0x8CB0, 4): s.e.write(A(a), 4, 0)
        for a, v in ((0x20F4, 14.), (0x2138, 90.), (0x6228, 16.), (0x842C, 2.), (0x6624, 700.), (0x6350, 90.), (0x2150, 10.)): s.f(a, v)
        s.b(0x65C5, 1)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def gf(s, a): return round(T.b2f(s.e.read(A(a), 4)), 2)
    def call(s, x, **k): s.e.steps = 0; s.e.call(x, **k)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x55BD8, 0x55E5E), (0xD6350, 0xD6368), (0xD61C4, 0xD61C8), (0xD6794, 0xD67B0), (0xD6264, 0xD6268), (0xAEEE4, 0xAEEF8))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    f = lambda a: round(struct.unpack('>f', C[a:a + 4])[0], 4)
    print('     constants', {hex(a): f(a) for a in list(range(0xD6350, 0xD6368, 4)) + list(range(0xD6794, 0xD67B0, 4))}, [struct.unpack('>H', C[a:a + 2])[0] for a in (0xD61C4, 0xD61C6, 0xD6264, 0xD6266)], C[0xD6188])

    m = M(); m.b(0x8CA2, 1); q = []
    for k in range(60):
        m.f(0x6624, max(700. - 20 * k, 0.)); m.call(0x55D10); m.f(0x6228, m.gf(0x8C88) + 14.)
        if k % 6 == 0: q.append((max(700 - 20 * k, 0), m.gf(0x8C88)))
    report('A1', q[0][1] > 0, f'(rpm, opening wanted) {q}')
    m = M(); m.b(0x8CA2, 0); m.call(0x55D10); report('A2', m.gf(0x8C88) == 0, f'{m.gf(0x8C88)}')
    m = M(); m.b(0x8CA3, 1); q = []
    for k in range(400):
        m.call(0x55BD8); m.f(0x6228, max(m.gf(0x8C7C), 13.9)); q.append(m.gf(0x8C7C))
    report('B1', q[-1] < 14 and all(b <= a + .01 for a, b in zip(q, q[1:])), f'every 40th pass: {q[::40]}')
    m = M(); r = {}
    for k in (None, 0x8CA2, 0x8CA3):
        for a in (0x8CA2, 0x8CA3, 0x8CA4, 0x8CA5): m.b(a, int(a == k))
        m.f(0x8C88, 5.); m.f(0x8C7C, 11.); m.call(0xBD914, regs={4: 0}); r[hex(k) if k else 'none'] = m.gf(0x8CE0)
    report('C1', r == {'none': 16., '0x8ca2': 19., '0x8ca3': 11.}, f'position wanted [8CE0]: {r}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
