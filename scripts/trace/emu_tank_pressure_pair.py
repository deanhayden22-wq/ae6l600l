#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/tank_pressure_pair_trace.txt -- kept pair [31F0] / [31F8] and the outputs [7E58] / [7E60]
(Batch 14 row 58, corrections item 253).

    python3 scripts/trace/emu_tank_pressure_pair.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x03E6E0: pressures kept only after 78 passes with both outputs off and vapour flow under 100 g/s
  A2  fault byte [9713] puts 760 in [31F0] and the newest reading in [31F8]
  B1  output [7E58] follows the monitor's request bytes; held off while [AC6C] is under -38.3 and until it is over -36.96
  B2  output [7E60] follows the monitor's request byte
  C1  the only literal references to [31F0] and [31F8] are in this block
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
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init); s.port = []
        s.e.stub(0xE6E4, r0=0); s.e.stub(0xBE81C, r0=0); s.e.stub(0xBE82C, r0=0)
        for a in (0x7E58, 0x7E5C, 0x7E60, 0x7E62, 0x9723, 0x9713, 0xA56B, 0xACDD, 0xACDE, 0x9712, 0x9714): s.b(a, 0)
        for a, v in ((0xAC6C, 0.), (0x7E64, 740.), (0x7E68, 750.), (0x69F4, 0.)): s.f(a, v)
        s.call(0x3E654)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def g(s, a): return s.e.read(A(a), 1)
    def call(s, x): s.e.steps = 0; s.e.call(x)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x3E2B0, 0x3E868), (0xC56B4, 0xC56C4), (0xC34DC, 0xC34E4), (0xC30C0, 0xC30C4))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

    def passes(setup):
        m = M(); m.e.write(A(0x7E70), 2, 0); setup(m)
        for n in range(1, 200):
            m.call(0x3E6E0)
            if abs(m.gf(0x31F0) - 760) > .01: return n, m.gf(0x31F0), m.gf(0x31F8)
        return None
    o = {'both off': passes(lambda m: None), '[7E58] on': passes(lambda m: m.b(0x7E58, 1)), '[7E60] on': passes(lambda m: m.b(0x7E60, 1)), 'flow 101': passes(lambda m: m.f(0x69F4, 101.))}
    report('A1', o['both off'] is not None and o['both off'][0] == 79 and all(o[k] is None for k in list(o)[1:]), f'passes until kept, values: {o}')
    m = M(); m.e.write(A(0x7E70), 2, 200); m.call(0x3E6E0); a = m.gf(0x31F0); m.b(0x9713, 1); m.call(0x3E6E0)
    report('A2', a != 760 and (m.gf(0x31F0), m.gf(0x31F8)) == (760., 740.), f'before {a}, with fault byte [9713]: {m.gf(0x31F0)}, {m.gf(0x31F8)}')
    m = M(); q = []
    for req, p in ((0, 0.), (1, 0.), (1, -38.), (1, -38.5), (1, -37.5), (1, -36.5), (0, 0.)):
        m.b(0xACDD, req); m.f(0xAC6C, p); m.call(0x3E2BC); q.append((req, p, m.g(0x7E58)))
    report('B1', [x[2] for x in q] == [0, 1, 1, 0, 0, 1, 0], f'(request, [AC6C], output) {q}')
    m = M(); q = []
    for req in (0, 1, 0): m.b(0xACDE, req); m.call(0x3E4C4); q.append(m.g(0x7E60))
    report('B2', q == [0, 1, 0], f'output for request 0, 1, 0: {q}')
    hits = [i for t in (0xFFFF31F0, 0xFFFF31F8) for i in range(0, len(C) - 3, 2) if C[i:i + 4] == struct.pack('>I', t)]
    report('C1', hits != [] and all(0x3E2B0 <= h < 0x3E868 for h in hits), f'pool words at {[hex(h) for h in hits]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
