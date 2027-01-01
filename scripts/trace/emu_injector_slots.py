#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/injector_slots_trace.txt -- which cylinder each injector record belongs to, and what a stopped
engine writes to the torque-cap block (Batch 15 row 67, corrections item 262).

    python3 scripts/trace/emu_injector_slots.py          (a few seconds)

  I1  code and tables identical in 20.19c, stock and 20.19e
  A1  0x03D7F0: crank angle and output channel written to each of the four records at [7DA8]
  B1  0x03C3A4: engine stopped -> the torque cap block is reset to "no cap"; running -> untouched
"""
import os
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


def cap(stopped):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x7D00, 0x7D20, 4): e.write(A(a), 4, 0x05050505)
    e.stub(0x22F92, r0=stopped); e.stub(0x3D2FC, r0=0); e.steps = 0; e.call(0x3C3A4)
    return T.b2f(e.read(A(0x7D04), 4)), e.read(A(0x7D08), 2), e.read(A(0x7D0A), 2), [e.read(A(a), 1) for a in range(0x7D10, 0x7D1C)]


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x3D7F0, 0x3D856), (0x3C37C, 0x3C3F4), (0x63E20, 0x63E34), (0x3E2B4, 0x3E780))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); e.stub(0x3D640, r0=0); e.steps = 0; e.call(0x3D7F0)
    rec = [(e.read(A(0x7DA8 + 40 * j + 12), 1), T.b2f(e.read(A(0x7DA8 + 40 * j + 8), 4)) if e.read(A(0x7DA8 + 40 * j + 8), 4) > 0x10000000 else e.read(A(0x7DA8 + 40 * j + 8), 4), e.read(A(0x7DA8 + 40 * j + 16), 1)) for j in range(4)]
    print('     raw', rec)
    order = [j + 1 for j, _, _ in sorted(rec, key=lambda r: r[1] >> 16)]
    report('A1', order == [1, 3, 2, 4] and [r[2] for r in rec] == [0, 1, 2, 3], f'(record, angle, channel) {[(j, a >> 16, c) for j, a, c in rec]}; records + 1 in crank order {order}')
    s, r = cap(1), cap(0)
    report('B1', s[:3] == (100.0, 255, 255) and s[3][0] == 8 and r[3] == [5] * 12, f'stopped: cap {s[0]}, [7D08] {s[1]}, [7D0A] {s[2]}, bytes from [7D10] {s[3]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
