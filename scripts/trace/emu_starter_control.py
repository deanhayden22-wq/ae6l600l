#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/starter_control_trace.txt -- the ECU's own starter-relay output
(Batch 15 row 69, corrections item 264).

    python3 scripts/trace/emu_starter_control.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  both equipment bits 0: the output stays off whatever the driver does
  B1  equipment bit [69AA] = 1: neutral + clutch request -> output on, and how long it can stay on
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


def run(eq9, eqA, stop=0, n=1400, inp=(1, 1)):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); port = [0]
    for a in range(0x9050, 0x9080, 4): e.write(A(a), 4, 0)
    for a in (0x65C0, 0x65D6, 0x5F07, 0x8E98, 0x7CF4): e.write(A(a), 1, 0)
    e.write(A(0x5E99), 1, inp[0]); e.write(A(0x5E9A), 1, inp[1]); e.write(A(0x65C0), 1, inp[0])
    e.write(A(0x36C0), 4, 0); e.write(A(0x36C4), 4, 0); e.write(A(0x6350), 4, T.f2b(20.))
    e.write(A(0x69A9), 1, eq9); e.write(A(0x69AA), 1, eqA)
    e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); e.stub(0x29A18, r0=0)
    e.stub(0x6BC4, fn=lambda m: m.R.__setitem__(0, port[0])); e.stub(0x6BF0, fn=lambda m: port.__setitem__(0, m.R[5] & 0xFF))
    out = []
    for i in range(n):
        e.write(A(0x905B), 1, stop); e.steps = 0; e.call(0x5F954); out.append(port[0] & 1)
    return out


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x5F954, 0x5FE08), (0x60044, 0x601C2), (0xD9850, 0xD986E), (0xAF5AC, 0xAF5B8))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    a = [sum(run(0, 0, n=300, inp=i)) for i in ((0, 0), (1, 1))]
    report('A1', a == [0, 0], f'passes with the output on: {a}')
    b = run(0, 1); c = run(0, 1, stop=1, n=300)
    report('B1', b[5] == 1 and sum(c) == 0, f'on from pass {b.index(1) if 1 in b else None}, on for {sum(b)} of {len(b)} passes; with the stop flag [905B] {sum(c)}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
