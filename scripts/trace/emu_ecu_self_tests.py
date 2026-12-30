#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/ecu_self_tests_trace.txt -- the tests behind P060A
(Batch 15 row 70, corrections item 265).

    python3 scripts/trace/emu_ecu_self_tests.py          (a few seconds)

  I1  code, constants and the P060A enable byte identical in 20.19c, stock and 20.19e
  A1  0x029EFE: the counter from the second chip stands still -> [2564] = 1 after how many calls
  B1  0x02A0C0: plate moves although the motor should be cut -> [2566] = 1; plate stays -> passed
  C1  0x02A6A0: any one of the five kept faults sets [2570] (P060A)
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


def fresh():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x6AC0, 0x6B20, 4): e.write(A(a), 4, 0)
    for a in range(0x2564, 0x2574, 2): e.steps = 0; e.call(0xBE9A0, regs={4: 0}); e.write(A(a), 2, e.R[0] & 0xFFFF)
    return e


def chip(moving):
    e = fresh(); e.write(A(0x6AD3), 1, 1)
    for i in range(300):
        e.write(A(0x8342), 1, i & 0xFF if moving else 7); e.steps = 0; e.call(0x29EFE)
        if e.read(A(0x2564), 1) == 1: return i + 1
    return None, e.read(A(0x6ACD), 1)


def cut(move):
    e = fresh(); e.write(A(0x6AD5), 1, 1); e.write(A(0x8D04), 1, 0); e.write(A(0x6AC0), 4, T.f2b(20.)); e.write(A(0x6228), 4, T.f2b(20. + move))
    for i in range(20): e.steps = 0; e.call(0x2A0C0)
    return e.read(A(0x2566), 1), e.read(A(0x6ACE), 1)


def total(which):
    e = fresh()
    if which: e.steps = 0; e.call(0xBE9A0, regs={4: 1}); e.write(A(which), 2, e.R[0] & 0xFFFF)
    e.steps = 0; e.call(0x2A6A0); return e.read(A(0x2570), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x29EFE, 0x29FA8), (0x2A000, 0x2A7C2), (0xC483C, 0xC4848), (0xC473E, 0xC4744), (0xC4DDC, 0xC4DE0), (0x9A824, 0x9A825))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans) and C[0x9A824] == 1, f'{len(spans)} spans identical in the three bins; P060A enable {C[0x9A824]}')
    a = chip(False), chip(True)
    report('A1', a[1] == (None, 1) and isinstance(a[0], int), f'still: fault at call {a[0]}; counting: {a[1]} (None = no fault, 1 = passed)')
    b = cut(5.), cut(0.5)
    report('B1', b == ((1, 0), (0, 1)), f'(fault, passed) plate moved 5 units {b[0]}, moved 0.5 {b[1]}')
    c = [total(x) for x in (0, 0x2564, 0x2566, 0x2568, 0x256A, 0x256E)]
    report('C1', c == [0, 1, 1, 1, 1, 1], f'[2570] with none, then each of the five: {c}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
