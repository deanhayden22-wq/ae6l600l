#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/tuned_code_leftovers_trace.txt -- seven small leftover functions of the tuned code
(Batch 16 row 73, corrections item 268).

    python3 scripts/trace/emu_tuned_code_leftovers.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x039820 acts on 4 of the 24 crank steps and counts [7BD0] down by 1 there
  B1  0x042E2E: engine stopped clears the four cells [8088]..[8094]; engine running leaves them
  C1  0x038CDA, 0x042DEC: 1 as soon as one of the four kept records is damaged, else 0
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


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    return e


def step(n):
    e = mk(); e.write(A(0x65F0), 1, n); e.write(A(0x7C68), 1, 0); e.write(A(0x7BD0), 1, 9); e.steps = 0; e.call(0x39820)
    return 9 - e.read(A(0x7BD0), 1)


def stopped(v):
    e = mk(); e.stub(0x22F92, r0=v); e.write(A(0x6A29), 1, 0); e.write(A(0x8098), 1, 0x20); e.write(A(0x80AE), 1, 0); e.write(A(0x80B0), 1, 7)
    for i in range(4): e.write(A(0x8088 + 4 * i), 4, T.f2b(1.5))
    e.steps = 0; e.call(0x42E2E)
    return [T.b2f(e.read(A(0x8088 + 4 * i), 4)) for i in range(4)]


def damaged(entry, bad):
    e = mk(); n = [0]
    def chk(m):
        m.R[0] = 1 if n[0] == bad else 0
        n[0] += 1
    e.stub(0xBDCB6, fn=chk); e.steps = 0; e.call(entry)
    return e.R[0] & 0xFF


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x2E81E, 0x2E8A4), (0x2F83E, 0x2F8A6), (0x39820, 0x3988E), (0x3CCC2, 0x3CD00), (0x38CDA, 0x38D16), (0x42DEC, 0x42E88), (0xCBBD8, 0xCBBDC))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    hit = [n for n in range(24) if step(n)]
    report('A1', hit == [0, 6, 12, 18] and step(6) == 1, f'steps that count: {hit}')
    s, r = stopped(1), stopped(0)
    report('B1', s == [0.0] * 4 and r == [1.5] * 4, f'stopped {s}, running {r}')
    g = [[damaged(a, b) for b in (0, 1, 2, 3, 99)] for a in (0x38CDA, 0x42DEC)]
    report('C1', g == [[1, 1, 1, 1, 0]] * 2, f'record 1..4 damaged, none: {g}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
