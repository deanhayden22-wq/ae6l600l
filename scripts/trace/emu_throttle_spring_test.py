#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_spring_test_trace.txt -- the throttle spring test after key-off
(Batch 15 row 66, corrections item 261).

    python3 scripts/trace/emu_throttle_spring_test.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x056BB8: opening wanted over the 446 passes of the test
  B1  closing spring: motor off at pass 225 with the plate at 40; good spring -> [A5DF] = 1, kept fault [2F48] = 0
  B2  plate stays open -> [2F48] = 1 (P1160)
  C1  opening spring test at pass 37..49 passes even with a plate that does not move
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


def run(close, open_, zero=14., rest=36.):
    """close / open_: units per 8 ms pass by which each spring moves the plate when the motor is off"""
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    f = lambda a, v: e.write(A(a), 4, T.f2b(v)); g = lambda a: T.b2f(e.read(A(a), 4))
    for a in range(0xA440, 0xA450, 4): e.write(A(a), 4, 0)
    for a in range(0xA5D8, 0xA5E4, 4): e.write(A(a), 4, 0)
    for a in (0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x30B0, 0x233C, 0x6AD5): e.write(A(a), 1, 0)
    e.write(A(0x8CAC), 1, 1); e.write(A(0x212C), 1, 1); e.write(A(0x65A9), 1, 0)
    f(0x20F4, zero); f(0x2150, rest); f(0x8CF8, 0.)
    pos, log = zero, []
    for n in range(446):
        e.write(A(0x8C9C), 2, n); f(0x6228, pos)
        for x in (0x56BB8, 0x82882, 0x8294A, 0x82974, 0x87F7A, 0x8804A): e.steps = 0; e.call(x)
        want = g(0x8CF8); f(0x8CE0, want + zero)
        on = n < 37 or 50 <= n < 224 or (224 <= n < 424 and e.read(A(0xA5DF), 1) == 1)
        if on: pos = want + zero
        elif pos > rest: pos = max(rest, pos - close)
        else: pos = min(rest, pos + open_)
        log.append((n, round(want, 2), round(pos - zero, 2)))
    return log, e.read(A(0xA5DF), 1), e.read(A(0x2F48), 1), e.read(A(0x2EB8), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x56BB8, 0x56C62), (0x82882, 0x829FA), (0x87F7A, 0x880F0), (0xD63A0, 0xD63C0), (0xD61D0, 0xD61E6), (0xC4B28, 0xC4B38), (0xC47E4, 0xC47EA))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    log, a5df, bad, bad2 = run(3., 3.); w = {n: v for n, v, _ in log}
    report('A1', w[10] == 7 and w[224] == 40 and w[424] < 30, f'pass: opening wanted { {n: w[n] for n in (0, 37, 50, 100, 150, 224, 240, 260, 424)} }')
    report('B1', a5df == 1 and bad == 0, f'[A5DF] = {a5df}, [2F48] = {bad}, plate {[(n, p) for n, _, p in log if n in (223, 226, 230, 235, 300)]}')
    r = run(0., 3.); report('B2', r[1] == 0 and r[2] == 1, f'[A5DF] = {r[1]}, [2F48] = {r[2]}')
    r2 = run(3., 0.); report('C1', r2[3] == 0 and bad2 == 0, f'[2EB8] = {r2[3]} with a dead opening spring; limit {T.b2f(int.from_bytes(C[0xC4B34:0xC4B38], "big"))} units, {struct.unpack(">H", C[0xC47E8:0xC47EA])[0]} passes')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
