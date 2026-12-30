#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/wake_timer_trace.txt -- the timer that wakes the ECU after key-off
(Batch 15 row 71, corrections item 266).

    python3 scripts/trace/emu_wake_timer.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x05BB38: wait asked for after n wake-ups
  B1  0x05CD04: the wait is sent to the timer chip in minutes
  C1  sum of the waits at the three test counts in 0x0C47BF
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
    for lo, hi in ((0x8EA8, 0x8F00), (0x3674, 0x36A4), (0xAD30, 0xAD44)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    return e


def wait(n):
    e = mk(); out = []
    for s in (0x5CD04, 0xC77C, 0xC8E8, 0x973B0, 0x317C, 0x3190): e.stub(s, r0=0)
    e.stub(0xBDBCC, fn=lambda m: out.append(T.b2f(m.FR[4])))
    e.write(A(0xAD3B), 1, 1); e.write(A(0xAD3D), 1, 1); e.write(A(0x3694), 2, (n << 8) | (0xFF ^ n)); e.steps = 0; e.call(0x5BB38)
    return out[0]


def sent(sec):
    e = mk(); got = []
    e.write(A(0x3674), 4, T.f2b(sec)); e.stub(0xC7D6, fn=lambda m: (got.append(m.R[4]), m.R.__setitem__(0, 0))); e.steps = 0; e.call(0x5CD04)
    return got[0]


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x5B82E, 0x5CD4A), (0xC5650, 0xC5670), (0xC47BC, 0xC47C4))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    w = [wait(n) for n in range(12)]
    report('A1', w == [3600.] * 8 + [5400.] * 4, f'seconds after n = 0..11 wake-ups: {w}')
    m = [sent(x) for x in (3600., 5400.)]
    report('B1', m == [60, 90], f'3600 s and 5400 s are sent as {m}')
    t = [sum(w[:C[a]]) / 3600 for a in (0xC47BF, 0xC47C0, 0xC47C1)]
    report('C1', t == [5.0, 7.0, 9.5], f'counts {list(C[0xC47BF:0xC47C2])} = {t} hours after key-off')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
