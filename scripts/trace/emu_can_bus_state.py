#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/can_bus_state_trace.txt -- the CAN fault byte [5E40] and the message reader 0x0167F0
(Batch 18 row 95, corrections item 290).

    python3 scripts/trace/emu_can_bus_state.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x016580: passes from switch-on to [5E42], [5E43] and the fault byte [5E40]
  A2  fault clears again; low battery or ignition off stops the test
  B1  0x0167F0 with [65C5] = 1 (this car, always): no message is read
  B2  the same with [65C5] = 0 (automatic, inferred): three messages are read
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


B = lambda e, a, v: e.write(A(a), 1, v)


def mk(volt=12.5, ign=1, crank=0, warn=0, off=0):
    e = T.machine(C)
    for a in range(0x5E40, 0x5EC0, 4): e.write(A(a), 4, 0)
    e.write(A(0x5E40), 2, 0x00FF); e.write(A(0x4130), 4, T.f2b(volt)); B(e, 0x65BD, ign); e.write(A(0x67EC), 2, crank); e.stub(0x615C, r0=warn); e.stub(0x613C, r0=off); return e


def first(e, n=8000):
    t = {}
    for k in range(1, n + 1):
        e.steps = 0; e.call(0x16580)
        for a in (0x5E42, 0x5E43, 0x5E40):
            if a not in t and e.read(A(a), 1) == 1: t[a] = k
    return {f'{a:04X}': k for a, k in t.items()}


def reader(auto):
    e = mk(); B(e, 0x65C5, auto); B(e, 0x5E42, 1); got = []
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.stub(0x5EA4, r0=0, fn=lambda m: got.append(f'{m.R[4]:05X}')); e.steps = 0; e.call(0x167F0); return got


if __name__ == '__main__':
    spans = ((0x16580, 0x166BA), (0x167F0, 0x16BAE), (0x16C84, 0x16C94), (0xC14A6, 0xC14AA), (0xC2228, 0xC222C), (0xC4DF8, 0xC4DFC))
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), 'code and constants identical in the three bins')
    q = {'healthy, just started': first(mk()), 'healthy, later': first(mk(crank=2000)), 'status bit 1 set': first(mk(warn=1)), 'status bit 0 set': first(mk(off=1))}
    report('A1', q['healthy, just started'] == {'5E42': 1000, '5E43': 5000} and q['healthy, later'] == {'5E42': 1000, '5E43': 1000} and q['status bit 1 set'] == q['status bit 0 set'] == {'5E42': 1000, '5E43': 5000, '5E40': 1435}, f'first pass at 1: {q}')
    q = {'10.8 V': first(mk(volt=10.8, warn=1)), 'ignition off': first(mk(ign=0, warn=1))}
    e = mk(warn=1); first(e, 2000); s = [e.read(A(0x5E40), 1), e.read(A(0x5E44), 1)]; e.stub(0x615C, r0=0); first(e, 10); s += [e.read(A(0x5E40), 1), e.read(A(0x5E44), 1)]
    report('A2', all(not v for v in q.values()) and s == [1, 1, 1, 0], f'{q}; [5E40] [5E44] with the fault, then 10 passes without: {s}')
    r = reader(1); report('B1', r == [], f'[65C5] = 1: message boxes read {r}')
    r = reader(0); report('B2', r == ['636D0', '63730', '63720'], f'[65C5] = 0: message boxes read {r}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
