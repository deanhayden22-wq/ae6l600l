#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/pedal_and_brake_checks_trace.txt -- P2138 and the brake switch check
(Batch 16 row 77, corrections item 272).

    python3 scripts/trace/emu_pedal_and_brake_checks.py          (a few seconds)

  I1  code and limits identical in 20.19c, stock and 20.19e
  A1  P2138: how far the two pedal sensors may differ, by pedal opening, and after how many calls it is stored
  B1  brake check: how many stops with only one switch working store byte [24A4]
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
    for lo, hi in ((0x957C, 0x9590), (0x95B4, 0x95D8), (0x2498, 0x24A8)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    e.write(A(0x21FC), 1, 10); e.write(A(0x21FE), 1, 1)
    for a in (0x21E4, 0x21EC, 0x21F4): e.write(A(a), 4, T.f2b(6.0))
    return e


def pedal(opening, diff, n=40):
    """-> first call that stores [2498], or None"""
    e = mk(); e.write(A(0x9584), 1, 1); e.write(A(0x957C), 4, T.f2b(opening))
    for a, v in ((0x64C0, 6 + opening + diff), (0x64C4, 6 + opening), (0x64A0, 6 + opening + diff), (0x64A4, 6 + opening)): e.write(A(a), 4, T.f2b(v))
    for k in range(1, n + 1):
        e.steps = 0; e.call(0x6C4A2)
        if e.read(A(0x958C), 1): return k
    return None


def edge(opening):
    lo, hi = 0.0, 12.0
    while hi - lo > 0.01:
        m = (lo + hi) / 2
        if pedal(opening, m): hi = m
        else: lo = m
    return round(hi, 2)


def brake(a_works, b_works, stops=12, hold=640):
    """each cycle: 50 km/h, press, stand still for `hold` calls, release; -> stop number that stores [24A4], or None"""
    e = mk(); e.stub(0x584C8, r0=1); e.steps = 0; e.call(0x6CE5E)
    for p in range(1, stops + 1):
        for v, on, n in ((50., 0, 4), (50., 1, 4), (0., 1, hold), (0., 0, 4)):
            e.write(A(0x65FC), 4, T.f2b(v)); e.write(A(0x5FC4), 1, on & a_works); e.write(A(0x5FC5), 1, on & b_works)
            for _ in range(n):
                e.steps = 0; e.call(0x6CE8A)
                if e.read(A(0x95CA), 1): return p
    return None


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x6C414, 0x6C694), (0x6CE2E, 0x6D1E2), (0xC4B68, 0xC4B90), (0xC481A, 0xC481E), (0xC21BA, 0xC21C0), (0xC2230, 0xC223C), (0xC23F8, 0xC2408), (0x978A8, 0x97918))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    g = {o: edge(o) for o in (0.3, 1.0, 1.8, 3.0, 20.0)}; k = pedal(3.0, 5.0)
    report('A1', all(abs(g[o] - w) < .02 for o, w in ((0.3, 1.465), (1.0, 1.597), (1.8, 1.663), (3.0, 2.455), (20.0, 3.116))) and k == 15, f'largest difference by opening {g}; stored on call {k}')
    b = [brake(1, 1), brake(0, 1), brake(1, 0), brake(0, 1, hold=600)]
    report('B1', b == [None, 8, 8, None], f'stops until stored: both switches work, first dead, second dead, first dead but stops of only 4.8 s: {b}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
