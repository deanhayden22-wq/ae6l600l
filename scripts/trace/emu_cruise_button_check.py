#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cruise_button_check_trace.txt -- the stuck cruise button check (Batch 17 row 85, corrections item 280).

    python3 scripts/trace/emu_cruise_button_check.py          (about 40 seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  each of the five button inputs held without a break: after how many 8 ms calls [24E4] becomes 1
  A2  a short release starts the count again; normal presses never set it
  B1  [24E4] = 1 keeps the cruise main switch latch [5FCA] at 0
  C1  what clears it: byte [366C] = 1 at a start, or 0x06E224; releasing the button does not
  C2  the brake contact flag [24A4] of item 272 is cleared at a start in the same way (0x06CDDC)
"""
import os
import struct
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
BTN = {0x5FC1: 'MAIN', 0x5FC2: 'SET', 0x5FC3: 'RESUME', 0x5FD5: 'cancel', 0x5FD6: 'below 10 %'}


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x9630, 0x9648, 4): e.write(A(a), 4, 0)
    e.stub(0x584C8, r0=1); e.steps = 0; e.call(0x6E224)
    for b in BTN: e.write(A(b), 1, 0)
    return e


def go(e, n):
    for k in range(n):
        e.steps = 0; e.call(0x6E26A)
        if e.read(A(0x24E4), 1): return k + 1
    return None


def hold(b):
    e = mk(); e.write(A(b), 1, 1); return go(e, 16400)


def tap(_):
    e = mk(); e.write(A(0x5FC2), 1, 1); a = go(e, 16000); e.write(A(0x5FC2), 1, 0); r = go(e, 1); e.write(A(0x5FC2), 1, 1); return a, r, go(e, 16000)


def main_switch(flag):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in list(range(0x5FC4, 0x5FFC, 4)) + [0x6164, 0x6168, 0x61C0, 0x61C4, 0x8E98, 0x24A4]: e.write(A(a), 4, 0)
    e.write(A(0x24E4), 1, flag)
    for a in (0x5FD2, 0x5FF5, 0x5FF6): e.write(A(a), 1, 1)
    out = []
    for k in (0, 0, 1, 1, 0, 0): e.write(A(0x5FC9), 1, k); e.steps = 0; e.call(0x188A8); out.append(e.read(A(0x5FCA), 1))
    return out


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x6E224, 0x6E43C), (0x188A8, 0x1895A), (0xC222C, 0xC2230), (0xC21BA, 0xC21BB))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical; counts {struct.unpack(">HH", C[0xC222C:0xC2230])}, switch {C[0xC21BA]}')
    with Pool(6) as p: h = p.map_async(hold, BTN); t = p.map_async(tap, [0]); h, t = h.get(), t.get()[0]
    report('A1', h == [16251] * 5, f'{dict(zip(BTN.values(), h))} calls = {16251 * .008:.1f} s')
    report('A2', t == (None, None, None), f'held 128 s, released for one call, held 128 s: {t}')
    m = main_switch(0), main_switch(1)
    report('B1', 1 in m[0] and 1 not in m[1], f'main switch latch over one press: normal {m[0]}, with [24E4] = 1 {m[1]}')
    e = mk(); e.write(A(0x5FC2), 1, 1); go(e, 16400); e.write(A(0x5FC2), 1, 0)
    for k in range(2000): e.steps = 0; e.call(0x6E26A)
    r = [e.read(A(0x24E4), 1)]
    for v in (0, 1): e.write(A(0x366C), 1, v); e.steps = 0; e.call(0x6E250); r.append(e.read(A(0x24E4), 1))
    report('C1', r == [1, 1, 0], f'[24E4] 16 s after release, after a start with [366C] = 0, with [366C] = 1: {r}')
    q = []
    for v in (0, 1): e.write(A(0x24A4), 2, 0x01FE); e.write(A(0x366C), 1, v); e.steps = 0; e.call(0x6CDDC); q.append(e.read(A(0x24A4), 1))
    report('C2', q == [1, 0], f'[24A4] after a start with [366C] = 0, 1: {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
