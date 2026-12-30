#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/air_pump_checks_trace.txt -- the air pump's "stuck on" code and the check of its
pressure sensor (Batch 16 row 80, corrections item 275).

    python3 scripts/trace/emu_air_pump_checks.py          (a few seconds)

  I1  code and limits identical in 20.19c, stock and 20.19e; which codes are switched on
  A1  0x06DEB2: after the pump stops, how much pressure must be left for code index 107, and when it is judged
  B1  0x06DC40 / 0x06DD20: a pulsing pressure signal with the pump off sets code index 118, a quiet one clears it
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
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); log = []
    for lo, hi in ((0x95EC, 0x9638), (0x3834, 0x38A0), (0xAD50, 0xADB0), (0x24A8, 0x24E8)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    e.stub(0x9ED90, fn=lambda m: log.append(('set', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: log.append(('clear', m.R[4])))
    e.stub(0x58318, r0=0); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    return e, log


def stop(left, base=740.):
    """pump on for 40 passes, then off with `left` mmHg over the starting pressure; -> (pass after the stop, action, index)"""
    e, log = mk(); e.write(A(0x960E), 1, 1)
    for n in range(400):
        on = n < 40
        e.write(A(0x8E46), 1, int(on)); e.write(A(0x6570), 4, T.f2b(base if n < 2 else base + 150 if on else base + left))
        for f in (0x6DE82, 0x6DEB2): e.steps = 0; e.call(f)
        if log: return (n - 40,) + log[0]
    return None


def noise(volts, n=400):
    e, log = mk(); e.write(A(0x6898), 4, T.f2b(740.)); e.write(A(0x960B), 1, 1)
    for k in range(n):
        for q in range(8):                                        # the fast part runs every 4 ms, the slow part every 32 ms
            e.write(A(0x402E), 2, int((2.5 + (volts if (k * 8 + q) % 2 else 0)) * 13107))
            for f in (0x6DA84, 0x6DA9E, 0x6DB50, 0x6DB80): e.steps = 0; e.call(f)
        for f in (0x6DA60, 0x6DBC6, 0x6DC40, 0x6DD20): e.steps = 0; e.call(f)
        if log: return (k,) + log[0]
    return None


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x6D7CE, 0x6D820), (0x6D890, 0x6D8A2), (0x6D92C, 0x6E224), (0xC4A3C, 0xC4A56), (0xC55E4, 0xC561C), (0xC47BB, 0xC47BC))
    code = {i: 'P' + C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6].hex() for i in (107, 118)}
    on = {code[i]: [x[0x9A770 + i] for x in R] for i in code}
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins; codes on in stock, 20.19c, 20.19e: {on}; repeats {C[0xC47BB]}')
    s = {x: stop(x) for x in (0., 49., 51., 150.)}
    report('A1', s[49.][1:] == ('clear', 107) == s[0.][1:] and s[51.][1:] == ('set', 107) == s[150.][1:], f'pressure left (mmHg): (32 ms passes after the stop, action, index) {s}')
    q = {v: noise(v, 1500) for v in (0.0, 0.005, 0.04, 0.3)}
    t = {v: x and x[1:] for v, x in q.items()}
    report('B1', t == {0.0: ('clear', 118), 0.005: ('clear', 118), 0.04: None, 0.3: ('set', 118)}, f'jump in volts: (32 ms pass, action, index), None = no verdict: {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
