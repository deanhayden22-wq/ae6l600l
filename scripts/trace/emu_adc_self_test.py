#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/adc_self_test_trace.txt -- the self-test of the analogue inputs, code P060B
(Batch 13 row 56, corrections item 251).

    python3 scripts/trace/emu_adc_self_test.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x027D66, every 8 ms: a steady reference of 2.547 .. 2.703 V passes; outside that the kept fault [2338] is set after 26 calls
  A2  a reference that jumps by more than 0.029 V: fault [233A] after 26 calls
  A3  small noise of +-0.010 V never sets a fault
  B1  the first good or bad result: [6A87] = 1 (test passed) only after about 2 s
  C1  on a fault [233C] = 1 and the readings are copied to kept [2340]..[2354]; a later fault does not overwrite them
"""
import os
import random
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


class M:
    def __init__(s, v=2.6247):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for lo, hi in ((0x2338, 0x2358), (0x6A64, 0x6A9C)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        s.b(0x366C, 1); s.b(0x8CAA, 1); s.f(0x8DE8, v); s.f(0x63B0, 13.5); s.call(0x27C20)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def call(s, x): s.e.steps = 0; s.e.call(x)

    def until(s, a, fn, n=600):
        for k in range(1, n + 1):
            s.f(0x8DE8, fn(k)); s.call(0x27D66)
            if s.g(a) == 1: return k
        return None


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x27C20, 0x2816A), (0xC4DE4, 0xC4DF8), (0xC4848, 0xC4852))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    o = {v: M(v).until(0x2338, lambda k: v) for v in (2.54, 2.55, 2.62, 2.70, 2.71)}
    report('A1', [bool(x) for x in o.values()] == [True, False, False, False, True] and o[2.54] == o[2.71] == 26, f'(volts: call at which [2338] = 1) {o}')
    p = {d: M().until(0x233A, lambda k: 2.6247 + (d if k % 2 else -d)) for d in (.005, .012, .020, .040)}
    report('A2', p[.005] is None and p[.040] is not None, f'(alternating +- volts: call at which [233A] = 1) {p}')
    random.seed(1); n = [M().until(0x233C, lambda k: 2.6247 + random.uniform(-.01, .01)) for _ in range(3)]
    report('A3', n == [None] * 3, f'random +-0.010 V, 600 calls: {n}')
    m = M(); k = m.until(0x6A87, lambda k: 2.6247)
    report('B1', 240 < k < 270 and m.g(0x233C) == 0, f'[6A87] = 1 at call {k} = {k * 8} ms, [233C] = {m.g(0x233C)}')
    m = M(); m.until(0x233C, lambda k: 2.40); a = [round(m.gf(x), 3) for x in range(0x2340, 0x2358, 4)]
    m.until(0x5555, lambda k: 3.0, 60); b = [round(m.gf(x), 3) for x in range(0x2340, 0x2358, 4)]
    report('C1', a == b and abs(a[0] - 2.4) < .01 and a[5] == 13.5, f'[2340]..[2354] = {a}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
