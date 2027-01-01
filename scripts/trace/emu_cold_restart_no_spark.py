#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cold_restart_no_spark_trace.txt -- the kept bytes [3158] [3200] [3202] and the spark mode [7E88]
(Batch 10 row 32, corrections item 227).

    python3 scripts/trace/emu_cold_restart_no_spark.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  L1  0x03E9C8: how many counts may pass without spark, by coolant
  M1  0x03E8DC: spark mode [7E88] while cranking and when running
  M2  0x046C9C: mode 0 masks every coil; modes 1 and 2 pass the normal cut mask
  R1  [3200] counts, [3202] = last start worked, and the reset at power-up
  K1  0x03EB8C: every coil is masked 16 calls after the ignition is switched off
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


class M:
    def __init__(s, ect=-20.0, rpm=200.0, restart=1, count=0, ok=1):
        s.e = T.machine(C)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for a in range(0x7E74, 0x7E90):
            s.b(a, 0)
        s.f(0x6350, ect); s.f(0x6624, rpm); s.f(0x895C, 1200.0)
        s.b(0x3158, restart); s.b(0x3200, count); s.b(0x3202, ok)
        s.b(0x72A0, 0); s.b(0x65F1, 0); s.b(0x65C5, 1); s.b(0x726C, 1); s.b(0x65BD, 1); s.b(0x82B4, 0)
        s.w(0x82BC, 0); s.w(0x82B8, 0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a, n=1): return s.e.read(A(a), n)

    def run(s, *fns):
        for a in fns:
            s.e.steps = 0
            s.e.call(a)
        return s.e.R[0]


R = ((0x3E868, 0x3EBD8), (0x46BCC, 0x46CD0), (0xD2970, 0xD2974), (0xD29AA, 0xD29AC), (0xD29F4, 0xD2A08), (0xAE140, 0xAE158))
report('I1', all(i[a:b] == C[a:b] for i in (T.STOCK, T.REV_E) for a, b in R), 'code and constants identical in the three bins')


def limit(e):
    m = M(ect=e); m.run(0x3E9C8)
    return m.g(0x7E74)


l = {e: limit(float(e)) for e in (-40, -26, -25, -16, -15, -4, -3, 0, 85)}
report('L1', l == {-40: 0, -26: 0, -25: 4, -16: 4, -15: 3, -4: 3, -3: 0, 0: 0, 85: 0}, f'counts without spark by coolant: {l}')


def crank(n=8, **k):
    """n turns of the count: position 4 adds one, position 0 picks the mode."""
    m = M(**k); m.run(0x3E9C8)
    o = []
    for _ in range(n):
        m.b(0x65F1, 0); m.run(0x3E8DC); o.append(m.g(0x7E88))
        m.b(0x65F1, 4); m.run(0x3E8DC)
    return o


c = {'-20 C, restart': crank(), '-10 C, restart': crank(ect=-10.0), '-20 C, first start': crank(restart=0), '+20 C, restart': crank(ect=20.0), 'running at 900': crank(rpm=900.0)}
report('M1', c == {'-20 C, restart': [0] * 4 + [1] * 4, '-10 C, restart': [0] * 3 + [1] * 5, '-20 C, first start': [1] * 8, '+20 C, restart': [1] * 8, 'running at 900': [2] * 8}, f'mode: {c}')

o = {}
for mode in (0, 1, 2):
    m = M(); m.b(0x7E88, mode); m.w(0x82B8, 0x41); o[mode] = hex(m.run(0x46C9C) & 0xFFFF)
report('M2', o == {0: '0xffff', 1: '0x41', 2: '0x41'}, f'mask by mode (normal mask 0x41): {o}')

m = M(count=200, ok=1); m.b(0x65C5, 0); m.run(0x3EAA8); a = m.g(0x3200)
m = M(count=200, ok=0); m.b(0x65C5, 0); m.run(0x3EAA8); b = m.g(0x3200)
m = M(ok=1); m.b(0x726C, 1); m.run(0x3EA0C); c0 = m.g(0x3202)
m.b(0x726C, 0); m.f(0x6624, 899.0); m.run(0x3EA0C); c1 = m.g(0x3202)
m.f(0x6624, 901.0); m.run(0x3EA0C); c2 = m.g(0x3202)
report('R1', (a, b, c0, c1, c2) == (0, 200, 0, 0, 1), f'power-up: count kept 200 -> {a} after a start that worked, {b} after one that did not; [3202]: cranking {c0}, 899 rpm {c1}, 901 rpm (idle target 1200 - 300) {c2}')

m = M(); m.b(0x65BD, 0)
for x in (0x2B25C, 0x2B268, 0x2B274, 0x2B280):
    m.e.stub(x, r0=0)
n = 0
while n < 40:
    n += 1; m.run(0x3EB8C)
    if m.g(0x82B8, 2) == 0xFFFF:
        break
m.b(0x65BD, 1); m.run(0x3EB8C)
report('K1', n == 17 and m.g(0x82B8, 2) == 0, f'ignition off: all coils masked on call {n} (0.5 s at 32 ms); ignition on: mask {m.g(0x82B8, 2):#x}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
