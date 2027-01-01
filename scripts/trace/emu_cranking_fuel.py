#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cranking_fuel_trace.txt -- the injector pulse while cranking
(Batch 11 row 35, corrections item 230).

    python3 scripts/trace/emu_cranking_fuel.py          (a few seconds)

  I1  code and tables are the same in 20.19c, stock and 20.19e
  K1  start kind [72A1]: 0 first start, 1 key cycled after a run, 2 stalled and cranked again
  B1  0x02FC5C: which of the six "Cranking Fuel Injector Pulse Width" tables is used
  F1  long-crank fuel reduction [72F4]
  P1  the whole pulse, through every writer, at several coolant temperatures
  P2  accelerator to the floor
  X1  the addend [7300] stays 0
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
    def __init__(s, ect=80.0, rpm=250.0, mapp=760.0, pedal=0.0):
        s.e = T.machine(C)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        s.e.stub(0xDCE4, r0=0)
        s.e.stub(0x24CA0, r0=0)
        for a in list(range(0x7268, 0x7310)) + list(range(0x3158, 0x316A)):
            s.b(a, 0)
        for a, v in ((0x65F1, 0), (0x726C, 1), (0x726D, 1), (0x65BD, 1), (0x65C1, 0), (0x65C5, 0), (0x90BE, 0), (0x90C1, 0), (0x65F6, 0), (0x8E98, 0), (0x8368, 0), (0x8369, 0)):
            s.b(a, v)
        for a, v in ((0x6350, ect), (0x6354, ect), (0x6624, rpm), (0x620C, mapp), (0x64D8, pedal), (0x6364, 20.0), (0x4130, 12.0)):
            s.f(a, v)
        s.e.write(A(0x7E4C), 4, 0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def g(s, a): return s.e.read(A(a), 1)
    def r(s, a): return T.b2f(s.e.read(A(a), 4))

    def run(s, *fns):
        for x in fns:
            s.e.steps = 0
            s.e.call(x)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x2F494, 0x2F550), (0x2F6E0, 0x2F83E), (0x2F974, 0x2FEF6), (0xAC2B0, 0xAC324), (0xAC34C, 0xAC3A0), (0xAC8B8, 0xAC948), (0xAD524, 0xAD594), (0xCD2E6, 0xCD3A6), (0xCBDDC, 0xCBE00), (0xCBC1C, 0xCBC26), (0xCBBC8, 0xCBBD4), (0xCF680, 0xCF7AC))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

# K1: tasks 0x02F718 + 0x02F768 (32 ms) and 0x02F6E0 while cranking
def step(m, crank, key, n=1):
    m.b(0x726C, crank); m.b(0x65BD, key)
    for _ in range(n):
        m.run(0x2F718, 0x2F768, 0x2F6E0)
    return m.g(0x72A1)

m = M(ect=80.0)
k = {'first': step(m, 1, 1, 5)}
step(m, 0, 1, 20)
k['stall, crank again'] = step(m, 1, 1, 3)
step(m, 0, 1, 20); step(m, 1, 0, 40)
k['key off 1.3 s, warm'] = step(m, 1, 1, 3)
step(m, 0, 1, 20); step(m, 1, 0, 80)
k['key off 2.6 s, warm'] = step(m, 1, 1, 3)
m = M(ect=20.0); step(m, 0, 1, 20); step(m, 1, 0, 1800)
k['key off 58 s, 20 C'] = step(m, 1, 1, 3)
m = M(ect=20.0); step(m, 0, 1, 20); step(m, 1, 0, 1900)
k['key off 61 s, 20 C'] = step(m, 1, 1, 3)
report('K1', list(k.values()) == [0, 2, 1, 0, 1, 0], f'start kind: {k}')

want = {(0, 0): 34000.0, (0, 1): 16800.0, (0, 2): 9600.0, (1, 0): 33000.0, (1, 1): 16800.0, (1, 2): 9600.0}
got = {}
for (t, kind) in want:
    m = M(ect=10.0); m.b(0x90C1, t); m.b(0x72A1, kind); m.run(0x2FC5C)
    got[(t, kind)] = round(m.r(0x72FC), 1)
report('B1', got == want, f'10 C, (tumble valves start open, start kind) -> pulse us: {got}')

# F1
tl = {}
for ect in (-20.0, 80.0):
    m = M(ect=ect); m.run(0x2FB88)
    first = last = None
    for n in range(1, 200):
        m.run(0x2FB84)
        v = m.r(0x72F4)
        if first is None and v < 1.0: first = n
        if last is None and abs(v - 0.3) < 1e-6: last = n
    tl[ect] = (round(first * 0.128, 1), round(last * 0.128, 1), round(m.r(0x72F4), 3))
m.b(0x65F6, 1); m.run(0x2FB6C)
report('F1', tl[80.0][2] == 0.3 and m.r(0x72F4) == 1.0, f'coolant: (reduction starts s, ends s, factor) {tl}; back to 1 when the engine stops: {m.r(0x72F4)}')

def pulse(**k):
    m = M(**k)
    m.run(0x2F718, 0x2F6E0, 0x2FA94, 0x2FB88, 0x2FC5C, 0x2FD42, 0x2F974)
    return round(m.e.read(A(0x72DC), 4) and m.r(0x72DC), 0)

p = {t: round(pulse(ect=t) / 1000, 1) for t in (-20.0, 0.0, 20.0, 50.0, 80.0, 95.0)}
q = {mm: round(pulse(mapp=mm) / 1000, 2) for mm in (760.0, 568.0, 312.0)}
report('P1', p[80.0] < p[20.0] < p[-20.0] and q[312.0] < q[760.0], f'first start, 250 rpm, throttle shut, 760 mmHg: ms by coolant {p}; by manifold pressure at 80 C {q}')
q = {pp: pulse(pedal=pp) for pp in (0.0, 60.0, 80.0, 90.0)}
report('P2', q[90.0] == 0.0 and q[60.0] == q[0.0], f'pulse us by accelerator reading: {q}')

m = M(ect=118.5); m.b(0x65C1, 1)
for _ in range(300):
    m.run(0x2FD42, 0x2FD8C, 0x2FE7E)
report('X1', m.r(0x7300) == 0.0 and m.g(0x7306) == 0, 'addend [7300] = 0 even with the test connector, 118.5 C and 300 passes')

print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
