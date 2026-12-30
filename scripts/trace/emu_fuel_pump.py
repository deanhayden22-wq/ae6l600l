#!/usr/bin/env python3
"""Corrections item 324: when the fuel pump runs at 33, 67 and 100 %.

  I1  code, tables and settings equal in stock, 20.19c and 20.19e
  D1  0x04B9A2: the two step bytes -> duty
  F1  0x04BDAA: fuel flow in l/h from injector time and rpm, with the fixed 9.42 cc/s injector
  S1  0x04BDAA: flow needed for each step against manifold pressure, warm battery
  S2  from 394 mmHg over atmosphere up the pump is at 100 % at any flow; battery voltage does not matter
  S3  a non-zero open-loop delay addend [7A14] gives 100 %
  G1  0x04BA1A: what gives 100 % before flow is looked at, and what stops the pump
  O1  0x04BC28: the short pump stop at switch input [65D2]
  R1  a planned 1000 cc injector with the 9.42 setting left: where the steps move
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b
UF = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh(d=(), rom=C):
    e = mk(rom)
    for s in (0x3190, 0x317C):
        e.stub(s, r0=0)
    e.stub(0x80C6, r0=0)
    for (a, n), v in dict(d).items():
        e.write(A(a), n, F(v) if isinstance(v, float) else v)
    return e


B = lambda a: (a, 1)
W = lambda a: (a, 2)
L = lambda a: (a, 4)
report('I1', all(b[0x4B970:0x4BF90] == C[0x4B970:0x4BF90] and b[0xD6010:0xD6090] == C[0xD6010:0xD6090] and b[0xAE774:0xAE79C] == C[0xAE774:0xAE79C] for b in BINS.values()), 'equal in all three bins')


def duty(a, b, stop=0):
    e = fresh({B(0x8368): a, B(0x8369): b, B(0x836A): stop}); call(e, 0x4B9A2)
    return round(UF(e.read(A(0x8354), 4)), 1)


d = {(a, b): duty(a, b) for a in (0, 1) for b in (0, 1)}
report('D1', d == {(0, 0): 0.0, (0, 1): 66.7, (1, 0): 33.3, (1, 1): 100.0} and duty(1, 1, 1) == 0.0, f'(byte [8368], byte [8369]) -> duty %: {d}; byte [836A] = 1 -> 0')


def flow(us, rpm, gauge, batt=14.0, addend=0.0, n=300, start=0.0):
    e = fresh({L(0x7D94): us, L(0x6624): rpm, L(0x6210): gauge, L(0x4130): batt, L(0x7A14): addend, L(0x8360): start, B(0x8374): 0, B(0x8375): 0, L(0x7328): 0.0})
    for _ in range(n):
        call(e, 0x4BDAA)
    s = (e.read(A(0x8368), 1), e.read(A(0x8369), 1))
    return UF(e.read(A(0x8360), 4)), {(1, 0): 33, (0, 1): 67, (1, 1): 100}[s]


q = flow(10000.0, 3000.0, 0.0, n=12)[0]
real = 10000e-6 * 9.420849 * 4 * 3000 / 2 * 60 / 1000
report('F1', abs(q - real) < 0.05, f'10 ms at 3000 rpm -> [8360] = {q:.2f}; 4 injectors of 9.42 cc/s open 10 ms once every two turns = {real:.2f} l/h')


def edge(step, gauge, batt=14.0):
    lo, hi = 0.0, 80.0
    for _ in range(14):
        mid = (lo + hi) / 2
        if flow(mid / (3000 * 9.420849 * 1.2e-7), 3000.0, gauge, batt, n=1, start=mid)[1] >= step:
            hi = mid
        else:
            lo = mid
    return round(hi, 1)


P = (-600.0, -450.0, -300.0, -150.0, 0.0, 150.0, 300.0, 400.0, 900.0)
s67, s100 = {int(p): edge(67, p) for p in P}, {int(p): edge(100, p) for p in P}
report('S1', s67[0] == 0 and 13 < s100[0] < 14.5 and 13 < s67[-600] < 15 and 33 < s100[-600] < 36, f'flow (l/h) from which the step is reached, by pressure over atmosphere in mmHg: 67 % {s67}; 100 % {s100}')
report('S2', s100[400] == 0 and s100[900] == 0 and edge(100, -300.0, 9.0) == s100[-300] and flow(0.0, 0.0, 900.0)[1] == 100, 'at 400 and 900 mmHg over atmosphere: 100 % at zero flow; at 9 V the same steps')
z = {k: flow(2000.0, 800.0, -500.0, addend=k)[1] for k in (0.0, 0.01)}
report('S3', z == {0.0: 33, 0.01: 100}, f'idle, [7A14] -> step: {z}')

BASE = {B(0x8E98): 0, L(0x4130): 14.0, B(0x65AE): 0, W(0x67EC): 5000, B(0x65C1): 0, B(0x8F24): 0, B(0x85D7): 0, B(0x65F6): 0, B(0x8366): 200, B(0x8373): 0, B(0x8372): 0, B(0x836C): 0,
        L(0x7D94): 2000.0, L(0x6624): 800.0, L(0x6210): -500.0, L(0x7A14): 0.0, L(0x8360): 2.0, B(0x8374): 0, B(0x8375): 0, L(0x7328): 0.0, B(0x8F1D): 0, B(0x8F22): 0,
        L(0x6354): 20.0, L(0x6350): 85.0, L(0x6364): 30.0, L(0x65FC): 0.0, W(0x67EE): 100, B(0x65C4): 0, B(0x8377): 0, W(0x8370): 0}


def step(ch=()):
    d = dict(BASE); d.update(dict(ch)); e = fresh(d); call(e, 0x4BA1A)
    return {(0, 0): 0, (1, 0): 33, (0, 1): 67, (1, 1): 100}[(e.read(A(0x8368), 1), e.read(A(0x8369), 1))]


HOT = {L(0x6354): 90.0, L(0x6350): 95.0, L(0x6364): 75.0, W(0x67EE): 600, B(0x65C4): 1, B(0x85D7): 1, B(0x8377): 1, W(0x8370): 180}
g = {'idle, warm': step(), 'battery 7.9 V': step({L(0x4130): 7.9}), 'first 30 s (3749 passes)': step({W(0x67EC): 3749}), '3750 passes': step({W(0x67EC): 3750}), 'hot idle with A/C, 3 min standing': step(HOT),
     'the same, start coolant 210 C': step({**HOT, L(0x6354): 210.0}),
     'the same, air 65 C': step({**HOT, L(0x6364): 65.0}), 'the same, no A/C': step({**HOT, B(0x65C4): 0}), 'key-off sequence': step({B(0x8E98): 1}), 'no crank pulse 1 s': step({B(0x8373): 31}),
     'no crank pulse 1 s, first 2 s': step({B(0x8373): 31, B(0x8366): 10}), 'no crank pulse, starter': step({B(0x8373): 31, B(0x65AE): 1})}
report('G1', list(g.values()) == [33, 100, 100, 33, 33, 100, 33, 33, 0, 0, 33, 33], f'{g}')

e = fresh({B(0x65D2): 0, B(0x65A9): 1, B(0x726C): 0, W(0x8364): 0xFFFF, W(0x836E): 0xFFFF, B(0x8367): 0, B(0x836B): 0})
seq = []
for t in range(40):
    e.write(A(0x65D2), 1, 1 if t >= 5 else 0); call(e, 0x4BC28); seq.append(e.read(A(0x836A), 1))
on = [i for i, v in enumerate(seq) if v]
report('O1', on == [5, 6, 7, 16, 17, 18, 27, 28, 29, 38, 39], f'input [65D2] = 1 from pass 5 (16 ms each): pump off in passes {on}')
seq = []
for t in range(300):
    call(e, 0x4BC28); seq.append(e.read(A(0x836A), 1))
n1 = sum(1 for i in range(1, 300) if seq[i] > seq[i - 1])
report('O1b', e.read(A(0x8367), 1) == 5 and n1 <= 2, f'at most {e.read(A(0x8367), 1)} stops while the input stays')
cc = lambda real_per_s, g: round(s100[g] * real_per_s / 9.420849, 1)
r = {g: (s100[g], cc(1000 / 60, g)) for g in (-300, 0, 150, 300, 400)}
report('R1', r[0][1] > 24 and r[400][1] == 0, f'real flow (l/h) at the 100 % step, now -> with 1000 cc/min injectors and the setting left at 9.42: {r}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
