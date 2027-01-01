#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/idle_cylinder_balance_trace.txt -- per-cylinder timing and fuel trims at idle
(Batch 10 row 30 and part of row 32, corrections item 225).

    python3 scripts/trace/emu_idle_cylinder_balance.py          (about 5 s)

  I1  code, constants and tables are the same in 20.19c, stock and 20.19e
  A1  0x023458: per cylinder, average and scatter of the speed loss [99AC] - [99A8] over ten of its firings
  T1  timing gate 0x042A78 (with its counter 0x042B5A)
  T2  timing trim 0x042B90: table of the average, kept records [320C + 8j]; x 0.75 once when the gate closes
  T3  timing trim applied by 0x042D54: only under 1000 rpm and load 0.5
  F1  fuel gate 0x038940
  F2  fuel trim 0x0389C4 + 0x038BD2: one step of 0.001 between the steadiest and the roughest cylinder, limit 0.03
  F3  fuel trim applied by 0x038C50: only under 900 rpm and load 0.5
  D1  0x04322A only resets the dead term [80C4]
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


class M:
    def __init__(s, img=C):
        s.e = T.machine(img)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for j in range(4):
            s.rec(0x320C + 8 * j, 0.0)
            s.rec(0x31BC + 8 * j, 0.0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def gf(s, a): return struct.unpack('>f', struct.pack('>I', s.e.read(A(a), 4)))[0]

    def run(s, a, **k):
        s.e.steps = 0
        s.e.call(a, **k)
        return s.e.R[0] & 0xFF

    def rec(s, a, v): s.run(0xBDBCC, regs={4: A(a)}, fregs={4: v})

    def idle(s, rpm=800.0, target=800.0, ect=85.0, load=0.3, fb=1, neutral=1, sw=0):
        s.f(0x6624, rpm); s.f(0x895C, target); s.f(0x6350, ect); s.f(0x63F8, load); s.b(0x8910, fb); s.b(0x65C0, neutral)
        s.b(0x65C5, 1); s.b(0x5BE2, 0); s.b(0x65BF, 0); s.b(0x6A29, 0x80 if sw else 0)

    def cyl(s, avg, scatter=(100.0,) * 4, n=1):
        for j in range(4):
            s.f(0x6764 + 4 * j, avg[j]); s.f(0x6774 + 4 * j, scatter[j]); s.b(0x6784 + j, n)


R = ((0x42A78, 0x432DE), (0x38928, 0x38D60), (0x23458, 0x235F8), (0xD2CB0, 0xD2CD4), (0xD2985, 0xD2986), (0xD29D8, 0xD29DE), (0xCC3A4, 0xCC3C4), (0xADF5C, 0xADFAC))
report('I1', all(i[a:b] == C[a:b] for i in (T.STOCK, T.REV_E) for a, b in R), 'code, constants and tables identical in the three bins')

# A1 -- ten firings of the cylinder in slot 0, after priming the ten-deep history
m = M(); m.idle(); m.b(0x7B62, 1); m.b(0x8098, 0)
for j in range(4):
    m.b(0x6784 + j, 0)
seq = [3.0, 5.0, 1.0, 3.0, 3.0, 7.0, -1.0, 3.0, 3.0, 3.0]
for d in seq:
    m.b(0x9FC6, 0); m.f(0x99A8, 800.0 - d); m.f(0x99AC, 800.0); m.run(0x23458)
av, sc = m.gf(0x6764), m.gf(0x6774)
report('A1', abs(av - 3.0) < 1e-3 and abs(sc - 12.0) < 1e-2,
       f'speed losses {seq}: average {av:.2f}, scatter (sum of distances from it) {sc:.1f}; positive = the cylinder lost speed')


def tgate(n=640, **k):
    m = M(); m.idle(**k); m.b(0x8098, 0); m.e.write(A(0x80AC), 2, 0); m.b(0x80AE, m.run(0x278D2)); m.b(0x80AF, m.run(0x278D2))
    for i in range(n):
        m.run(0x42B5A)
        m.run(0x42A78)
        if m.e.read(A(0x8098), 1) & 0x20:
            return i + 1
    return None


g = {'normal': tgate(), 'rpm 849': tgate(rpm=849.0), 'rpm 850': tgate(rpm=850.0), 'target 1099': tgate(target=1099.0), 'target 1100': tgate(target=1100.0), 'coolant 75': tgate(ect=75.0),
     'coolant 74': tgate(ect=74.0), 'idle control off': tgate(fb=0), 'in gear': tgate(neutral=0)}
report('T1', g == {'normal': 626, 'rpm 849': 626, 'rpm 850': None, 'target 1099': 626, 'target 1100': None, 'coolant 75': 626, 'coolant 74': None, 'idle control off': None, 'in gear': 626},
       f'timing gate opens after 626 calls (5.0 s): {[k for k, v in g.items() if v]}; never: {[k for k, v in g.items() if not v]}')

m = M(); m.idle(); m.b(0x8098, 0x20); m.b(0x80B0, 0); m.cyl((0.0, 3.0, 7.0, -5.0))
m.run(0x42B90)
t = [round(m.gf(0x320C + 8 * j), 2) for j in range(4)]
m.cyl((9.0, 9.0, 9.0, 9.0), n=2); m.run(0x42B90)
hold = [round(m.gf(0x320C + 8 * j), 2) for j in range(4)]
m.b(0x8098, 0); m.run(0x42B90); m.run(0x42B90)
q = [round(m.gf(0x320C + 8 * j), 2) for j in range(4)]
report('T2', t == [0.0, 1.41, 3.52, -2.46] and hold == t and q == [0.0, 1.05, 2.64, -1.85], f'average loss 0, 3, 7, -5 -> trim {t} deg; kept until the next ten; gate closed -> {q} once')

ap = {}
for nm, k in {'800 rpm': {}, '999 rpm': dict(rpm=999.0), '1000 rpm': dict(rpm=1000.0), 'load 0.5': dict(load=0.5)}.items():
    m = M(); m.idle(**k)
    for j, v in enumerate((1.0, 2.0, -3.0, 9.0)):
        m.rec(0x320C + 8 * j, v)
    m.b(0x8098, 0); m.run(0x42D20); m.run(0x42D54)
    ap[nm] = [round(m.gf(0x8088 + 4 * j), 2) for j in range(4)]
report('T3', ap['800 rpm'] == ap['999 rpm'] == [1.0, 2.0, -3.0, 4.0] and ap['1000 rpm'] == ap['load 0.5'] == [0.0] * 4, f'timing trim applied: {ap}')


def fgate(**k):
    m = M(); m.idle(**k); m.run(0x38940)
    return m.e.read(A(0x7B62), 1)


f = {'normal': fgate(), 'rpm 899': fgate(rpm=899.0, target=850.0), 'rpm 900': fgate(rpm=900.0, target=850.0), '100 off target': fgate(target=900.0), 'coolant 69': fgate(ect=69.0), 'load 0.5': fgate(load=0.5),
     'idle control off': fgate(fb=0), 'in gear': fgate(neutral=0)}
report('F1', [k for k, v in f.items() if v] == ['normal', 'rpm 899', 'in gear'], f'fuel gate open: {[k for k, v in f.items() if v]}; closed: {[k for k, v in f.items() if not v]}')


def fuel(sc, start=(0.0,) * 4, n=1):
    m = M(); m.idle(); m.b(0x7B62, 1)
    for j in range(4):
        m.rec(0x31BC + 8 * j, start[j])
    m.cyl((0.0,) * 4, sc)
    for _ in range(n):
        m.run(0x389C4); m.run(0x38BD2)
    return [round(m.gf(0x31BC + 8 * j), 4) for j in range(4)]


a1, a2, a3, a4 = fuel((5.0, 9.0, 7.0, 3.0)), fuel((5.0, 5.1, 7.0, 3.0)), fuel((5.0, 9.0, 7.0, 3.0), n=50), fuel((5.0, 9.0, 7.0, 3.0), start=(0, 0.03, 0, 0))
report('F2', a1 == [0, 0.001, 0, -0.001] and a2 == [0] * 4 and a3 == [0, 0.03, 0, -0.03] and a4[1] == 0.03,
       f'scatter 5, 9, 7, 3 -> {a1} (roughest richer, steadiest leaner); two cylinders within 0.2 -> no step; 50 steps -> {a3}')

ap = {}
for nm, k in {'800 rpm': {}, '900 rpm': dict(rpm=900.0), 'load 0.5': dict(load=0.5)}.items():
    m = M(); m.idle(**k)
    for j, v in enumerate((0.01, -0.01, 0.02, 0.0)):
        m.rec(0x31BC + 8 * j, v)
    m.run(0x38C50)
    ap[nm] = [round(m.gf(0x7B44 + 4 * j), 3) for j in range(4)]
report('F3', ap == {'800 rpm': [0.01, -0.01, 0.02, 0.0], '900 rpm': [0.0] * 4, 'load 0.5': [0.0] * 4}, f'fuel trim applied: {ap}')

o = []
for load, flag in ((0.3, 0), (0.0, 0), (0.3, 1)):
    m = M(); m.idle(load=load); m.f(0x80C4, 0.0); m.b(0x80C9, 1); m.b(0x80CA, 1); m.b(0x6254, flag)
    m.run(0x4322A)
    o.append(m.e.read(A(0x80C9), 1))
report('D1', o == [1, 0, 0] and all(x == 0 for x in C[0xD2D10:0xD2D14]), '0x04322A clears the request bytes [80C9] [80CA] at load 0 or with [6254] = 1, and never writes a timing value')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
