#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/clutch_lift_retard_trace.txt -- the closed-pedal timing terms [7EC0] and [7EC8]
(Batch 10 row 31, corrections item 226).

    python3 scripts/trace/emu_clutch_lift_retard.py          (a few seconds)

  I1  code, constants and tables are the same in 20.19c, stock and 20.19e
  C1  0x03EEB2: which conditions set [7EEC], and that it then holds until the pedal opens
  C2  0x03EEB2 -> 0x03EF58 -> 0x03F00C: the pull [7EC8] by manifold pressure, fixed at the start, gone at once when the pedal opens
  C4  0x03EF58: the pull ends 100 calls after byte [6254] goes to 1, and never starts if [6254] was 1 all along
  C3  0x03EEB2: the rpm band 7900 / 8000
  D1  0x03EBD8: [7EEA] needs coolant >= 200, so the [7EC0] cap never loads
  D2  0x03EBD8 with coolant 200: what [7EEA] would need otherwise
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
    def __init__(s, **k):
        s.e = T.machine(C)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for a in range(0x7EC0, 0x7F10):
            s.e.write(A(a), 1, 0)
        s.set(rpm=3000.0, dn=20.0, ect=85.0, kph=60.0, closed=1, clutch=1, mode=1, start=0, map=700.0, iat=30.0, gear=0, neutral=0, rel=0, dth=0.0)
        s.set(**k)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def gf(s, a): return struct.unpack('>f', struct.pack('>I', s.e.read(A(a), 4)))[0]
    def g(s, a): return s.e.read(A(a), 1)

    def set(s, **k):
        F = dict(rpm=0x6624, dn=0x6634, ect=0x6350, kph=0x65FC, map=0x620C, iat=0x6364, dth=0x62F4)
        B = dict(closed=0x64F5, clutch=0x65D0, mode=0x65C5, start=0x6254, gear=0x6810, neutral=0x65C0, rel=0x85D7)
        for n, v in k.items():
            s.f(F[n], v) if n in F else s.b(B[n], v)

    def run(s, *fns):
        for a in fns:
            s.e.steps = 0
            s.e.call(a)


FL = (0x3EEB2, 0x3EF58, 0x3F00C)
R = ((0x3EB8C, 0x3F5B0), (0xD2A40, 0xD2ABC), (0xD2977, 0xD2979), (0xD29AE, 0xD29B2), (0xADB10, 0xADB24))
report('I1', all(i[a:b] == C[a:b] for i in (T.STOCK, T.REV_E) for a, b in R), 'code, constants and table records identical in the three bins')


def trig(**k):
    m = M(**k); m.run(*FL)
    return m.g(0x7EEC)


base = dict(all_met={}, rise_10=dict(dn=10.0), rise_9=dict(dn=9.9), clutch_up=dict(clutch=0), pedal_open=dict(closed=0), kph_20=dict(kph=20.0), kph_19=dict(kph=19.9), coolant_m1=dict(ect=-1.0), mode_0=dict(mode=0))
o = {n: trig(**k) for n, k in base.items()}
m = M(); m.run(*FL)
hold = []
for k in (dict(clutch=0), dict(dn=-50.0), dict(kph=5.0), dict(closed=0)):
    m.set(**k); m.run(*FL); hold.append(m.g(0x7EEC))
report('C1', [n for n, v in o.items() if v] == ['all_met', 'rise_10', 'kph_20'] and hold == [1, 1, 1, 0],
       f'set: {[n for n, v in o.items() if v]}; not: {[n for n, v in o.items() if not v]}; then clutch up, rpm falling, slow: held {hold[:3]}; pedal open: {hold[3]}')

p = {}
for mm in (300, 400, 500, 600, 700, 1000):
    m = M(map=float(mm)); m.run(*FL); p[mm] = round(m.gf(0x7EC8), 2)
m = M(map=750.0); m.run(*FL); a = m.gf(0x7EC8); m.set(map=250.0, clutch=0)
for _ in range(200):
    m.run(*FL)
b = m.gf(0x7EC8); m.set(closed=0); m.run(*FL); c = m.gf(0x7EC8)
report('C2', p == {300: 7.38, 400: 7.38, 500: 9.84, 600: 16.17, 700: 20.04, 1000: 20.04} and round(a, 2) == round(b, 2) == 20.04 and c == 0.0,
       f'pull by manifold pressure (mmHg) at the start: {p}; pressure then drops to 250 for 200 calls: {b:.2f}; pedal open, one call: {c:.1f}')

def life(before, delay):
    """[6254] = before for 200 calls with the pedal open, then lift; [6254] = 1 after `delay` calls.  Calls with a pull."""
    m = M(closed=0, start=before, map=750.0)
    for _ in range(200):
        m.run(0x3EEB2, 0x3EF58)
    m.set(closed=1)
    n = 0
    for i in range(300):
        if i == delay:
            m.set(start=1)
        m.run(*FL)
        n += m.gf(0x7EC8) > 0
    return n


t0, t1, t2 = life(0, 0), life(0, 10), life(1, 0)
report('C4', (t0, t1, t2) == (100, 110, 0), f'the pull ends 100 calls (0.80 s) after [6254] goes to 1: {t0} calls, {t1} when it goes to 1 ten calls late; [6254] = 1 all along: {t2} calls, never a pull')

r = {x: trig(rpm=float(x)) for x in (1000, 7900, 7950)}
m = M(rpm=7900.0); m.run(*FL); q = []
for x in (7950.0, 8000.0, 8001.0):
    m.set(rpm=x, closed=0); m.run(*FL); m.set(closed=1); m.run(*FL); q.append(m.g(0x7EEC))
report('C3', r == {1000: 1, 7900: 1, 7950: 0} and q == [1, 1, 0], f'rpm band: on at or under 7900, off above 8000: {r}, {q}')


def cap(n=60, **k):
    m = M(rel=1, clutch=0, closed=0, **k)
    m.f(0x7EC0, 69.65); m.f(0x805C, 0.0); m.f(0x73E8, 0.0); m.f(0x62FC, 0.0); m.f(0x62F8, 0.0); m.b(0x8F16, 0)
    m.run(0x3EBD8, 0x3F00C); m.set(rel=0)
    s = 0
    for _ in range(n):
        m.run(0x3EBD8); s += m.g(0x7EEA)
    return s


d = {e: cap(ect=e) for e in (-20.0, 85.0, 120.0, 199.9)}
report('D1', not any(d.values()), f'calls with [7EEA] = 1 in the 60 after a pedal press, by coolant: {d}')
z = {'200 C': cap(ect=200.0), 'rpm 4000': cap(ect=200.0, rpm=4000.0), 'neutral': cap(ect=200.0, neutral=1), '4 km/h': cap(ect=200.0, kph=4.0), 'fast throttle close': cap(ect=200.0, dth=-6.0)}
report('D2', z['200 C'] == 49 and not any(v for k, v in z.items() if k != '200 C'), f'with coolant 200: {z}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
