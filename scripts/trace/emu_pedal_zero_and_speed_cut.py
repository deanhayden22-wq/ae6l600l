#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/pedal_zero_and_speed_cut_trace.txt -- pedal sensor zero learning [21D4] / [21DC], pedal percent
[64A8], and the pedal multiplier [64DC] (Batch 12 row 45, corrections item 240).

    python3 scripts/trace/emu_pedal_zero_and_speed_cut.py          (under a minute)

The whole 8 ms pedal task 0x021094 is run; the sensor inputs are [4118] and [411C].
  I1  code and constants are the same in 20.19c, stock and 20.19e
  P1  pedal percent [64D8] against sensor travel from the zero
  Z1  the zero follows a released pedal down, never up in one go
  Z2  the zero can never be set by a pressed pedal
  Z3  one false low reading: size of the shift and how it recovers
  Z4  lowest zero
  D1  dead travel [64D4]
  V1  pedal multiplier by speed and rpm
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
    REC = {0x21D4: 5.795, 0x21DC: 6.535, 0x21E4: 6.535, 0x21EC: 6.535, 0x21F4: 0.}

    def __init__(s, rest=5.3, z=None, learned=1):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x29AE0, 0x29AF0, 0x297A0, 0x299BC, 0x29B30, 0x717B2, 0x211A6): s.e.stub(x, r0=0)
        for a in range(0x6490, 0x653C, 4): s.e.write(A(a), 4, 0)
        for k, v in {**s.REC, **(z or {})}.items(): s.rec(k, v)
        s.kb(0x21FC, 0); s.kb(0x21FE, learned)
        for a in (0x6155, 0x85D7, 0x65CA, 0x5DB5, 0x5FB8, 0x61F4, 0x5E93): s.b(a, 0)
        s.b(0x65C5, 1); s.e.write(A(0x67EC), 2, 5000); s.f(0x4130, 13.8); s.f(0x65FC, 0.); s.f(0x6624, 900.); s.f(0x60A8, 0.)
        s.rest = rest; s.sens(0.); s.call(0x2121C)

    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def kb(s, a, v): s.e.write(A(a), 2, (v << 8) | (~v & 0xFF))
    def call(s, x): s.e.steps = 0; s.e.call(x)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def sens(s, x): s.x = x; s.f(0x4118, s.rest + x); s.f(0x411C, s.rest + .74 + x)

    def run(s, x=None, n=60, v=None, rpm=None):
        if x is not None: s.sens(x)
        if v is not None: s.f(0x65FC, v)
        if rpm is not None: s.f(0x6624, rpm)
        for _ in range(n): s.call(0x21094)
        return s

    def ramp(s, to, per):
        while abs(s.x - to) > per: s.run(s.x + (per if to > s.x else -per), 1)
        return s.run(to, 25)

    def press(s, top=2., down=.04): return s.ramp(top, .1).ramp(0., down)

    z = property(lambda s: round(s.gf(0x21D4), 3))
    ped = property(lambda s: round(s.gf(0x64D8), 1))


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x21094, 0x21A3C), (0xBB5C8, 0xBBBF0), (0xC30A8, 0xC30B4), (0xC33E0, 0xC3460), (0xF8914, 0xF8930), (0xAB0A4, 0xAB140))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
m = M(rest=5.795); m.run(0., 80); p1 = {x: m.run(x, 30).ped for x in (0., .3, .6, .9, 1.5, 4., 7., 10., 13., 14.)}
report('P1', p1[0.] == 0 and p1[14.] == 100, f'travel over the zero -> pedal % {p1}  (zero {m.z})')
m = M(rest=5.3); seq = [m.z]
for k in range(10): seq.append(m.press().z)
quick = M(rest=5.3).press(down=.5).z; moving = M(rest=5.3); moving.run(v=40.); mv = moving.press().z
report('Z1', abs(seq[-1] - 5.3) < .01 and quick == mv == 5.795, f'pedal rests at 5.3; zero after each press and steady release at a standstill {seq}; quick release {quick}; at 40 km/h {mv}')
m = M(rest=5.3, z={0x21D4: 5.3}); m.ramp(2., .1).ramp(.4, .04).run(.4, 200); b = m.z; m.ramp(0., .04)
report('Z2', b == 5.3 == m.z, f'released only to 0.4 over the zero: zero stays {b}')
m = M(rest=5.3, z={0x21D4: 5.3}); m.run(0., 100); p0 = m.run(5., 60).ped; m.run(0., 60); m.rest = 4.8; m.press(); z1 = m.z; m.rest = 5.3; p2 = m.run(5., 60).ped; pr = m.run(0., 300).ped; rec = []
for k in range(4):
    n = M(rest=5.3, z={0x21D4: m.z, 0x21DC: m.gf(0x21DC)}); n.run(v=60.); n.run(v=0.); n.press(); rec.append(n.z); m = n
report('Z3', z1 > 5.2 and abs(p2 - p0) < 1, f'sensor 0.5 low for one release: zero 5.3 -> {z1}; the same pedal reads {p0} -> {p2} %, released {pr} %; zero after later drives {rec}')
f = M(rest=3.3); [f.press() for _ in range(45)]; report('Z4', abs(f.z - 3.379) < .01, f'pedal resting at 3.3: the zero stops at {f.z}')
v1 = {}
for rpm in (5000., 5100., 6500.):
    for v in (200., 227., 231., 240.): m = M(rest=5.3, z={0x21D4: 5.3, 0x21DC: 6.04}); m.run(14., 40, v=v, rpm=rpm); v1[(rpm, v)] = (round(m.gf(0x64DC), 2), m.ped)
report('V1', v1[(6500., 227.)][1] == 100 and v1[(6500., 231.)][1] < 21 and v1[(5000., 231.)][1] == 100, f'(rpm, km/h) -> (multiplier, pedal % shown at full pedal) {v1}')
m = M(rest=5.3, z={0x21D4: 5.3}); m.run(0., 100); d = [round(m.gf(0x64D4), 3)]
for x in (.2, 2.): m.run(x, 500); d.append(round(m.gf(0x64D4), 3))
report('D1', d[0] == .56 and max(d) < .57, f'dead travel over the zero: settled {d[0]}, after 4 s resting at 0.2 {d[1]}, after 4 s at 2.0 {d[2]}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
