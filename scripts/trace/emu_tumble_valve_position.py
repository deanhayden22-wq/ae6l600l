#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/tumble_valve_position_trace.txt -- learned end positions of the tumble valves [21AC]..[21D0]
(Batch 13 row 52, corrections item 247).

    python3 scripts/trace/emu_tumble_valve_position.py          (under a minute)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x0209DC: position % = (reading - closed) / (open - closed) x 100, for both valves
  A2  from the defaults a real valve is learned to 0 and 100 within seconds of motor drive
  A3  no learning at low battery or with a valve fault; a fault [2995C] = 2 forces 0 or 100
  B1  0x020E6A: each key-on backs the learned ends off a little so that they are learned again
  C1  no valves (constant sensor): where the reading ends up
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
    def __init__(s):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for lo, hi in ((0x21A8, 0x21D4), (0x6450, 0x6490)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        s.f(0x4130, 14.0); s.f(0x6624, 800.0); s.fault = [0, 0, 0]; s.drive(1)
        for i, x in enumerate((0x2996C, 0x2995C, 0x298E8)): s.e.stub(x, fn=lambda q, i=i: q.R.__setitem__(0, s.fault[i]))
        s.call(0x20F32)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def drive(s, d): s.dir = d; s.e.stub(0x61486, r0=d); s.e.stub(0x61496, r0=d)
    def call(s, *x):
        for y in x: s.e.steps = 0; s.e.call(y)
        return s
    def ends(s): return [round(s.gf(a), 2) for a in (0x21AC, 0x21B4, 0x21BC, 0x21C4)]
    def pos(s): return [round(s.gf(a), 1) for a in (0x6458, 0x645C)]
    def run(s, a, b, n):
        s.f(0x44A8, a); s.f(0x44AC, b)
        for _ in range(n): s.call(0x209DC)
        return s


R = [T.STOCK, T.REAL, T.REV_E]
spans = ((0x209DC, 0x20FF6), (0xC33CC, 0xC33E4), (0xC30A2, 0xC30AC), (0xC3160, 0xC3168), (0xAAFB8, 0xAAFD0))
if __name__ == '__main__':
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    m = M(); first = m.ends(); m.fault[1] = 0; m.f(0x4130, 5.0); m.run(64.25, 39.9, 1)
    report('A1', m.pos() == [50.0, 0.0], f'ends {first}: readings 64.25 and 39.9 -> {m.pos()} %')
    m = M(); log = []
    for cyc in range(6):
        m.drive(0); m.run(25.0, 27.0, 100); lo = m.pos(); m.drive(1); m.run(95.0, 97.0, 100); log.append((lo, m.pos(), m.ends()))
    print('      ', log)
    report('A2', abs(log[-1][0][0]) < 3 and log[-1][1][0] > 97, f'after {len(log)} moves: closed {log[-1][0]}, open {log[-1][1]}, ends {log[-1][2]}')
    out = {}
    for name in ('battery 5 V', 'fault'):
        m = M()
        if name == 'fault': m.fault[0] = 2
        else: m.f(0x4130, 5.0)
        m.drive(0); m.run(20.0, 20.0, 300); out[name] = (m.ends(), m.pos())
    forced = []
    for d in (0, 1):
        m = M(); m.fault[0] = 2; m.drive(d); m.run(60.0, 60.0, 3); forced.append(m.pos())
    report('A3', out['battery 5 V'][0] == first and out['fault'][0] == first, f'ends stay {out}; with 0x02996C = 2, drive 0/1 -> {forced}')
    m = M(); m.drive(0); m.run(25.0, 27.0, 200); m.drive(1); m.run(95.0, 97.0, 200); a = m.ends(); f = [m.g(x) for x in (0x21CC, 0x21CE, 0x21D0)]; m.call(0x20E6A)
    report('B1', m.ends() != a and [m.g(x) for x in (0x21CE, 0x21D0)] == [0, 0], f'{a} flags {f} -> key-on {m.ends()}')
    res = {}
    for v in (0.0, 30.0, 60.0, 124.0):
        m = M()
        for _ in range(8): m.drive(0); m.run(v, v, 200); lo = m.pos(); m.drive(1); m.run(v, v, 200)
        res[v] = (lo, m.pos(), m.ends())
    report('C1', res[0.0][0] == res[0.0][1] == res[30.0][0] == res[30.0][1] == [0.0, 0.0] and res[124.0][0] == res[124.0][1] == [100.0, 100.0] and 20 < res[60.0][0][0] < 80, f'constant reading -> (after close, after open, ends): {res}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
