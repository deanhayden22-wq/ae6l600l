#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/gearbox_cylinder_cut_trace.txt -- cylinder cut [7D2C] asked for by an automatic gearbox, and the
flag [7D18] (Batch 12 row 47, corrections item 242).

    python3 scripts/trace/emu_gearbox_cylinder_cut.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  A1  automatic ([65C5] = 0): number of firings of eight that keep fuel, against the torque reduction asked
  A2  automatic: which cylinders are cut over 16 firings, and that every cylinder gets its share
  M1  manual ([65C5] = 1): random message bytes never give a cut
  F1  [7D18]: 1 while another unit's cut [7D11] is on, and how long after it ends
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
RNG = random.Random(242)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s, manual):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190, 0x3D2FC, 0x299BC): s.e.stub(x, r0=0)
        for lo, hi in ((0x5D00, 0x5F00), (0x7D00, 0x7D50)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        s.b(0x65C5, int(manual)); s.b(0x65F6, 0); s.f(0x6624, 3000.); s.f(0x6350, 88.); s.call(0x3C7D8)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def call(s, x): s.e.steps = 0; s.e.call(x); return s

    def fire(s, cyl): s.b(0x65F3, cyl); s.call(0x3C7EE); return [s.g(0x7D2F + i) for i in range(4)]


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x3C67A, 0x3C784), (0x3C7D8, 0x3CB8C), (0x167F0, 0x16BE4), (0x14EB6, 0x14EF0), (0xCC538, 0xCC53C), (0xCBDA2, 0xCBDA8), (0xAD420, 0xAD448), (0xAD7C4, 0xAD7E0))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
a1 = {}
for own in (200., 350.):
    for ask in (0., 15., 25., 50., 75., 90., 100.):
        m = M(False); m.b(0x5DD8, 1); m.f(0x5D5C, own); m.f(0x5E64, ask); m.fire(1); a1[(own, ask)] = round(m.gf(0x7D24), 1), m.g(0x7D2C)
report('A1', a1[(200., 0.)][1] == 8 and a1[(200., 100.)][1] <= 1, f'(own torque, reduction asked %) -> (kept, whole firings kept of 8) {a1}')
m = M(False); m.b(0x5DD8, 1); m.f(0x5D5C, 200.); m.f(0x5E64, 50.); h = []
for k in range(16): h.append(m.fire((1, 3, 2, 4)[k % 4]))
report('A2', 0 < sum(map(sum, h)) < 64, f'half reduction, bytes [7D2F..7D32] per firing: {["".join(map(str, x)) for x in h]}')
bad = 0; seen = set()
m = M(True)
m.e.stub(0x5EA4, r0=0)
for k in range(400):
    for a in range(0x5E70, 0x5E90): m.b(a, RNG.randrange(256))
    m.f(0x5D5C, RNG.choice((0., 100., 250., 400.))); m.f(0x6624, RNG.uniform(1000, 6500)); m.b(0x5D86, RNG.randrange(2)); m.b(0x5D85, RNG.randrange(2))
    m.call(0x167F0).call(0x16BAE).call(0x14EB6); h = m.fire(1 + k % 4); bad += m.g(0x7D2C) != 8 or any(h); seen.add((m.g(0x5E96), round(m.gf(0x5E64), 1), m.g(0x5DD8)))
report('M1', bad == 0, f'400 random message states: {bad} cuts; ([5E96], [5E64], [5DD8]) seen {seen}')
m = M(True); q = []
def c(v): m.b(0x7D11, v); m.call(0x3C6F0); return m.g(0x7D18)
q.append(c(0)); on = [c(1) for _ in range(20)]; n = 0
while c(0) and n < 1000: n += 1
report('F1', q == [0] and all(on) and 200 < n < 300, f'before 0, during the cut 1, then {n} more calls of 0x03C6F0')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
