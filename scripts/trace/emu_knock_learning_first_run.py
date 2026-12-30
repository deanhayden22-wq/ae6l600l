#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/knock_learning_first_run_trace.txt -- the once-only wipe of the learned knock table and the last
unread functions of the knock range (Batch 12 row 48, corrections item 243).

    python3 scripts/trace/emu_knock_learning_first_run.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e; the constants that differ are printed
  W1  0x045B44 with the kept bits [3244] as left by a learned-state clear: first pass with [8278] = 1 wipes the 35 cells, once
  W2  the same with the bits as left after that: nothing changes in 200 passes
  W3  the second way in (byte [827D] = 1) works in the code, but [827D] is only written when byte 0x0D29A5 = 0xAA (it is 0)
  E1  0x045DF8: which cell value sends the ECU back to IAM learning (bits of [3244] = 0x0A), over a grid
  E2  chain 0x045DF8 -> 0x045A84 -> 0x045B44: a cell at -4 inside the window wipes the whole table in the same pass
  E3  the other way back: 4 or more cells learned up while IAM is 0.31..0.69
  E4  a cell at -11.4 arms it inside the window only (added after the owner's objection)
  R1  0x045A84: [8278] = 1 exactly when 4 conditions hold
  V1  0x0458A0 / 0x046104: a damaged kept record is reported
  B1  0x046A4A: rpm and load window for the learned table, with its hysteresis
  T1  0x04248C: factor [8068] is 1.0 in every state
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
        s.e = T.machine(img); s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): s.e.stub(x, r0=0)
        for lo, hi in ((0x8060, 0x8090), (0x8230, 0x82C0), (0x3230, 0x33B0)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        s.b(0x85D7, 0); s.b(0x65C5, 1); s.b(0x6254, 0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def call(s, x, **k): s.e.steps = 0; s.e.call(x, **k); return s.e.R[0] & 0xFF
    def cells(s): return [round(s.gf(0x3248 + 8 * i), 3) for i in range(35)]

    def learned(s, bits):
        for i in range(35): s.rec(0x3248 + 8 * i, -1.0 - i / 100)
        s.rec(0x3234, 0.75); s.rec(0x323C, 0.125); s.b(0x3244, bits); return s


R = [T.STOCK, T.REAL, T.REV_E]
spans = ((0x45A84, 0x45AC4), (0x45B44, 0x45BBC), (0x458A0, 0x4590A), (0x46104, 0x46158), (0x46A4A, 0x46ACC), (0x4248C, 0x42506), (0x469CE, 0x46A3A))
fl = lambda x, a: round(struct.unpack('>f', x[a:a + 4])[0], 3)
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), 'code identical; stock/20.19c/20.19e: ' +
       ', '.join(f'0x{a:06X} {[fl(x, a) for x in R]}' for a in (0xD2EE0, 0xD2EE4, 0xD2EDC, 0xD2F84, 0xD2F88)))
m = M().learned(0x0A); q = []
for k, on in enumerate((0, 0, 1, 1, 1)):
    m.b(0x8278, on); m.call(0x45B44); q.append((on, set(m.cells()) == {0.0}, round(m.gf(0x3234), 3), m.g(0x3244)))
    if k == 2:
        for i in range(35): m.rec(0x3248 + 8 * i, -2.0)
report('W1', [x[1] for x in q] == [False, False, True, False, False] and q[2][3] & 12 == 4, f'(rough-learning conditions, table all zero, IAM, kept bits) {q}')
m = M().learned(0x05); m.b(0x8278, 1); c0 = m.cells()
for _ in range(200): m.call(0x45B44)
report('W2', m.cells() == c0 and round(m.gf(0x3234), 3) == 0.75, 'bits already 01: table and IAM unchanged after 200 passes')
m = M().learned(0x05); m.b(0x827D, 1); m.b(0x85D7, 1); m.call(0x45B44)
report('W3', set(m.cells()) == {0.0} and all(x[0xD29A5] == 0 for x in R), f'[827D] = 1 with the pedal released wipes too; byte 0x0D29A5 = {[x[0xD29A5] for x in R]}')
def back(cell, adv, iam, learned=1, window=1, full=0):
    m = M().learned(0x05); m.rec(0x3234, iam); m.f(0x828C, cell); m.f(0x8258, adv); m.b(0x829D, learned); m.b(0x8277, window); m.b(0x829F, full); m.call(0x45DF8); return m


lim = {}
for adv in (3.0, 3.8, 6.0, 8.0, 9.5, 12.0):
    t = [x / 100 for x in range(0, -801, -5) if back(x / 100, adv, 1.0).g(0x3244) == 0x0A]; lim[adv] = t[0] if t else None
off = [back(-6.0, 8.0, 1.0, learned=0).g(0x3244), back(-6.0, 8.0, 1.0, window=0).g(0x3244), back(-6.0, 8.0, 0.30).g(0x3244)]
report('E1', lim[3.0] is None and all(abs(lim[a] + max(3.8, 0.4 * a)) < 0.06 for a in lim if a >= 3.8) and off == [5, 5, 5],
       f'knock advance -> first cell value that switches back {lim}; not just learned / outside window / IAM 0.30 -> {off}')
arm = [back(x, 5.27, 1.0).g(0x3244) for x in (-3.75, -4.0, -11.4)]; no = [back(-11.4, 5.27, 1.0, window=0).g(0x3244), back(-11.4, 3.0, 1.0).g(0x3244), back(-11.4, 5.27, 0.30).g(0x3244)]
report('E4', arm == [5, 10, 10] and no == [5, 5, 5] and fl(C, 0xD2F4C) == -15.0, f'inside the window -3.75, -4, -11.4 -> {arm}; -11.4 outside it / advance 3 / IAM 0.30 -> {no}; cell limit {fl(C, 0xD2F4C)}')
m = back(-4.0, 8.0, 1.0); a = len(set(m.cells())); m.call(0x45A84); m.call(0x45B44)
report('E2', a == 35 and set(m.cells()) == {0.0} and round(m.gf(0x3234), 2) == 1.0, f'35 cells before, all 0 after, IAM {round(m.gf(0x3234), 2)}')
q = {i: back(0.0, 8.0, i, learned=0, full=1).g(0x3244) == 0x0A for i in (0.25, 0.3125, 0.5, 0.625, 0.6875, 0.75, 1.0)}
m = M().learned(0x05); m.rec(0x3234, 0.5)
for i in range(4): m.rec(0x3248 + 8 * i, 5.0); m.e.write(A(0x3360 + 2 * i), 2, 0x01FE)
for _ in range(80): m.call(0x4687A)
report('E3', [k for k, v in q.items() if v] == [0.3125, 0.5, 0.625, 0.6875] and m.g(0x829F) == 1, f'IAM -> back {q}; 4 raised cells give [829F] = {m.g(0x829F)}')
bad = 0; hit = []
for b0 in (0, 1):
    for w in (0, 1):
        for y in (0, 1):
            for adv in (3.7, 3.8, 6.0):
                m = M(); m.b(0x3244, 8 | b0); m.b(0x8233, w); m.b(0x8277, y); m.f(0x8258, adv); m.call(0x45A84)
                want = b0 == 0 and w == 0 and y == 1 and adv >= fl(C, 0xD2EDC); bad += m.g(0x8278) != want; hit.append(want)
report('R1', bad == 0 and any(hit), f'24 cases, {bad} wrong: bit 0 of [3244] = 0, [8233] = 0, [8277] = 1, [8258] >= {fl(C, 0xD2EDC)}')
m = M().learned(0x0A)
for i in range(35): m.e.write(A(0x3360 + 2 * i), 2, 0x00FF)
q = [m.call(0x458A0), m.call(0x46104)]; m.e.write(A(0x3248 + 8 * 9), 4, T.f2b(3.0)); q.append(m.call(0x46104)); m.e.write(A(0x3234), 4, T.f2b(0.3)); q.append(m.call(0x458A0))
report('V1', q == [0, 0, 1, 1], f'good, good, cell 9 damaged, IAM damaged -> {q}')
m = M(); out = {}
for name, seq in (('rpm', [(r, 2.0) for r in (1400, 1550, 1650, 1550, 1450, 6250, 6350, 6450, 6350, 6250)]), ('load', [(3000, l) for l in (1.2, 1.27, 1.35, 1.27, 1.2, 3.4, 3.47, 3.55, 3.47, 3.4)])):
    out[name] = []
    for r, l in seq:
        m.call(0x46A4A, fregs={4: float(r), 5: l}); out[name].append((r if name == 'rpm' else l, all(m.g(0x82AD + i) for i in range(4))))
report('B1', [x[1] for x in out['rpm']] == [x[1] for x in out['load']] == [False, False, True, True, False, True, True, False, False, True], str(out))
s = set()
for c5 in (0, 1):
    for pl in (0, 1):
        for bit in (0, 2):
            m = M(); m.b(0x65C5, c5); m.b(0x6254, pl); m.b(0x8075, bit); m.f(0x8068, 1.0)
            for _ in range(40): m.call(0x4248C)
            s.add(m.gf(0x8068))
report('T1', s == {1.0}, f'values seen {s}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
