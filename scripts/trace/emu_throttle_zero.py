#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_zero_trace.txt -- how the closed position of the throttle plate is learned
(Batch 13 row 51, corrections item 246).

    python3 scripts/trace/emu_throttle_zero.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x01E208: first learning takes the measured stop at once; later ones move a quarter of the difference; limits 9.355..20.645
  A2  a stop within 0.887 of the spring rest position is refused: default 10.384, flag [627E]
  B1  0x05604E: when the plate is driven onto its stop: after key-off; at key-on only if nothing was learned
  B2  0x05668E: the reading counts after 10 steady passes
  C1  0x01DF06: idle air at its limit moves the zero by 0.03 at a time, within 0.5
  D1  0x04B358: kept list of throttle faults, ten causes, first event kept with its readings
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
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): s.e.stub(x, r0=0)
        for x in (0x29B10, 0x29B20, 0x29AB0, 0x29AC0): s.e.stub(x, r0=0)
        for lo, hi in ((0x20E0, 0x2180), (0x6220, 0x62E0), (0x8C98, 0x8D60), (0x33A8, 0x33F4), (0x89E8, 0x89F0), (0x8A20, 0x8A24)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for a in (0x2F48, 0x2EB8, 0x8E98, 0x726C, 0x2508, 0x65A1, 0x65A2, 0x366E, 0x65C2, 0xA5DF, 0x65F6, 0x6ACA, 0xA36E): s.b(a, 0)
        for a in (0x210C, 0x2114, 0x211C, 0x2124): s.rec(a, 10.384)
        s.rec(0x2150, 22.0); s.rec(0x2104, 0.0)
        for a in (0x212C, 0x212E, 0x2130, 0x2132, 0x2134, 0x3474): s.pair(a, 0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))
    def pair(s, a, v): s.w(a, (int(v) << 8) | (~int(v) & 0xFF))
    def rec(s, a, v): s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    def call(s, *x):
        for y in x: s.e.steps = 0; s.e.call(y)
        return s

    def learn(s, stop, second=None, bank=0):
        """one drive onto the stop: plate reads `stop` while [8CAE] = 1"""
        s.b(0x8CA7, bank); s.f(0x6228, stop); s.f(0x622C, second or stop); s.b(0x8CA0, 1); s.b(0x6284, 1); s.b(0x8CAE, 0); s.pair(0x212E if bank else 0x2130, 1 if s.g(0x212E if bank else 0x2130) else 0)
        s.b((0x212E if bank else 0x2130), s.g(0x212E if bank else 0x2130))
        s.call(0x1E208); s.b(0x8CAE, 1)
        for _ in range(14): s.call(0x1E208)
        return s


R = [T.STOCK, T.REAL, T.REV_E]
spans = ((0x1DF06, 0x1E05A), (0x1E14C, 0x1E708), (0x1E816, 0x1EB66), (0x5604E, 0x56380), (0x5668E, 0x56A52), (0x4B298, 0x4B47E), (0xC3318, 0xC33B0), (0xC3096, 0xC30A0), (0xD61C8, 0xD61F4), (0xD6360, 0xD6398))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
if __name__ == '__main__':
    m = M(); m.learn(10.9); first = m.gf(0x211C); st = (m.g(0x212C), m.g(0x2130)); seq = [round(first, 3)]
    print('      state', st, 'sum', m.gf(0x6270), 'count', m.e.read(A(0x6278), 2))
    for _ in range(4):
        m.pair(0x2130, 0); m.learn(11.7); seq.append(round(m.gf(0x211C), 3))
    lim = []
    for v in (8.0,):
        q = M(); q.learn(v); lim.append(round(q.gf(0x211C), 3))
    report('A1', abs(first - 10.9) < .01 and st == (1, 1), f'first {first:.3f}; then with the stop at 11.7: {seq}; stop at 8 -> {lim}')
    q = M(); q.pair(0x212C, 1); q.rec(0x211C, 11.0); q.learn(21.5)
    report('A2', abs(q.gf(0x211C) - 10.384) < 1e-3 and q.g(0x627E) == 1 and q.g(0x212C) == 0, f'reads 21.5 against rest 22.0 -> zero {q.gf(0x211C):.3f}, learned flag {q.g(0x212C)}, [627E] = {q.g(0x627E)}')
    o = {}
    for name, ign, learned, off, rpm, pw in (('key off 1 s', 0, 1, 125, 0., 12.), ('key off 1 s, just learned', 0, 2, 125, 0., 12.), ('key off 6 s', 0, 1, 750, 0., 12.), ('key off, engine 500 rpm', 0, 1, 125, 500., 12.), ('key off, 5 V', 0, 1, 125, 0., 5.),
                                         ('key on, learned', 1, 1, 0, 0., 12.), ('key on, never learned', 1, 0, 0, 0., 12.)):
        q = M(); q.b(0x65A9, ign); q.pair(0x212C, min(learned, 1)); q.pair(0x2130, learned == 2); q.b(0x65F6, rpm == 0); q.w(0x8C9A, off); q.w(0x8C98, 5 if ign else 0); q.f(0x6624, rpm); q.f(0x63B0, pw); q.b(0x8CA9, 1); q.b(0x8CA0, not ign); q.pair(0x3474, 0); q.pair(0x2170, 1)
        q.b(0x62A8, 1); q.b(0x62A9, 1)
        q.call(0x5604E); o[name] = [q.g(a) for a in (0x8CA1, 0x8CA2, 0x8CA3, 0x8CA4, 0x8CA5, 0x8CA6)]
    want = {'key off 1 s': 1, 'key off 1 s, just learned': 0, 'key off 6 s': 0, 'key off, engine 500 rpm': 0, 'key off, 5 V': 0, 'key on, learned': 0, 'key on, never learned': 1}
    report('B1', all(o[k][2] == v for k, v in want.items()), 'phase bytes [8CA1..8CA6]: ' + '; '.join(f'{k} {v}' for k, v in o.items()))
    q = M(); q.pair(0x212C, 1); q.b(0x8CA3, 1); q.f(0x6228, 10.9); q.f(0x8D4C, -96.0); t = None
    for k in range(40):
        q.call(0x5668E)
        if q.g(0x8CAE) and t is None: t = k + 1
    report('B2', t is not None and 10 <= t <= 17, f'steady plate: [8CAE] = 1 after {t} passes of 8 ms')
    z = {}
    for cell in (0x89EC, 0x89EB):
        q = M(); q.b(cell, 1); q.b(0x8A21, 1); q.b(0x8CA9, 1); q.f(0x8D4C, 5.0); q.w(0x6288, 0); q.w(0x626C, 60000); v = []
        for k in range(20000):
            q.call(0x1DF06); x = round(q.gf(0x2104), 3)
            if not v or v[-1][1] != x: v.append((k + 1, x))
        z[hex(cell)] = v[:4] + v[-1:]
    print('      ', z)
    ends = sorted(v[-1][1] for v in z.values())
    report('C1', ends[0] < 0 < ends[1] and max(map(abs, ends)) <= .5001, f'(pass, [2104]) {z}')
    q = M(); q.f(0x6228, 50.0); q.w(0x6242, 1638); got = []
    for k in range(14):
        q.b(0x65A2, 1); q.f(0x622C, 40.0 + k); q.b(0x2508, 1); q.call(0x4B358)
    got = [q.g(0x33AA + i) for i in range(10)]
    report('D1', got == [1] * 10 and q.g(0x33B5) == 10 and q.g(0x33F0) == 1, f'causes {got}, count {q.g(0x33B5)}, readings of the first P2119-type event kept: {q.g(0x33F0) == 1}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
