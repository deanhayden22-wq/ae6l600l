#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/unread_tuned_branches_trace.txt -- the part-read functions left in the tuned code
(Batch 17 row 81, corrections item 276).

    python3 scripts/trace/emu_unread_tuned_branches.py          (a few seconds)

  I1  code and calibration identical in 20.19c, stock and 20.19e (except the FLKC window, E1)
  A1  0x030ACC: minimum enrichment by coolant at light load, for both ends of the Cruise ratio: only the Cruise table dips at -10 C
  B1  0x03817C: the idle correction [7B38] is never switched on, for 3,000 random sets of inputs
  C1  0x03CBB4: the one-injector cut needs the scan tool's order byte AND a closed pedal
  D1  0x042DB8, 0x038CA6: write 0 to the four idle timing and four idle fuel trims, and nothing else in 0x3000..0x33FF
  E1  0x045F9A: rpm and load between which fine knock learning may work, stock against the tune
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


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); return e


def f(e, a, v): e.write(A(a), 4, T.f2b(float(v)))


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x30ACC, 0x30B40), (0x3816E, 0x382C2), (0x38CA6, 0x38CDA), (0x3C206, 0x3C34A), (0x3CBB4, 0x3CC56), (0x42DB8, 0x42DEC), (0x45F9A, 0x4601C),
             (0xCC350, 0xCC368), (0xCBC7A, 0xCBC7E), (0xCF898, 0xCF9EC))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins; the FLKC window 0x0D2EBC..DB is a tune edit, see E1')

    e = mk(); e.stub(0x23E48, r0=1); g = {}
    for ratio in (0., 1.):
        for t in (-30, -20, -15, -10, -5, 0, 10, 20, 40, 60, 80):
            f(e, 0x6350, t); f(e, 0x63F8, 0.6); f(e, 0x90A8, ratio); e.steps = 0; e.call(0x30ACC); g[ratio, t] = round(100 * T.b2f(e.read(A(0x73A4), 4)), 1)
    c = [g[0., t] for t in (-20, -10, 0)]; n = [g[1., t] for t in (-20, -10, 0)]
    report('A1', c[1] < c[0] / 2 and c[1] < c[2] / 2 and n[0] > n[1] > n[2], f'load 0.6, percent extra fuel by coolant C: Cruise {[(k[1], v) for k, v in g.items() if k[0] == 0]}; Non-Cruise {[(k[1], v) for k, v in g.items() if k[0] == 1]}')

    rnd = random.Random(276); on = 0
    for _ in range(3000):
        e.stub(0x23E48, r0=rnd.randint(0, 1))
        for a, lo, hi in ((0x6354, 100, 130), (0x7FBC, -5, 5), (0x895C, 500, 1200), (0x6624, 400, 1500), (0x65FC, 0, 20)): f(e, a, rnd.uniform(lo, hi))
        f(e, 0x798C, 0); e.write(A(0x67EC), 2, rnd.choice((0, 1, 5, 500, 65535)))
        for a in (0x6254, 0x65C0, 0x726C, 0x7448, 0x3158, 0x7B3D, 0x7B3E, 0x7B3F): e.write(A(a), 1, rnd.randint(0, 1))
        e.steps = 0; e.call(0x3817C); on += e.read(A(0x7B38), 1)
    report('B1', on == 0, f'switched on {on} times')

    e.stub(0x3D2FC, r0=0); k = {}
    for closed in (0, 1):
        for order in (0, 1):
            for bits in (0, 0x80, 0x40, 0x20, 0x10, 0xF0):
                e.write(A(0x85D7), 1, closed); e.write(A(0x8F24), 1, order); e.write(A(0x8F23), 1, bits); e.steps = 0; e.call(0x3CBB4)
                k[closed, order, bits] = [e.read(A(0x7D4C + i), 1) for i in range(5)]
    ok = all(v == [0] * 5 for (p, o, b), v in k.items() if not (p and o and b)) and [k[1, 1, b][1:].index(1) for b in (0x80, 0x40, 0x20, 0x10, 0xF0)] == [0, 1, 2, 3, 0]
    report('C1', ok and all(sum(v[1:]) <= 1 for v in k.values()), 'one of [7D4D..7D50] only with order 1 and pedal closed; highest bit wins')

    for a in range(0x3000, 0x3400, 4): f(e, a, 7)
    b = [e.read(A(a), 4) for a in range(0x3000, 0x3400, 4)]
    for q in (0x42DB8, 0x38CA6): e.steps = 0; e.call(q)
    ch = [0x3000 + 4 * i for i, v in enumerate(b) if e.read(A(0x3000 + 4 * i), 4) != v]
    z = [T.b2f(e.read(A(a + 8 * j), 4)) for a in (0x320C, 0x31BC) for j in range(4)]
    report('D1', z == [0.0] * 8 and set(ch) <= {b0 + 4 * j for b0 in (0x320C, 0x31BC) for j in range(8)}, f'values {z}; cells changed {[hex(x) for x in ch]}')
    w = {}
    for name, im in (('stock', T.STOCK), ('20.19c', T.REAL)):
        m = T.machine(im); m.init[:] = b'\x01' * len(m.init)

        def ok(rpm, load, start):
            for i in range(4): m.write(A(0x8287 + i), 1, start)
            m.steps = 0; m.call(0x45F9A, fregs={4: float(rpm), 5: float(load)}); return all(m.read(A(0x8287 + i), 1) for i in range(4))
        rp = [r for r in range(1000, 7000, 50) if ok(r, 2., 0)]; ld = [x / 100 for x in range(50, 450, 5) if ok(3000, x / 100, 0)]
        w[name] = (rp[0], rp[-1], ld[0], ld[-1])
    report('E1', w['stock'][0] in (1600, 1650) and w['20.19c'][0] in (1800, 1850) and w['20.19c'][1] == 6500, f'lowest and highest rpm, lowest and highest load that open the window: {w}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
