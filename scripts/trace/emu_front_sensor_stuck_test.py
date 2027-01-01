#!/usr/bin/env python3
"""Corrections item 312: P2195 / P2196, "front oxygen sensor stuck" (0x0664E2 and helpers, every 128 ms).

  I1  same code, tables and constants in stock, 20.19c and 20.19e
  A1  time from good conditions to P2195 (front reads under 0.85) and P2196 (over 1.15)
  A2  what each needs from the rear sensor and the rear trim
  B1  each condition of the test, taken away one at a time
  C1  0x066C40 / 0x066BB0: a front signal that moves clears both codes; one that stands still does not set one
  D1  0x066D5E / 0x066E2E: run counters add 1 at most once per drive; 0x066EBC makes the ratio; 0x066F94 halves a full counter
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
BASE = dict(lam=1.0, rear=0.5, trim=0.0, ect=90., speed=80., maf=15., dload=0.0, ohm=30., afl=0.0, target=0.0, purge=0.0, closed=1, reart=1, cut=0, run=8000, rtar=0.7, allow=1)
F = dict(lam=0x6540, rear=0x43FC, trim=0x7904, ect=0x6350, speed=0x65FC, maf=0x63C4, dload=0x63FC, ohm=0x40C8, afl=0x7D68, target=0x77DC, purge=0x69F0, rtar=0x78B8)
B = dict(closed=0x7449, reart=0x7912, cut=0x7464)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def run(n=300, **kw):
    v = {**BASE, **kw}
    e = mk(C)
    for k, a in F.items():
        e.write(A(a), 4, T.f2b(v[k]))
    for k, a in B.items():
        e.write(A(a), 1, v[k])
    e.write(A(0x67EC), 2, v['run'])
    e.write(A(0x9314), 4, T.f2b(-0.02))
    e.write(A(0x9318), 4, T.f2b(0.02))
    for a in (0x9320, 0x9321, 0x9322):
        e.write(A(a), 1, 0)
    e.stub(0x582AC, r0=0)
    e.stub(0x582D2, r0=1)
    e.stub(0x584D2, r0=v['allow'])
    e.stub(0x582E0, r0=0)
    hit = []
    e.stub(0x9ED90, fn=lambda m: hit.append(m.R[4] & 255))
    e.stub(0x9EDEC, r0=0)
    for i in range(n):
        call(e, 0x664E2)
        if hit:
            code = int.from_bytes(C[0x9A834 + 20 * hit[0] + 4:0x9A834 + 20 * hit[0] + 6], 'big')
            return f'P{code:04X}', round((i + 1) * .128, 1)
    return None


def main():
    spans = ((0x662D4, 0x6702C), (0x67136, 0x67234), (0xC478C, 0xC4790), (0xC48DC, 0xC48E0), (0xC50C8, 0xC510C), (0x97520, 0x975A0))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same in the three bins')
    lo, hi = run(lam=0.84, rear=0.6), run(lam=1.16, rear=0.5)
    report('A1', lo and hi and lo[0] == 'P2195' and hi[0] == 'P2196' and run(lam=0.86, rear=0.6) is None and run(lam=1.14) is None, f'0.84 -> {lo}; 1.16 -> {hi}; 0.86 and 1.14 -> no code')
    rows = {f'front {l}, rear {r}, trim {t}': run(lam=l, rear=r, trim=t) for l, r, t in ((.8, .6, 0.), (.8, .75, 0.), (.8, .3, 0.), (.8, .3, -.03), (.8, .6, .03), (1.2, .6, 0.), (1.2, .1, -.03), (1.2, .1, .03), (1.2, .6, -.03))}
    print('    ', rows)
    report('A2', [bool(v) for v in rows.values()] == [True, False, False, True, False, True, False, False, False], 'P2195 needs rear under 0.7 V and trim under its upper edge; P2196 rear over 0.2 V and trim over its lower edge')
    bad = dict(closed=0, reart=0, ect=65., speed=15., maf=5., dload=.05, ohm=60., cut=1, run=7000, target=1.5, allow=0)
    res = {k: run(lam=.8, rear=.6, **{k: v}) for k, v in bad.items()}
    report('B1', all(v is None for v in res.values()), f'no test with: {bad}')
    out = []
    for vals in ((1.0, 1.0), (1.0, 1.001), (1.0, 1.01)):
        e = mk(C)
        clr = []
        e.stub(0x9EDEC, fn=lambda m: clr.append(m.R[4] & 255))
        e.stub(0x9EE48, r0=0)
        e.stub(0x58504, r0=1)
        e.stub(0x582E0, r0=0)
        e.stub(0x21D9A, r0=2)
        e.write(A(0x9324), 4, T.f2b(vals[0]))
        e.write(A(0x9328), 4, T.f2b(vals[0]))
        e.write(A(0x932C), 1, 1)
        e.write(A(0x653C), 4, T.f2b(vals[1]))
        call(e, 0x66C40)
        call(e, 0x66B8A)
        out.append([f'{c:#x}' for c in clr])
    report('C1', out == [[], [], ['0xad', '0xae']], f'move of 0, 0.001, 0.01 in the front signal clears records {out}')
    e = mk(C)
    for a in range(0x2358, 0x2368):
        e.write(A(a), 1, 0)
    for a in range(0x9328, 0x9334):
        e.write(A(a), 1, 0)
    e.stub(0x582D2, r0=1)
    e.stub(0x582AC, r0=0)
    e.write(A(0xA59D), 1, 1)
    e.write(A(0xA5A3), 1, 0)
    for a in range(0xADAC, 0xADD8):
        e.write(A(a), 1, 0)
    ptr = [int.from_bytes(C[0x9756C + 4 * i:0x97570 + 4 * i], 'big') & 0xFFFF for i in range(4)]
    for p in ptr:
        e.write(A(p), 1, 0)
    w = [int.from_bytes(C[0x97548 + 4 * i:0x9754C + 4 * i], 'big') & 0xFFFF for i in range(4)]
    for p in w:
        e.write(A(p), 4, 0x0000FFFF)
    for _ in range(5):
        call(e, 0x6659C)
    first = [e.read(A(p), 2) for p in w]
    e.write(A(w[0]), 4, 0xFFFF0000)
    e.write(A(w[2]), 4, 0x80007FFF)
    call(e, 0x66F94)
    half = [e.read(A(p), 2) for p in w]
    print('     counters', [hex(p) for p in w], first, half, 'ratio', e.read(A(0x931C), 2), e.read(A(0x931E), 2))
    report('D1', first == [1, 1, 1, 1] and half == [0x7FFF, 1, 0x4000, 1], 'five passes add 1 to each counter; a full counter and its partner are halved')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
