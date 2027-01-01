#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/small_flags_trace.txt -- six small functions (Batch 18 row 91, corrections item 286).

    python3 scripts/trace/emu_small_flags.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x026512: the counter value [69CC] never moves on its zero tables
  B1  0x027408: scan-tool test of the vapour valve: on and off, how long
  C1  0x022D2C: hold [65E9] after the starter request
  D1  0x067034 / 0x067B38: which RAM they write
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


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x4000, 0xB800, 4): e.write(A(a), 4, 0)
    return e


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))

if __name__ == '__main__':
    spans = ((0x26512, 0x26584), (0x27408, 0x27478), (0x22D2C, 0x22DB0), (0x67034, 0x67136), (0x67A00, 0x67B04), (0x67B38, 0x67D18), (0xC3510, 0xC3530))
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), f'{len(spans)} spans identical in the three bins')
    e = mk(); v = set()
    for maf in (0., 5., 20., 45., 100., 400.):
        for _ in range(50): F(e, 0x63C4, maf); e.steps = 0; e.call(0x26512); v.add(G(e, 0x69CC))
    report('A1', v == {0.}, f'[69CC] over airflow 0..400 g/s: {v}')
    e = mk(); F(e, 0x6A18, 300.); e.write(A(0x6A45), 1, 0); seq = []
    for _ in range(300): e.steps = 0; e.call(0x27408); e.write(A(0x6A45), 1, 1); seq.append(G(e, 0x69F0))
    edges = [i for i in range(1, 300) if seq[i] != seq[i - 1]]; gaps = {b - a for a, b in zip(edges, edges[1:])}
    report('B1', set(seq) == {0., 1.} and len(gaps) == 1, f'valve command {sorted(set(seq))}, changes every {gaps} passes of 32 ms')
    e = mk(); F(e, 0x6350, 20.); F(e, 0x6624, 0.); e.write(A(0x65AE), 1, 0); e.steps = 0; e.call(0x22D2C); a = e.read(A(0x65E9), 1); n = 0
    e.write(A(0x65AE), 1, 1)
    for _ in range(100): e.steps = 0; e.call(0x22D2C); n += e.read(A(0x65E9), 1)
    report('C1', a == 0 and 10 <= n <= 14, f'[65E9] = 1 for {n} passes of 4 ms after the starter request')
    def wrote(pc):
        e = mk(); seen = set(); w = e.write
        e.write = lambda a, k, v: (seen.add(a & 0xFFFF) if a & 0xFFFF < 0xBE00 else None, w(a, k, v))[1]
        e.steps = 0; e.call(pc); return f'{min(seen):04X}..{max(seen):04X}', min(seen) >= 0x9340 and max(seen) <= 0x9560
    q = {f'0x{p:06X}': wrote(p) for p in (0x67034, 0x67B38)}
    report('D1', all(v[1] for v in q.values()), f'lowest and highest RAM address written: {({k: v[0] for k, v in q.items()})}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
