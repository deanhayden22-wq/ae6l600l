#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/wake_timer_limits_trace.txt -- the limits of code P2610
(Batch 18 row 94, corrections item 289).

    python3 scripts/trace/emu_wake_timer_limits.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e; the code number and its enable byte
  A1  first test: allowed difference between timer [8EB4] and the ECU's own count [8EC0] x 64 ms
  A2  limits on run length, battery voltage and number of repeats
  B1  second test: [8EB8] must be exactly 2.046
  C1  when the code is asked for: at once, or at the second bad result in a row if the kept bit in [399E] is set
  D1  RAM written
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


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
B = lambda e, a, v: e.write(A(a), 1, v)
WR = set()


def mk(count=56250, timer=None, volt=12.5, rep=3, second=None, before=0):
    e = T.machine(C); e.codes = []
    for a in list(range(0x35E4, 0x3614, 4)) + list(range(0x3680, 0x36B4, 4)): e.write(A(a), 4, 0x00FF00FF)
    for a in list(range(0x8E98, 0x8EF0, 4)) + list(range(0xAD34, 0xAD44, 4)): e.write(A(a), 4, 0)
    e.stub(0x9ED90, r0=0, fn=lambda m: m.codes.append(m.R[4] & 255)); e.stub(0x9EDEC, r0=0); e.stub(0x5CC9A, r0=0); e.stub(0x584BE, r0=1); e.stub(0x973B0, r0=0)
    B(e, 0x8E98, 1); B(e, 0x3680, 1); e.write(A(0x8EC0), 4, count); F(e, 0x8EB4, count * .064 if timer is None else timer); F(e, 0x4130, volt); B(e, 0x8EC9, rep); B(e, 0x8ECA, rep)
    if second is None: B(e, 0x8ED2, 1)
    else: B(e, 0x8ED3, 1); F(e, 0x8EB8, second)
    B(e, 0xAF3B, 1); e.write(A(0x3604), 2, before << 8 | (255 - before)); e.write(A(0x3608), 2, before << 8 | (255 - before)); return e


def run(e, rec=False):
    w = e.write
    def lw(a, s, v):
        if 0xFFFF0000 <= a < 0xFFFFB000: WR.add(a & 0xFFFF)
        return w(a, s, v)
    if rec: e.write = lw
    e.steps = 0; e.call(0x96B64); e.write = w
    g = lambda a: e.read(A(a), 1)
    return {'good1': g(0x35E4), 'bad1': g(0x35E8), 'good2': g(0x35EC), 'bad2': g(0x35F0), 'n1': g(0x3604), 'code': e.codes}


v = lambda r, k=1: 'bad' if r[f'bad{k}'] == 1 else 'good' if r[f'good{k}'] == 1 else 'none'

if __name__ == '__main__':
    idx = 143; H = lambda x, a: struct.unpack('>H', x[a:a + 2])[0]
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in ((0x96B64, 0x970E4), (0x970E4, 0x9710C), (0xC47BD, 0xC47BF))) and H(C, 0x9A834 + 20 * idx + 4) == 0x2610,
           f'index {idx} = P{H(C, 0x9A834 + 20 * idx + 4):04X}; enable byte 0x{0x9A770 + idx:05X}: {[x[0x9A770 + idx] for x in (C, T.STOCK, T.REV_E)]}; bytes C47BD/BE {C[0xC47BD]}, {C[0xC47BE]}')
    q = {p: v(run(mk(timer=3600. * p), True)) for p in (.75, .77, 1., 1.23, 1.25)}
    report('A1', list(q.values()) == ['bad', 'good', 'good', 'good', 'bad'], f'one hour, timer / count: {q}')
    k = lambda **a: v(run(mk(timer=99999., **a)))
    q = {'9375 passes (600 s)': k(count=9375), '9376': k(count=9376), '959062 (17 h)': k(count=959062), '959063': k(count=959063), '10.8 V': k(volt=10.8), '11.0 V': k(volt=11.), 'repeat 2': k(rep=2), 'repeat 3': k(rep=3)}
    report('A2', list(q.values()) == ['none', 'bad', 'bad', 'none', 'none', 'bad', 'none', 'bad'], f'timer far off: {q}')
    two = struct.unpack('>f', C[0x970EC:0x970F0])[0]
    q = {s: v(run(mk(second=s), True), 2) for s in (two, 2.045, 2.047)}
    report('B1', list(q.values()) == ['good', 'bad', 'bad'], f'second test: {q}')
    q = {}
    for st in (0, 1):
        for b in (0, 1):
            e = mk(timer=99999., before=b); o, m = C[0x9A834 + 2862], C[0x9A834 + 2863]
            e.write(A(0x399E + 2 * o), 1, m if st else 0); e.write(A(0x3B06 + 2 * o), 1, 0); q[st, b] = run(e)['code']
    report('C1', q == {(0, 0): [143], (0, 1): [143], (1, 0): [], (1, 1): [143]}, f'(kept bit in [399E], bad results before) -> code asked for: {q}')
    w = sorted(f'{a:04X}' for a in WR if a < 0xBE00)
    report('D1', all(0x35E4 <= int(a, 16) < 0x3614 or 0xAD34 <= int(a, 16) < 0xAD44 for a in w), f'RAM written: {w}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
