#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/unit_messages_trace.txt -- the body unit's messages 0x514 and 0x620, read by 0x016FAA
(Batch 18 row 96, corrections item 291).

    python3 scripts/trace/emu_unit_messages.py          (well under a minute)

  I1  code, message table and limits identical in 20.19c, stock and 20.19e; enable bytes of U0140 / U0422
  A1  which message boxes are read, and where each bit of frame 0x514 goes (every bit alone)
  A2  frame 0x620: level and flags
  B1  no message: passes until [5EBC], and the fixed values; the same with messages not yet judged
  B2  a message whose counter stands still: passes until [5EBE]
  B3  CAN hardware fault: both at once.  Low voltage: nothing is counted
  B4  codes sent by 0x06D4C0
  C1  equipment latch [20C0] / [20C2]: passes, and that it does not change back
  D1  no fuel, timing, boost or throttle cell is written by any random frame
  E1  own torque [5D50] (0x014EF0) comes from load and rpm, and does not move with [5EBC]
  E2  [5F03] does not change the gear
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


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
B = lambda e, a, v: e.write(A(a), 1, v)
b = lambda e, a: e.read(A(a), 1)
f = lambda e, a: round(T.b2f(e.read(A(a), 4)), 3)
G = lambda v: (v << 8) | (v ^ 255)          # guarded byte: value, then its inverse


def mk(volt=12.5, judged=1, miss=(), hw=0):
    """miss: message boxes that report 'no new message'."""
    e = T.machine(C); e.boxes = []; e.miss = set(miss)
    for a in range(0x5E40, 0x5F20, 4): e.write(A(a), 4, 0)
    for a in (0x5EBC, 0x5EBE, 0x20C0, 0x20C2): e.write(A(a), 2, G(0))
    e.write(A(0x5E40), 2, G(hw)); F(e, 0x4130, volt); B(e, 0x5E42, judged)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)          # interrupt mask save / restore

    def box(m):
        i = (m.R[4] - 0x63690) // 16; m.boxes.append(T.U32(C, m.R[4])); m.R[0] = 1 if i in m.miss else 0
    e.stub(0x5EA4, fn=box)
    return e


def frame(e, data, at=0x5EC9):
    for i, v in enumerate(data): B(e, at + i, v)


def go(e, n=1, count=True):
    for k in range(n):
        if count: B(e, 0x5ECF, (b(e, 0x5ECF) & 0xF0) | ((b(e, 0x5ECF) + 1) & 15))
        e.steps = 0; e.call(0x16FAA)


def until(e, cell, n=300, count=True):
    for k in range(1, n + 1):
        go(e, 1, count)
        if b(e, cell) == 1: return k
    return None


if __name__ == '__main__':
    spans = ((0x16F60, 0x17AB8), (0x63690, 0x637C0), (0xC1498, 0xC149C), (0xC21B8, 0xC21BA), (0xC152C, 0xC1534), (0xC1598, 0xC15A4), (0x6D4C0, 0x6D58A), (0xC4856, 0xC4858), (0x14EF0, 0x14F8E))
    en = [[x[0x9A770 + i] for i in (0x87, 0x86)] for x in (C, T.STOCK, T.REV_E)]
    report('I1', all(x[p:q] == C[p:q] for x in (T.STOCK, T.REV_E) for p, q in spans) and en == [[1, 1]] * 3, f'identical in the three bins; enable bytes U0140, U0422 in 20.19c / stock / 20.19e: {en}')

    e = mk(); go(e); boxes = [f'{x:03X}' for x in e.boxes]; bits = {}
    zero = mk(); frame(zero, [0] * 8); go(zero)
    for by in range(8):
        for bit in range(8):
            e = mk(); d = [0] * 8; d[by] = 1 << bit; frame(e, d); go(e, 1, False)
            ch = [f'{a:04X}' for a in range(0x5ED9, 0x5F07) if b(e, a) != b(zero, a)]
            if ch: bits[f'{by}.{bit}'] = ch
    want = {'0.7': ['5EDC', '5F00'], '0.3': ['5EDD'], '0.1': ['5EDE'], '1.0': ['5EE3'], '1.1': ['5EE2'], '3.0': ['5EE7'], '3.1': ['5EE6'], '3.2': ['5EE5'], '3.6': ['5EE4'], '6.4': ['5EF2', '5F03'], '6.5': ['5EF1']}
    report('A1', boxes == ['514', '620'] and all(bits.get(k) == v for k, v in want.items()), f'message ids read {boxes}; byte.bit -> cells changed: {bits}')
    e = mk(); frame(e, [0, 0, 200, 0, 0xC0, 1, 0, 0]); go(e); v = (f(e, 0x5EC4), f(e, 0x5EC0))
    r = {}
    for x in range(8):
        e = mk(); B(e, 0x5ED1, x << 1); go(e); r[x] = (b(e, 0x5EF7), b(e, 0x5EFA), b(e, 0x5EF4))
    report('A2', v == (60.0, 0.7) and all(r[x] == (x, int(x > 0), 1) for x in r), f'0x514 byte 2 = 200 -> [5EC4] {v[0]}, bytes 4-5 -> [5EC0] {v[1]}; 0x620 byte 0 bits 3..1 -> ([5EF7], [5EFA], [5EF4]): {r}')

    e = mk(); frame(e, [0xFF] * 8); go(e); a = (b(e, 0x5F00), f(e, 0x5EC4), f(e, 0x5EC0)); e.miss = {8, 16}; n = until(e, 0x5EBC); z = (b(e, 0x5F00), f(e, 0x5EC4), f(e, 0x5EC0))
    n1 = until(mk(miss=(8,)), 0x5EBC); n2 = until(mk(miss=(16,)), 0x5EBC); nj = until(mk(miss=(8, 16), judged=0), 0x5EBC)
    report('B1', n == n1 == n2 == 63 and nj is None and z == (0, -40.0, 0.0), f'passes to [5EBC]: both missing {n}, only 0x514 {n1}, only 0x620 {n2}, not judged {nj}; [5F00], [5EC4], [5EC0] before {a}, after {z}')
    s = mk(); st = until(s, 0x5EBE, count=False); m = until(mk(), 0x5EBE)
    report('B2', st is not None and 249 <= st <= 251 and m is None, f'passes to [5EBE]: counter standing still {st}, counter running {m}')
    h = mk(hw=1); go(h); lo = until(mk(volt=5.0, miss=(8, 16)), 0x5EBC)
    q = mk(); frame(q, [0xFF] * 8); go(q); q0 = (b(q, 0x5F00), f(q, 0x5EC4)); F(q, 0x4130, 8.9); go(q); q1 = (b(q, 0x5F00), f(q, 0x5EC4)); F(q, 0x4130, 9.4); q.boxes = []; go(q); q2 = list(q.boxes); F(q, 0x4130, 9.6); go(q); q3 = len(q.boxes)
    lim = [round(T.b2f(T.U32(C, x)), 2) for x in (0xC152C, 0xC1530)]
    report('B3', (b(h, 0x5EBC), b(h, 0x5EBE)) == (1, 1) and lo is None and (q0, q1, q2, q3) == ((1, 87.5), (0, -40.0), [], 2), f'CAN fault, one pass: {(b(h, 0x5EBC), b(h, 0x5EBE))}; at 5 V {lo}; voltage limits {lim}: ([5F00], [5EC4]) at 12.5 V {q0}, at 8.9 V {q1}; boxes read at 9.4 V {len(q2)}, at 9.6 V {q3}')
    got = {}
    for nm, cells in (('lost', (1, 0)), ('counter', (0, 1))):
        e = mk(); codes = []; e.stub(0x9ED90, r0=0, fn=lambda m: codes.append(m.R[4] & 255)); e.stub(0x9EDEC, r0=0); e.stub(0x582D2, r0=1)
        for x in range(0x95D8, 0x95EC, 4): e.write(A(x), 4, 0)
        B(e, 0x95D8, 1); e.write(A(0x5EBC), 2, G(cells[0])); e.write(A(0x5EBE), 2, G(cells[1])); e.steps = 0; e.call(0x6D4C0); got[nm] = codes
    report('B4', got == {'lost': [0x87], 'counter': [0x86]}, f'code records sent by 0x06D4C0: {got} (0x87 = U0140, 0x86 = U0422)')

    lat = {}
    for v4 in (0x00, 0x08, 0x20, 0x28):
        e = mk(); frame(e, [0, 0, 0, 0, v4, 0, 0, 0]); k = None
        for i in range(1, 60):
            go(e)
            if k is None and b(e, 0x20C0) in (0x5A, 0xA5): k = i
        before = (b(e, 0x20C0), b(e, 0x20C2)); frame(e, [0, 0, 0, 0, v4 ^ 0x28]); go(e, 60); lat[f'{v4:02X}'] = (k, *(f'{x:02X}' for x in before), before == (b(e, 0x20C0), b(e, 0x20C2)))
    report('C1', all(x[0] == 30 and x[3] for x in lat.values()), f'byte 4 -> (pass, [20C0], [20C2], unchanged after 60 passes of the opposite): {lat}')

    rnd = random.Random(96); wr = set(); e = mk(); w = e.write

    def lw(a, s, v):
        if A(0) <= a < A(0xB000): wr.add(a & 0xFFFF)
        return w(a, s, v)
    for _ in range(1500):
        e.miss = {i for i in (8, 16) if rnd.random() < .2}; frame(e, [rnd.randrange(256) for _ in range(9)]); e.write = lw; e.steps = 0; e.call(0x16FAA); e.write = w
    out = sorted(x for x in wr if not (0x5EBC <= x <= 0x5F18 or 0x20C0 <= x <= 0x20C3 or x == 0x5E45))
    report('D1', bool(wr) and not out, f'1,500 random passes wrote {len(wr)} addresses, all in [5EBC]..[5F18], [20C0]..[20C3], [5E45]; others: {[f"{x:04X}" for x in out]}')

    def own(load, rpm, iam, blend, eb):
        e = mk(); e.write(A(0x5EBC), 2, G(eb)); F(e, 0x63F8, load); F(e, 0x6624, rpm); F(e, 0x3234, iam); F(e, 0x90A8, blend); e.steps = 0; e.call(0x14EF0); return f(e, 0x5D50)
    t = {(l, r): {own(l, r, i, k, eb) for i in (0., 1.) for k in (0., 1.) for eb in (0, 1)} for l, r in ((0.2, 3000.), (0.95, 3200.), (2.5, 4000.))}
    report('E1', all(len(x) == 1 for x in t.values()) and t[(2.5, 4000.)] != t[(0.2, 3000.)], f'[5D50] for (load, rpm), over IAM 0/1, Cruise weight 0/1, [5EBC] 0/1: {t}')
    g = {}
    for kmh in (20., 40., 60., 80., 100.):
        for u in (0, 1):
            e = mk(); B(e, 0x5F03, u); B(e, 0x65C5, 1); B(e, 0x65C0, 0); e.stub(0x297A0, r0=0); F(e, 0x6624, 3000.); F(e, 0x65FC, kmh); e.steps = 0; e.call(0x23EB8); g.setdefault(kmh, []).append(b(e, 0x6810))
    report('E2', all(x == y for x, y in g.values()) and len({x for x, _ in g.values()}) >= 4, f'gear at 3000 rpm for [5F03] = 0 / 1: {g}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
