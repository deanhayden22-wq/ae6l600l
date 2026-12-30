#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/fault_fallbacks_in_tune_trace.txt -- which of the ECU's fault fallbacks still exist in the tune, now that
some trouble codes are switched off (Batch 17 row 83, corrections item 278; the map itself is item 138).

    python3 scripts/trace/emu_fault_fallbacks_in_tune.py          (a few seconds)

  I1  0x028210, 0x09ED90 and the record table identical in 20.19c, stock and 20.19e; enable bytes of 20.19c = 20.19e; list of codes switched off
  A1  0x09ED90: a code with enable byte 0 does nothing at all; with 1 it goes on to store the code (all 195 records)
  B1  0x028210 with every enabled code stored: fault bytes that can be 1 in stock and in 20.19c
  C1  secondary-air pressure sensor dead (0 V): air pressure [6898] the ECU works with, with the code stored (stock) and without (tune)
  D1  what that air pressure does to the tune's boost target and boost fuel cut
  F1  logged air pressure [689C] at 0 V and 5 V, with and without the fault byte: it never takes the 760 default (added after the owner's car test)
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
N = 195
rec = lambda i: 0x9A834 + 20 * i
code = lambda i: 'PCBU'[C[rec(i) + 4] >> 6] + f'{C[rec(i) + 4] & 0x3F:02X}{C[rec(i) + 5]:02X}'


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def flags(img, ids):
    e = T.machine(img); e.init[:] = b'\x01' * len(e.init)
    for a in list(range(0xAD50, 0xADB0, 4)) + list(range(0x3834, 0x38EC, 4)) + list(range(0x9704, 0x9728, 4)): e.write(A(a), 4, 0)
    e.write(A(0xAD44), 1, 1); e.write(A(0x36F4), 1, 0); e.write(A(0x647E), 1, 1); e.write(A(0x6480), 1, 1)
    for i in ids:
        s, m = C[rec(i) + 2], C[rec(i) + 3]
        for a in (0xAD52 + s, 0x3836 + 2 * s): e.write(A(a), 1, e.read(A(a), 1) | m)
    e.steps = 0; e.call(0x28210); return {0x9704 + k for k in range(33) if e.read(A(0x9704 + k), 1)}


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x28210, 0x29750), (0x9ED90, 0x9EDEC), (0x9A834, 0x9B770))
    off = [i for i in range(N) if T.STOCK[0x9A770 + i] and not C[0x9A770 + i]]
    new = [i for i in range(N) if C[0x9A770 + i] and not T.STOCK[0x9A770 + i]]
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans) and T.REV_E[0x9A770:0x9A770 + N] == C[0x9A770:0x9A770 + N] and not new,
           f'identical; {len(off)} codes switched off in the tune: {" ".join(code(i) for i in off)}')
    bad = []
    for name, img in (('stock', T.STOCK), ('20.19c', C)):
        for i in range(N):
            e = T.machine(img); e.init[:] = b'\x01' * len(e.init); L = []
            for x in (0xA1CC0, 0xA240C, 0xA4FE4, 0xA50A0): e.stub(x, r0=0, fn=lambda m: L.append(m.R[4]))
            e.write(A(0xB71C), 1, 0); e.write(A(0x36F4), 1, 0); e.steps = 0; e.call(0x9ED90, regs={4: i})
            if bool(L) != (img[0x9A770 + i] == 1): bad.append((name, i))
    report('A1', not bad, f'{2 * N} calls; wrong: {bad or "none"}')
    f = {n: flags(C, [i for i in range(N) if img[0x9A770 + i] == 1]) for n, img in (('stock', T.STOCK), ('20.19c', C))}
    lost = f['stock'] - f['20.19c']
    keep = {0x9704, 0x9705, 0x9706, 0x9707, 0x9708, 0x9709, 0x970A, 0x970E, 0x970F, 0x9714, 0x971A, 0x971B, 0x971F}
    report('B1', keep <= f['20.19c'] and bool(lost), f'can be 1 in stock: {len(f["stock"])}, in 20.19c: {len(f["20.19c"])}; lost {[hex(x) for x in sorted(lost)]}; never even in stock {[hex(x) for x in range(0x9704, 0x9725) if x not in f["stock"]]}')
    end = {}
    for name, fault in (('code stored', 1), ('no code', 0)):
        e = T.machine(C); e.init[:] = b'\x01' * len(e.init); w = lambda a, v: e.write(A(a), 4, T.f2b(v))
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
        for lo, hi in ((0x2200, 0x2260), (0x6550, 0x65A0), (0x6890, 0x68D0), (0x4020, 0x4040)):
            for a in range(lo, hi, 4): e.write(A(a), 4, 0)
        e.write(A(0x9721), 1, fault); e.write(A(0x8E46), 1, 0); e.write(A(0x2F80), 2, 5000); w(0x4130, 14.0); w(0x4108, 300.0)
        e.steps = 0; e.call(0xBDBCC, regs={4: A(0x2210)}, fregs={4: 740.0}); q = []
        for k in range(4001):
            for x in (0x22292, 0x24CF8): e.steps = 0; e.call(x)
            if k in (0, 313, 1250, 4000): q.append(round(T.b2f(e.read(A(0x6898), 4))))
        end[name] = q
    report('C1', end['code stored'] == [760] * 4 and end['no code'][0] > 735 and end['no code'][-1] == 400, f'[6898] in mmHg after 0, 10, 40 and 128 s: {end}')

    def tab(d, p, r): e.steps = 0; e.call(0xBE8E4, regs={4: d}, fregs={4: float(p), 5: float(r)}); return T.b2f(e.FR[0])
    z = {p: [(r, round(tab(0xAA99C, p, r), 2), round((tab(0xADA24, p, r) - 740) / 51.715, 1)) for r in (2500, 3500, 5000)] for p in (740, 400)}
    report('D1', all(b[1] < 0.75 and b[2] < 13 < 25 < a[2] for a, b in zip(z[740], z[400])), f'air pressure used: (rpm, boost target multiplier, boost fuel cut in psi over real 740 mmHg) {z}')
    q = {}
    for volt, fault in ((0, 0), (0, 1), (5, 0), (5, 1)):
        e = T.machine(C); e.init[:] = b'\x01' * len(e.init); w = lambda a, v: e.write(A(a), 4, T.f2b(v))
        raw = min(65535, int(volt / 5 * 65536)); e.write(A(0x402E), 2, raw); e.write(A(0x410C), 2, raw)
        for _ in range(40): e.steps = 0; e.call(0x56F4)
        p = e.read(A(0x4108), 4)
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
        for lo, hi in ((0x2200, 0x2260), (0x6550, 0x65A0), (0x6890, 0x68D0), (0x4020, 0x4040)):
            for a in range(lo, hi, 4): e.write(A(a), 4, 0)
        e.write(A(0x4108), 4, p); w(0x4130, 14.0); w(0x6624, 2500.0); e.write(A(0x8E46), 1, 0); e.write(A(0x2F80), 2, 5000)
        for a in (0x9713, 0x9720, 0x9721): e.write(A(a), 1, fault)
        for c in (0x2200, 0x2208, 0x2210): e.steps = 0; e.call(0xBDBCC, regs={4: A(c)}, fregs={4: 745.0})
        for _ in range(1250):
            for x in (0x21FE0, 0x22292, 0x24CF8): e.steps = 0; e.call(x)
        q[volt, fault] = tuple(round(T.b2f(e.read(A(a), 4))) for a in (0x6898, 0x689C))
    report('F1', q[0, 0] == (400, 300) and q[0, 1] == (760, 300) and q[5, 0] == (800, 1125) and q[5, 1] == (760, 1125), f'(volts, fault byte): (used, logged) mmHg after 40 s {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
