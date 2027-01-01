#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/maf_voltage_check_trace.txt -- the P0101 airflow meter check and the front
sensor pin check (Batch 16 row 76, corrections item 271).

    python3 scripts/trace/emu_maf_voltage_check.py          (a few seconds)

  I1  code and limits identical in 20.19c, stock and 20.19e
  A1  0x06BC5C, engine loaded: meter voltage too low for 79 calls sets the fault byte [9555]; just above the limit passes
  B1  0x06BC5C, idle: meter voltage too high sets the fault byte [9557]; just below passes
  C1  0x06C00A: which code each front sensor pin fault sets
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
RAW = lambda v: int(v * 65536 / 5)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for lo, hi in ((0x9554, 0x9584), (0x3834, 0x38A0), (0xAD50, 0xADB0)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    return e


def maf(volts, rpm, plate, press):
    """-> (first call with a fault byte, or None; the four result bytes)"""
    e = mk(); e.write(A(0x9554), 1, 1); e.write(A(0x4042), 2, RAW(volts))
    for a, v in ((0x6624, rpm), (0x62DC, plate), (0x620C, press)): e.write(A(a), 4, T.f2b(v))
    for n in range(1, 101):
        e.steps = 0; e.call(0x6BC5C)
        if e.read(A(0x9555), 1) or e.read(A(0x9557), 1): break
    else: n = None
    return n, [e.read(A(0x9555 + i), 1) for i in range(4)]


def pins(a, b, lam):
    e = mk(); got = set(); e.stub(0x582D2, r0=1); e.stub(0x584C8, r0=1); e.write(A(0x5C44), 1, 1)
    e.write(A(0x4056), 2, a); e.write(A(0x403E), 2, b); e.write(A(0x40D0), 4, T.f2b(lam))
    e.stub(0x9ED90, fn=lambda m: got.add(m.R[4])); e.stub(0x9EDEC, r0=0)
    for _ in range(20): e.steps = 0; e.call(0x6C00A)
    return sorted(got)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x6BBEC, 0x6BFFC), (0x6C000, 0x6C252), (0xC49AA, 0xC49B8), (0xC546C, 0xC54A8), (0xD8A6E, 0xD8A80), (0xD8B08, 0xD8B0C))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    g = [maf(v, 3000., 20., 700.) for v in (1.49, 1.51)] + [maf(1.0, 2400., 20., 700.)]
    report('A1', g[0] == (79, [1, 0, 0, 0]) and g[1] == (None, [0, 1, 0, 0]) and g[2] == (None, [0, 0, 0, 0]), f'1.49 V, 1.51 V, 1.0 V at 2400 rpm: {g}')
    h = [maf(v, 750., 2., 300.) for v in (1.96, 1.94)]
    report('B1', h[0] == (79, [0, 0, 1, 0]) and h[1] == (None, [0, 0, 0, 1]), f'1.96 V, 1.94 V at idle: {h}')
    n = 25000
    p = dict(normal=pins(n, n, 2.5), a_high=pins(48000, n, 2.5), b_high=pins(n, 48000, 2.5), a_low=pins(10000, n, 2.5), b_low=pins(n, 5000, 2.5))
    report('C1', p['normal'] == [] and p['a_high'][:1] == [43] and p['b_high'][:1] == [43] and p['b_low'] == [42] and p['a_low'] == [42], f'code index per fault: {p}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
