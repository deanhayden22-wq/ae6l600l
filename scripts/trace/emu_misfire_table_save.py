#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/misfire_table_save_trace.txt -- the writer that saves the misfire monitor's
learned tables in the memory chip (Batch 15 row 72, corrections item 267).

    python3 scripts/trace/emu_misfire_table_save.py          (a few seconds)

  I1  code and constant identical in 20.19c, stock and 20.19e
  A1  0x02C7C0: one waiting cell gives one write of that cell's value, at its own chip address
  B1  nothing waiting: no write, both parts reported finished
  C1  battery below 6 V: no write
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


def run(waiting=None, volts=14.0, passes=3):
    """waiting = (cylinder, cell, value) or None"""
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); w = []
    for lo, hi in ((0x71E0, 0x7200), (0x6C48, 0x6C64), (0x25CC, 0x2AAC), (0x2AB4, 0x2BEC), (0x2C00, 0x2D38)):
        for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    e.write(A(0x4130), 4, T.f2b(volts)); e.write(A(0x71F2), 1, 90)
    if waiting:
        cyl, cell, v = waiting
        e.write(A(0x25CC + 312 * cyl + 4 * cell), 2, v); e.write(A(0x2C00 + 2 * cell), 1, 1 << cyl)
    e.stub(0x6884, r0=0); e.stub(0x67DC, r0=0); e.stub(0x67A6, r0=0); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    def put(m):
        w.append(tuple(m.R[i] & 0xFFFF for i in (4, 5, 6))); m.R[0] = 0
    e.stub(0x6828, fn=put); e.arg = []
    e.stub(0x6B5A, fn=lambda m: (e.arg.append(tuple(m.R[i] & 0xFFFF for i in (4, 5, 6))), m.R.__setitem__(0, 0)))
    for _ in range(passes):
        e.steps = 0; e.call(0x2C7C0)
    return w, e.arg, [e.read(A(0x6C5D), 1), e.read(A(0x6C5E), 1)]


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x2C270, 0x2C37C), (0x2C47C, 0x2D17E), (0x7C6A4, 0x7C966), (0xC4728, 0xC4730))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    got = {(c, n): run((c, n, 0x8123), passes=1)[0] for c in range(4) for n in (0, 7, 38)}
    addr = {k: v[0][1] for k, v in got.items() if len(v) == 1}
    report('A1', len(addr) == 12 and all(v[0][2] == 0x8123 for v in got.values()) and all(a == 128 + 39 * c + n for (c, n), a in addr.items()),
           f'one write each, chip address = 128 + 39 x table + cell: {sorted(addr.values())}')
    w, _, f = run(None)
    report('B1', w == [] and f == [1, 1], f'writes {w}, finished bytes {f}')
    w, _, f = run((2, 7, 0x8123), volts=5.5)
    report('C1', w == [] and f == [0, 0], f'5.5 V: writes {w}, finished bytes {f}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
