#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/after_start_idle_air_trace.txt -- extra idle air after a start [8AE4]
(Batch 18 row 89, corrections item 284).

    python3 scripts/trace/emu_after_start_idle_air.py          (about 20 seconds)

  I1  code identical in 20.19c, stock and 20.19e; tables: differences listed
  A1  extra air while cranking, by coolant and start kind
  A2  seconds until half and until under 0.1 is left, engine idling at target
  A3  below the idle target nothing fades (the warm part [8AE8] does)
  B1  the subtracted term [8C20] stays 0 while byte [8C41] = 0
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import desc_types                         # noqa: E402
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def start(ect, kind, cruise=1, rpm=2000., img=C, secs=120.):
    e = T.machine(img); f = lambda a, v: e.write(A(a), 4, T.f2b(v)); g = lambda a: T.b2f(e.read(A(a), 4))
    for a in range(0x8AE0, 0x8B00, 4): e.write(A(a), 4, 0)
    f(0x6350, ect); f(0x6354, min(ect, 40.)); f(0x6624, 200.); f(0x895C, 1200.); e.write(A(0x90BE), 1, cruise); e.write(A(0x72A1), 1, kind); e.write(A(0x67EC), 2, 0)
    e.stub(0x2F8EA, r0=1); e.steps = 0; e.call(0x53BFC); a0 = g(0x8AE4)
    e.stub(0x2F8EA, r0=0); f(0x6624, rpm); half = low = None
    for n in range(1, int(secs / 0.008)):
        e.write(A(0x67EC), 2, min(n, 65535)); e.steps = 0; e.call(0x53C16); v = g(0x8AE4)
        if half is None and v <= a0 / 2: half = round(n * 0.008, 1)
        if v < 0.1: low = round(n * 0.008, 1); break
    return round(a0, 2), half, low, round(v, 2)


if __name__ == '__main__':
    R = {'stock': T.STOCK, '20.19c': T.REAL, '20.19e': T.REV_E}
    recs = [0xAED20, 0xAED34, 0xAED48, 0xAED5C, 0xAED70, 0xAED84, 0xAED98, 0xAEDAC, 0xAEDC0, 0xAEDCC, 0xAEDE0, 0xAEDF4, 0xAEE08]
    tb = lambda i, r: repr(desc_types.read_table(i, r))
    d = {k: [hex(r) for r in recs if tb(x, r) != tb(T.STOCK, r)] for k, x in R.items()}
    report('I1', all(x[0x53BFC:0x53EBE] == C[0x53BFC:0x53EBE] for x in R.values()) and not any(d.values()), f'code identical; tables that differ from stock: {d}; count limits {[x[0xD625C:0xD6260].hex() for x in R.values()]}')
    q = {t: [start(float(t), k, secs=0.1)[0] for k in (0, 1, 2)] for t in (-20, 0, 20, 50, 80, 90)}
    report('A1', q[-20][0] > q[20][0], f'air added at start by coolant C, start kind 0 / 1 / 2: {q}')
    q = {(t, c): start(float(t), 0, c)[:3] for t in (-10, 20, 80, 90) for c in (0, 1)}
    report('A2', all(v[1] for v in q.values()), f'(coolant, cruise byte): (start, half after s, under 0.1 after s): {q}')
    q = {t: start(float(t), 0, 1, 900., secs=20.) for t in (20, 90)}
    report('A3', all(v[2] is None and v[1] is None for v in q.values()), f'rpm 900 below target 1200 for 20 s: {q}')
    e = T.machine(C)
    for a in range(0x8C18, 0x8C54, 4): e.write(A(a), 4, 0)
    e.write(A(0x8C20), 4, T.f2b(3.)); e.write(A(0x6350), 4, T.f2b(80.)); e.write(A(0x6624), 4, T.f2b(900.)); e.write(A(0x895C), 4, T.f2b(700.))
    for a in (0x69E4, 0x65C0, 0x8970): e.write(A(a), 1, 0)
    e.write(A(0x8928), 4, T.f2b(50.))
    for _ in range(3000): e.steps = 0; e.call(0x55572)
    v = T.b2f(e.read(A(0x8C20), 4)); report('B1', v == 0., f'[8C20] started at 3.0, after 24 s: {v}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
