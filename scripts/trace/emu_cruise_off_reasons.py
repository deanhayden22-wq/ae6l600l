#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cruise_off_reasons_trace.txt -- the ECU's own record of why cruise control went off
(Batch 18 row 92, corrections item 287).

    python3 scripts/trace/emu_cruise_off_reasons.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  cruise drops ([6155] 1 -> 0): the reason bit for each cause
  B1  main switch refused: the kept reason byte [20DA]
  C1  the reason stays until the next event; no event, no change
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


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
B = lambda e, a, v: e.write(A(a), 1, v)


def run(e): e.steps = 0; e.call(0x1BD34); return [e.read(A(0x61CC + i), 1) for i in range(5)]


def mk():
    e = T.machine(C)
    for a in list(range(0x5E80, 0x61F8, 4)) + list(range(0x20CC, 0x20EC, 4)): e.write(A(a), 4, 0)
    F(e, 0x5FFC, 90.); F(e, 0x6624, 2500.); F(e, 0x6634, 0.); F(e, 0x6134, 40.); B(e, 0x5FC0, 5); B(e, 0x5FD2, 1); B(e, 0x616C, 1); B(e, 0x8E98, 0)
    for a in (0x24A4, 0x24E4): e.write(A(a), 2, 0x00FF)
    for a in (0x5FCA, 0x5FC9): B(e, a, 1)
    for s in (0x29B40, 0x299AC): e.stub(s, r0=0)
    B(e, 0xAD44, 0); B(e, 0xAE0F, 0); run(e); return e


def drop(cause):
    e = mk(); B(e, 0x6155, 1); run(e); B(e, 0x6155, 0); cause(e); r = run(e)
    return [(f'{0x61CC + i:04X}', f'{v:02X}') for i, v in enumerate(r) if v], e


if __name__ == '__main__':
    spans = ((0x1BD34, 0x1CA44), (0xC2364, 0xC2374), (0x5E488, 0x5E4C0))
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), 'code, limits and scan-tool getters identical in the three bins')
    c = {'brake 5FCD': lambda e: B(e, 0x5FCD, 1), 'cancel 5FCF': lambda e: B(e, 0x5FCF, 1), 'cancel input 5FD1': lambda e: B(e, 0x5FD1, 1), 'neutral 5FD4': lambda e: B(e, 0x5FD4, 1),
         'speed 30': lambda e: F(e, 0x5FFC, 30.), 'rpm 6700': lambda e: F(e, 0x6624, 6700.), 'gear 1': lambda e: B(e, 0x5FC0, 1), 'torque cap from another unit 5FB5': lambda e: B(e, 0x5FB5, 1),
         'deviation 6170': lambda e: B(e, 0x6170, 1), 'pedal over 6 long 616F': lambda e: B(e, 0x616F, 1), '616D': lambda e: B(e, 0x616D, 1), '616A': lambda e: B(e, 0x616A, 1), '5FD2 = 0': lambda e: B(e, 0x5FD2, 0), 'nothing': lambda e: None}
    q = {k: drop(f)[0] for k, f in c.items()}
    report('A1', all(len(v) == 1 for k, v in q.items() if k != 'nothing') and not q['nothing'], f'byte and bit per cause: {q}')
    c = {'24E4 button stuck': lambda e: e.write(A(0x24E4), 2, 0x01FE), '24A4 brake contacts': lambda e: e.write(A(0x24A4), 2, 0x01FE), '6167': lambda e: B(e, 0x6167, 1), '6168': lambda e: B(e, 0x6168, 1),
         'code AD44': lambda e: B(e, 0xAD44, 1), 'nothing': lambda e: None}
    q = {}
    for k, f in c.items():
        e = mk(); f(e); B(e, 0x5FC7, 1); run(e); q[k] = f'{e.read(A(0x20DA), 1):02X}'
    report('B1', len({v for k, v in q.items() if k != 'nothing'}) == 5 and q['nothing'] == '00', f'kept byte [20DA]: {q}')
    _, e = drop(lambda e: B(e, 0x5FCD, 1)); a = e.read(A(0x61CC), 1); B(e, 0x5FCD, 0)
    for _i in range(500): r = run(e)
    report('C1', r[0] == a != 0, f'500 passes later [61CC] is still {r[0]:02X}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
