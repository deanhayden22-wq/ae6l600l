#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/sensor_leftovers_trace.txt -- ten small unread functions of the sensor and self-test area
(Batch 19 row 102, corrections item 297).

    python3 scripts/trace/emu_sensor_leftovers.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x024024: a new gear must stand 32 passes before [6812] takes it, and not with the neutral switch on
  B1  0x022EB4: cold crank flag [65F7]: coolant under -10 C, starter asked, crank position known; off after 2 s above 1000 rpm
  C1  0x029C2A: input [65A1] on while the throttle motor runs: kept fault [2560] (P2101) after 32 passes; not tested in the 21 passes after key-off that belong to the cut-off tests
  D1  0x029D68: key-on after a complete key-off clears three of the P060A causes; the two key-off tests keep theirs
  E1  0x02A04A: the throttle cut-off test starts only when the plate has been still for 5 passes
  F1  0x02A63A: counts the test questions whose wrong answers reach each limit
  G1  0x0211A6: one damaged pedal zero cell gives 1, all good gives 0
  H1  0x021E22: reset: the three kept pressures := the pressure now [4108]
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


def mk(*ranges):
    e = T.machine(C)
    e.init[:] = b'\x01' * len(e.init)
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    return e


def go(e, f, **r): e.steps = 0; e.call(f, regs={int(k[1:]): v for k, v in r.items()}); return e.R[0]
b = lambda e, a: e.read(A(a), 1)
def pb(e, a, v): e.write(A(a), 1, v)
def pw(e, a, v): e.write(A(a), 2, v)
def pf(e, a, v): e.write(A(a), 4, T.f2b(v))
def guard(e, a, v): pw(e, a, (v << 8) | (v ^ 0xFF))


def gear(neutral, passes=60):
    e = mk(); pb(e, 0x6811, 3); pb(e, 0x6812, 2); pb(e, 0x682A, 2); pb(e, 0x65C0, neutral)
    for i in range(1, passes + 1):
        go(e, 0x24024)
        if b(e, 0x6812) == 3: return i
    return None


def cold(ect, asked=1, sync=1):
    e = mk(); pf(e, 0x6350, ect); pb(e, 0x65AE, asked); pb(e, 0x4166, sync); pf(e, 0x6624, 200.); go(e, 0x22EB4); on = b(e, 0x65F7), b(e, 0x4171)
    pf(e, 0x6624, 1100.); pb(e, 0x65AE, 0); n = 0
    while b(e, 0x65F7) and n < 500: go(e, 0x22EB4); n += 1
    return on, n


def relay(contact, count=0, passes=40):
    e = mk(); guard(e, 0x2560, 0); pb(e, 0x8CAB, 1); pb(e, 0x8D54, 1); pw(e, 0x8C9C, count); pw(e, 0x6ABA, 10); pb(e, 0x65A1, contact)
    for i in range(1, passes + 1):
        go(e, 0x29C2A)
        if b(e, 0x2560): return i
    return None


def keyon(done, two=0):
    e = mk()
    for a in range(0x2564, 0x2572, 2): guard(e, a, 1)
    guard(e, 0x2566, two); guard(e, 0x2568, two); guard(e, 0x366C, done); pf(e, 0x6228, 5.); go(e, 0x29D68)
    return [b(e, a) for a in range(0x2564, 0x2572, 2)]


def still(step):
    e = mk(); pb(e, 0x6AD4, 1); pf(e, 0x6AD8, 5.)
    for i in range(1, 40):
        pf(e, 0x6228, 5. + step * i); go(e, 0x2A04A)
        if b(e, 0x6AD5): return i
    return None


def pedal(bad=None):
    e = mk()
    for a in (0x21D4, 0x21DC, 0x21E4, 0x21EC, 0x21F4): go(e, 0xBDBCC, r4=A(a))
    guard(e, 0x21FC, 0); guard(e, 0x21FE, 0)
    if bad: e.write(A(bad), 1, b(e, bad) ^ 0x10)
    return go(e, 0x211A6)


def main():
    sp = ((0x21E22, 0x21E96), (0x210DA, 0x2121C), (0x22EB4, 0x22F1C), (0x24024, 0x24094), (0x29BB4, 0x29EC6), (0x2A000, 0x2A0C0), (0x2A63A, 0x2A6A0), (0xC30BE, 0xC30C0), (0xC47D8, 0xC47DE), (0xD61DC, 0xD61E4))
    report('I1', all(C[x:y] == i[x:y] for x, y in sp for i in (T.STOCK, T.REV_E)), f'{len(sp)} spans identical in the three bins')
    report('A1', gear(0) == 32 and gear(1) is None, f'neutral switch off: taken on pass {gear(0)} (16 ms each); neutral switch on: {gear(1)}')
    r = cold(-15.), cold(-5.), cold(-15., asked=0), cold(-15., sync=0)
    report('B1', r[0][0] == (1, 1) and 60 <= r[0][1] <= 66 and all(x[0] == (0, 0) for x in r[1:]), f'-15 C: {r[0][0]}, off after {r[0][1]} passes of 32 ms; -5 C / no starter / no position: {[x[0] for x in r[1:]]}')
    r = relay(1), relay(0), relay(1, count=425), relay(1, count=445), relay(1, count=446)
    report('C1', r == (32, None, None, None, 32), f'input on: fault on pass {r[0]} (16 ms each); input off {r[1]}; on, with the key-off counter at 425 / 445 / 446: {r[2:]}')
    r = keyon(1), keyon(1, 1), keyon(0)
    report('D1', r == ([0, 0, 0, 0, 1, 0, 0], [0, 1, 1, 0, 1, 0, 1], [1, 0, 0, 1, 1, 1, 1]), f'[2564]..[2570] all 1 before; key-off complete, both key-off tests good: {r[0]}; both failed: {r[1]}; key-off not complete: {r[2]}')
    r = still(0.), still(1.9), still(2.1)
    report('E1', r == (5, 5, None), f'plate still: starts on pass {r[0]}; 1.9 a pass: {r[1]}; 2.1 a pass: {r[2]}')
    e = mk()
    for i, (x, y) in enumerate(((3, 0), (1, 5), (4, 6), (0, 0))): pb(e, 0x6AE4 + i, x); pb(e, 0x6AF7 + i, y)
    pb(e, 0x6B0A, 0); pb(e, 0x6B0B, 0); go(e, 0x2A63A, r4=0, r5=3, r6=5, r7=3)
    report('F1', (b(e, 0x6B0A), b(e, 0x6B0B)) == (2, 2), f'questions 0..3, limits 3 and 5: counts {(b(e, 0x6B0A), b(e, 0x6B0B))}')
    r = [pedal()] + [pedal(x) for x in (0x21D4, 0x21DC, 0x21E4, 0x21EC, 0x21F4, 0x21FC, 0x21FE)]
    report('G1', r == [0] + [1] * 7, f'all good {r[0]}, one damaged {r[1:]}')
    e = mk(); pf(e, 0x4108, 745.); pb(e, 0x8E30, 0); go(e, 0x21E22); v = [T.b2f(e.read(A(a), 4)) for a in (0x2200, 0x2208, 0x2210)]
    e = mk(); pf(e, 0x4108, 745.); pb(e, 0x8E30, 1); go(e, 0x21E22); w = T.b2f(e.read(A(0x2200), 4))
    report('H1', v == [745.] * 3 and w == 0., f'[2200], [2208], [2210] = {v}; with [8E30] = 1 [2200] is left alone ({w})')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
