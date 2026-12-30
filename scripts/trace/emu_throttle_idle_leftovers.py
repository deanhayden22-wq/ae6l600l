#!/usr/bin/env python3
"""Corrections item 310: the last unread steps between idle air and the throttle motor.

  I1  same code and constants in stock, 20.19c and 20.19e
  A1  0x056B02 + 0x05604E + 0x0BD914: motor target with a pedal fault at level 2 (plate goes to the spring's rest position)
  A2  the same at level 3: idle opening for 0.5 s, then a slow walk to the rest position
  A3  no pedal fault: the normal target is used
  B1  0x056502: the three "tests allowed" bytes [8CAA] [8CAB] [8CAC]
  C1  0x055E5E: the "stopped long enough" flag [8C8E] at key-off
  C2  0x056762: the "pressed on the stop" flag [8CAF]
  D1  0x055000, 0x0541CE, 0x052EE8: 1 when a kept idle air value is damaged; 0x054194 writes good defaults
  E1  start-up: 0x052E62 and 0x054228 copy the load switches, 0x054822 sets the anti-stall values
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def wf(e, a, v):
    e.write(A(a), 4, T.f2b(v))


def rf(e, a):
    return T.b2f(e.read(A(a), 4))


def plate(level, hot=0):
    e = mk(C)
    for a, v in ((0x20F4, 14.), (0x2138, 90.), (0x2150, 22.), (0x8798, 2.5), (0x842C, 40.), (0x6624, 2500.), (0x63B0, 14.)):
        wf(e, a, v)
    e.write(A(0x65A9), 1, 1)
    e.write(A(0x62A8), 1, 1)  # key-on sample stored
    e.write(A(0x972A), 1, 0)
    call(e, 0x56AEC)
    out = []
    for n in range(1200):
        if n == 5:
            e.write(A(0x972A), 1, level)
            call(e, 0x6FFDC)
        call(e, 0x5604E)
        call(e, 0x56B02)
        call(e, 0xBD914, regs={4: 0})
        out.append(rf(e, 0x8CE0))
    return e, out


def main():
    spans = ((0x55000, 0x5504C), (0x54194, 0x54260), (0x54822, 0x54852), (0x55E5E, 0x55F58), (0x56502, 0x565A2), (0x56762, 0x567F6), (0x56AEC, 0x56B8C), (0x52E62, 0x52F26), (0xD6140, 0xD6210), (0xD6368, 0xD63A0), (0xD67A0, 0xD67B4))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same in the three bins')
    e, o = plate(2)
    report('A1', o[4] == 54. and abs(o[8] - 22.) < .01 and abs(o[-1] - 22.) < .01, f'pedal asks 40 over the zero of 14: {o[4]:.1f}; fault level 2 after 8 passes: {o[8]:.1f} = rest position 22')
    e, o = plate(3)
    first = next(i for i, v in enumerate(o) if v < 20.)
    move = next(i for i in range(first, len(o)) if o[i] > o[first] + .001)
    rest = next(i for i in range(first, len(o)) if o[i] > 21.99)
    report('A2', abs(o[first] - 16.5) < .01 and 60 <= move - first <= 68, f'level 3: {o[first]:.1f} (zero 14 + idle air 2.5) for {(move - first) * 8} ms, then rest position 22 after {(rest - first) * 8 / 1000:.1f} s')
    e, o = plate(0)
    report('A3', set(o) == {54.}, 'level 0: 54.0 throughout')
    rows = []
    for volts, ign, fault, drive in ((14., 1, 0, 1), (5., 1, 0, 1), (14., 0, 0, 1), (14., 1, 1, 1), (14., 1, 0, 0)):
        e = mk(C)
        wf(e, 0x63B0, volts)
        for a, v in ((0x65A9, ign), (0xAF3D, fault), (0x8CA9, drive)):
            e.write(A(a), 1, v)
        call(e, 0x56502)
        rows.append([e.read(A(a), 1) for a in (0x8CAA, 0x8CAB, 0x8CAC)])
    report('B1', rows == [[1, 1, 1], [0, 1, 0], [0, 0, 1], [0, 1, 0], [1, 0, 1]], f'normal {rows[0]}, 5 V {rows[1]}, ignition off {rows[2]}, [AF3D] = 1 {rows[3]}, motor drive off {rows[4]}')
    out = []
    for ect in (0., 90.):
        e = mk(C)
        wf(e, 0x6350, ect)
        wf(e, 0x6624, 500.)
        e.write(A(0x8CA2), 1, 1)
        n = 0
        while e.read(A(0x8C8E), 1) != 1 and n < 200:
            call(e, 0x55E5E)
            n += 1
        out.append(n * 8)
    e.write(A(0x8CA2), 1, 0)
    call(e, 0x55E5E)
    report('C1', out[0] < out[1] and e.read(A(0x8C8E), 1) == 0, f'under 550 rpm with the key off: set after {out[0]} ms at 0 C, {out[1]} ms at 90 C; 0 while driving')
    e = mk(C)
    wf(e, 0x8D4C, -97.)
    e.write(A(0x8CA2), 1, 1)
    n = 0
    while e.read(A(0x8CAF), 1) != 1 and n < 50:
        call(e, 0x56762)
        n += 1
    e.write(A(0x8CA2), 1, 0)
    call(e, 0x56762)
    report('C2', n == 5 and e.read(A(0x8CAF), 1) == 0, f'motor duty 95 % or more for {n * 8} ms during the key-off run-down: 1; 0 while driving')
    res = []
    e = mk(C)
    call(e, 0x54194)
    call(e, 0x541CE)
    res.append(e.R[0] & 255)
    e.write(A(0x3448), 1, e.read(A(0x3448), 1) ^ 1)
    call(e, 0x541CE)
    res.append(e.R[0] & 255)
    for f, start, end in ((0x55000, 0x345C, 0x3472), (0x52EE8, 0x3428, 0x3440)):
        e = mk(C)
        for a in range(start, end):
            e.write(A(a), 1, 0x5A)
        call(e, f)
        res.append(e.R[0] & 255)
    report('D1', res == [0, 1, 1, 1], f'defaults {res[0]}, one bit wrong {res[1]}, rubbish {res[2]} {res[3]}')
    e = mk(C)
    for i, a in enumerate((0x5BE3, 0x65BF, 0x65C6, 0x65C7, 0x65C8, 0x65C9)):
        e.write(A(a), 1, 10 + i)
    wf(e, 0x4130, 12.5)
    for f in (0x52E62, 0x54228, 0x54822):
        call(e, f)
    a1 = [e.read(A(0x8A37 + i), 1) for i in range(6)]
    a2 = [e.read(A(0x8B44 + i), 1) for i in range(6)]
    report('E1', a1 == [10, 11, 12, 13, 14, 15] and a2 == a1 and rf(e, 0x8B90) == 12.5, f'copies {a1} and {a2}; battery value {rf(e, 0x8B90)}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
