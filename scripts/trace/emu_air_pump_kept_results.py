#!/usr/bin/env python3
"""Corrections item 314: kept air-pump test results, vapour-valve circuit codes, kept cam rest angles.

  I1  same code in stock, 20.19c and 20.19e; which of the four valve codes are switched on in each
  A1  0x06E486 / 0x06E50E: P04AC and P04AD, the line state and passes each needs
  A2  they are not judged in the first second after cranking
  B1  0x06E5CC: P0458 and P0459, the valve opening each needs
  C1  [24A8]..[24E2]: defaults, damage check, save and restore of all nine kept pairs
  D1  [24E8]..[24F0], kept cam rest angles: damage check and defaults
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
U16 = (0x24A8, 0x24B0, 0x24B8, 0x24C0, 0x24C8, 0x24D0)
U8 = (0x24D8, 0x24DC, 0x24E0)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def code(i):
    return f'P{int.from_bytes(C[0x9A838 + 20 * i:0x9A83A + 20 * i], "big"):04X}'


def base(since=500):
    e = mk(C)
    e.stub(0x582D2, r0=1)
    e.stub(0x584C8, r0=1)
    e.stub(0x9EDEC, r0=0)
    e.write(A(0x67EC), 2, since)
    for a in range(0x9644, 0x9650, 2):
        e.write(A(a), 2, 0)
    hit = []
    e.stub(0x9ED90, fn=lambda m: hit.append(code(m.R[4] & 255)))
    return e, hit


def until(e, hit, f, n=60):
    for i in range(n):
        call(e, f)
        if hit:
            return hit[0], i + 1
    return None


def main():
    spans = ((0x6D5D8, 0x6D92C), (0x6E47C, 0x6E834), (0xD8A80, 0xD8A88), (0xD8B0C, 0xD8B14))
    bad = [(k, hex(lo)) for k, b in BINS.items() for lo, hi in spans if b[lo:hi] != C[lo:hi]]
    en = {k: {code(i): b[0x9A770 + i] for i in (24, 25, 189, 190)} for k, b in BINS.items()}
    print('     switched on:', en)
    report('I1', not bad, f'same code and constants {bad}')
    r = {}
    for bit in (0, 8):
        for st in (0, 1, 2, 3):
            e, hit = base()
            e.mmio(0xFFFFF75E, bit)
            e.write(A(0x97F2), 1, st)
            r[f'line {int(bit > 0)} state {st}'] = until(e, hit, 0x6E47C)
    print('    ', r)
    report('A1', {k: v for k, v in r.items() if v} == {'line 0 state 2': ('P04AC', 21), 'line 0 state 3': ('P04AC', 21), 'line 1 state 1': ('P04AD', 21)}, 'one code for each line level')
    late = {}
    for s in (124, 125):
        e, hit = base(s)
        e.mmio(0xFFFFF75E, 8)
        e.write(A(0x97F2), 1, 1)
        late[s] = until(e, hit, 0x6E47C)
    report('A2', late[124] is None and late[125], f'passes since cranking -> {late}')
    b = {}
    for st in (1, 2):
        for v in (0.0, 0.02, 0.5, 0.95, 1.0):
            e, hit = base()
            e.write(A(0x97F8), 1, st)
            e.write(A(0x69F0), 4, T.f2b(v))
            b[f'state {st} open {v}'] = until(e, hit, 0x6E5CC)
    print('    ', b)
    lo, hi = T.b2f(int.from_bytes(C[0xD8B0C:0xD8B10], 'big')), T.b2f(int.from_bytes(C[0xD8B10:0xD8B14], 'big'))
    print('     limits', lo, hi)
    report('B1', {k[-0:].split()[1] for k, v in b.items() if v} == {'1', '2'}, 'both can be set')
    e, _ = base()
    for a in range(0x24A8, 0x24E4, 4):
        e.write(A(a), 4, 0x12345678)
    call(e, 0x6D5EE)
    d0 = e.R[0] & 255
    call(e, 0x6D5EA)
    call(e, 0x6D5EE)
    d1 = e.R[0] & 255
    vals = [e.read(A(a), 2) for a in U16] + [e.read(A(a), 1) for a in U8]
    call(e, 0x6D680)
    c1 = e.R[0] & 255
    e.write(A(0x24B0), 4, (777 << 16) | (0xFFFF ^ 777))
    e.write(A(0x24DC), 2, (9 << 8) | (255 ^ 9))
    call(e, 0x6D770)
    e.write(A(0x24B0), 4, 0)
    e.write(A(0x24DC), 2, 0)
    call(e, 0x6D712)
    back = (e.read(A(0x24B0), 2), e.read(A(0x24DC), 1))
    singles = []
    for a in U16 + U8:
        e2, _ = base()
        call(e2, 0x6D5EA)
        e2.write(A(a), 1, e2.read(A(a), 1) ^ 1)
        call(e2, 0x6D5EE)
        singles.append(e2.R[0] & 255)
    report('C1', d0 == 1 and d1 == 0 and c1 == 0 and back == (777, 9) and set(singles) == {1}, f'defaults {vals}; saved and restored {back}; damage to any one pair is seen')
    e, _ = base()
    for a in (0x24E8, 0x24EC, 0x24F0):
        e.write(A(a), 4, 0x12345678)
    call(e, 0x6E7F6)
    x0 = e.R[0] & 255
    call(e, 0x6E760)
    call(e, 0x6E7F6)
    x1 = e.R[0] & 255
    report('D1', (x0, x1) == (1, 0) and e.read(A(0x24F0), 1) == 0, 'damaged -> 1; after defaults 0, and "learned" is 0')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
