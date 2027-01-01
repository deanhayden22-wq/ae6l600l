#!/usr/bin/env python3
"""Corrections item 304: the block [69CC]..[69E1] run with its real callers in order and random inputs.

  I1  code and limits are the same bytes in stock, 20.19c and 20.19e
  A1  from cleared RAM, 1500 random rounds of the 8 ms chain 0x0263DC, the crank step 0x0263F6 and the 1024 ms step 0x0263F2:
      [69D2], [69D3], [69D4], [69D0], [69E0] and [7D54] stay 0, [69D5] and [69D6] stay 1
  A2  the same from random RAM (countdown [69E0] at most its load value 250): how many rounds until the block is back in that state
  B1  0x09DEAC gives the same results whatever [69D3] and [69D4] hold
  B2  the injector cut word [7D80] made after 0x03CC80 is the same with [69D2] = 0 and 1
"""
import os, random, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def rounds(e, r, n):
    bad = last = 0
    for i in range(n):
        for a in (0x65F6, 0x65AE):
            e.write(A(a), 1, r.choice((0, 1)))
        e.f32w(0x4150, r.choice((0., r.uniform(0, 8000))))
        e.f32w(0x6350, r.uniform(-40, 150))
        e.f32w(0x65FC, r.uniform(0, 250))
        e.f32w(0x63C4, r.uniform(0, 450))
        e.write(A(0x8E98), 1, r.choice((0, 0, 1)))
        for f in (0x263DC, 0x263F6, 0x263F6, 0x263F2):
            call(e, f)
        v = [e.read(A(a), 1) for a in (0x69D2, 0x69D3, 0x69D4, 0x69D0, 0x69D5, 0x69D6)] + [e.read(A(0x69E0), 2)]
        if v != [0, 0, 0, 0, 1, 1, 0]:
            bad += 1
            last = i + 1
    return bad, last


def machine():
    e = mk(C)
    e.f32w = lambda a, v: e.write(A(a), 4, __import__('struct').unpack('>I', __import__('struct').pack('>f', v))[0])
    return e


def main():
    spans = ((0x263DC, 0x26640), (0xC3046, 0xC3047), (0xC30CC, 0xC30CE), (0xC3510, 0xC3530), (0x9DEAC, 0x9DF94), (0x3CC80, 0x3CC96))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same code and limits in the three bins')
    r = random.Random(304)
    e = machine()
    for a in range(0x69AC, 0x69E4):
        e.write(A(a), 1, 0)
    call(e, 0x263FA)
    b = rounds(e, r, 1500)
    report('A1', b[0] == 0, f'from cleared RAM: {b[0]} of 1500 rounds leave the resting state')
    worst = 0
    for _ in range(12):
        for a in range(0x69D0, 0x69E4):
            e.write(A(a), 1, r.randrange(256))
        e.write(A(0x69E0), 2, r.randrange(251))          # the ROM only ever loads 250 (0x0C30CC)
        worst = max(worst, rounds(e, r, 300)[1])
    report('A2', worst < 300, f'from random RAM: back at rest after at most {worst} rounds (12 tries)')
    diff = 0
    for _ in range(100):
        s = r.randrange(1 << 30)
        out = []
        for v in ((0, 0), (1, 0), (0, 1), (1, 1)):
            q = random.Random(s)
            e = machine()
            for lo, hi in ((0x36E0, 0x3700), (0xAD40, 0xAD60), (0xAE00, 0xAE20)):
                for a in range(lo, hi):
                    e.write(A(a), 1, q.choice((0, 1, 2, 3, 0xA5, 0xFF)))
            for a in (0x65F6, 0x8E98):
                e.write(A(a), 1, q.choice((0, 1)))
            for f in (0x9DE3C, 0x9E134, 0x2B220):
                e.stub(f, r0=q.choice((0, 1)))
            e.write(A(0x69D3), 1, v[0])
            e.write(A(0x69D4), 1, v[1])
            call(e, 0x9DEAC)
            out.append(bytes(e.read(A(a), 1) for lo, hi in ((0x36E0, 0x3700), (0xAD40, 0xAD60)) for a in range(lo, hi)))
        diff += len(set(out)) > 1
    report('B1', diff == 0, f'0x09DEAC: {diff} of 100 random states depend on [69D3] or [69D4]')
    diff = 0
    for _ in range(150):
        out = []
        q = [r.choice((0, 0, 0, 0, 1)) for _ in range(0x100)]
        bits = [r.choice((0, 0, 0, 1)) for _ in range(4)]
        for v in (0, 1):
            e = machine()
            for i, x in enumerate(q):
                e.write(A(0x7C90 + i), 1, x)
            for f, x in zip((0x2B22C, 0x2B238, 0x2B244, 0x2B250), bits):
                e.stub(f, r0=x)
            e.stub(0x317C, r0=0)
            e.stub(0x3190, r0=0)
            e.write(A(0x69D2), 1, v)
            call(e, 0x3CC80)
            out.append((e.read(A(0x7D80), 2), e.read(A(0x7D54), 1)))
        diff += out[0][0] != out[1][0] or (out[0][1], out[1][1]) != (0, 1)
    report('B2', diff == 0, f'injector cut word: {diff} of 150 random states depend on [69D2]')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
