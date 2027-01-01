#!/usr/bin/env python3
"""Corrections item 315: crank sensor codes P0335 / P0336, air valve lines, scan-tool test state, purge flow gate, key-on air pressure.

  I1  same code in stock, 20.19c and 20.19e; which codes are switched on in each
  A1  0x06EFE4: P0335 when the starter is asked for and no crank pulse comes; time, battery limit, what stops it
  B1  0x007D26: 30 pulses per revolution is right, any other number is wrong
  B2  0x06F0B8: P0336 after wrong revolutions in a row; one good one starts again; engine speed limit
  C1  0x06F260: the four air valve line codes, line level and status
  D1  0x06F1AC + 0x0281DC: scan-tool test state 0, 1 (engine off), 2 (engine running)
  D2  0x06F480: did the memory chip saves work
  E1  0x06F8C4: conditions of the tank pressure compare (P0451)
  F1  0x06F968: mean of 20 air pressure readings after key-on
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


def code(i):
    return f'P{int.from_bytes(C[0x9A838 + 20 * i:0x9A83A + 20 * i], "big"):04X}'


def base():
    e = mk(C)
    for a in (0x582D2, 0x584C8, 0x584BE):
        e.stub(a, r0=1)
    for a in (0xBE81C, 0xBE82C, 0x9EDEC):
        e.stub(a, r0=0)
    for a in range(0x96A0, 0x96B4, 4):
        e.write(A(a), 4, 0)
    hit = []
    e.stub(0x9ED90, fn=lambda m: hit.append(code(m.R[4] & 255)))
    return e, hit


def p0335(volts=11., pulse=0, start=1, n=300):
    e, hit = base()
    e.write(A(0x4130), 4, T.f2b(volts))
    e.write(A(0x65C2), 1, start)
    for i in range(n):
        e.write(A(0x41D3), 1, pulse)
        call(e, 0x6EFE4)
        if hit:
            return hit[0], round((i + 1) * .032, 2)
    return None


def p0336(seq, rpm=900., n=60):
    e, hit = base()
    e.write(A(0x4130), 4, T.f2b(13.))
    e.write(A(0x6624), 4, T.f2b(rpm))
    for i in range(n):
        e.write(A(0x41D0), 1, seq(i))
        e.write(A(0x96A5), 1, 1)
        call(e, 0x6F0B8)
        if hit:
            return hit[0], i + 1
    return None


def main():
    spans = ((0x6EFE4, 0x6F6B4), (0x6F844, 0x6FA10), (0x7CDC, 0x7DA4), (0x281DC, 0x281FC), (0xD8B14, 0xD8B1C), (0xD8A3F, 0xD8A41), (0xD8A5D, 0xD8A5F), (0xC576C, 0xC5778), (0xC4AF6, 0xC4AFA), (0xC47C8, 0xC47C9))
    bad = [(k, hex(lo)) for k, b in BINS.items() for lo, hi in spans if b[lo:hi] != C[lo:hi]]
    print('     switched on:', {k: {code(i): b[0x9A770 + i] for i in (0, 1, 113, 124, 115, 123, 156)} for k, b in BINS.items()})
    report('I1', not bad, f'same code and constants {bad}')
    r = {'11 V, no pulse': p0335(), '7.9 V': p0335(7.9), '8.1 V': p0335(8.1), 'pulses': p0335(pulse=1), 'starter not asked': p0335(start=0)}
    print('    ', r)
    report('A1', [bool(v) for v in r.values()] == [True, False, True, False, False] and r['11 V, no pulse'][0] == 'P0335', 'only with the starter asked for, 8 V or more, no pulse')
    res = {}
    for n in (29, 30, 31):
        e, _ = base()
        e.write(A(0x4166), 1, 1)
        e.write(A(0x41D1), 1, 1)
        e.write(A(0x41D0), 1, 0)
        e.write(A(0x41D2), 1, 0)
        for i in range(n):
            e.write(A(0x4165), 1, 0 if i == n - 1 else 5)
            call(e, 0x7D26)
        res[n] = e.read(A(0x41D0), 1)
    report('B1', res == {29: 2, 30: 1, 31: 2}, f'pulses in a revolution -> state {res} (1 good, 2 wrong)')
    q = {'all wrong': p0336(lambda i: 2), 'every tenth good': p0336(lambda i: 1 if i % 10 == 9 else 2), 'wrong at 2900 rpm': p0336(lambda i: 2, 2900.), 'wrong at 3100 rpm': p0336(lambda i: 2, 3100.)}
    print('    ', q)
    report('B2', [bool(v) for v in q.values()] == [True, False, True, False] and q['all wrong'][0] == 'P0336', 'needs wrong revolutions in a row below 3000 rpm')
    c = {}
    for bit, st in ((0x20, 0x97F3), (0x40, 0x97F4)):
        for line in (0, 1):
            for s in (0, 1, 2, 3):
                e, hit = base()
                e.mmio(0xFFFFF754, bit * line)
                e.write(A(0x97F3), 1, 0)
                e.write(A(0x97F4), 1, 0)
                e.write(A(st), 1, s)
                for i in range(40):
                    call(e, 0x6F260)
                    if hit:
                        c[f'bit {bit:#x} line {line} status {s}'] = (hit[0], i + 1)
                        break
    print('    ', c)
    report('C1', len({v[0] for v in c.values()}) == 4 and {v[1] for v in c.values()} == {21}, 'four codes, 21 passes of 128 ms')
    d = {}
    for name, cls, rpm, v, t, ign in (('test mode, engine off', 1, 0., 12., 0, 1), ('test mode, idling', 1, 800., 13.5, 200, 1), ('normal, idling', 0, 800., 13.5, 200, 1), ('normal, engine off', 0, 0., 12., 0, 1), ('test mode, 10.5 V', 1, 800., 10.5, 200, 1), ('test mode, first second', 1, 800., 13.5, 100, 1), ('key off', 1, 0., 12., 0, 0)):
        e, _ = base()
        e.stub(0x582AC, r0=cls)
        e.write(A(0x65A9), 1, ign)
        e.write(A(0x6624), 4, T.f2b(rpm))
        e.write(A(0x4130), 4, T.f2b(v))
        e.write(A(0x67EC), 2, t)
        call(e, 0x6F1AC)
        call(e, 0x281DC)
        d[name] = e.R[0] & 255
    report('D1', list(d.values()) == [1, 2, 0, 0, 0, 0, 0], str(d))
    s = {}
    for name, w in (('all saved', ()), ('one failed', (0x3150,))):
        e, _ = base()
        e.write(A(0x63B0), 4, T.f2b(12.))
        e.write(A(0x65AE), 1, 0)
        for a in (0x313C, 0x3150, 0x3154):
            e.write(A(a), 1, int(a in w))
        call(e, 0x6F480)
        s[name] = (e.read(A(0x96B0), 1), e.read(A(0x96B1), 1))
    report('D2', s == {'all saved': (0, 1), 'one failed': (1, 0)}, f'[96B0], [96B1]: {s}')
    g = {}
    good = dict(soak=20000., valve=0., passes=500, o1=0, o2=0, kept=1)
    for name, ch in (('all good', {}), ('soak 1000 s', {'soak': 1000.}), ('soak 18500', {'soak': 18500.}), ('soak 30', {'soak': 30.}), ('valve open', {'valve': .1}), ('60 passes', {'passes': 60}), ('8000 passes', {'passes': 8000}), ('leak test out 1', {'o1': 1}), ('no key-on mean', {'kept': 0})):
        v = {**good, **ch}
        e, _ = base()
        for a in (0x96F4, 0x9700):
            e.write(A(a), 4, 0)
        e.write(A(0x8EAC), 4, T.f2b(v['soak']))
        e.write(A(0x69F0), 4, T.f2b(v['valve']))
        e.write(A(0x69EC), 2, v['passes'])
        e.write(A(0x7E58), 1, v['o1'])
        e.write(A(0x7E60), 1, v['o2'])
        e.write(A(0x2502), 1, v['kept'])
        call(e, 0x6F8C4)
        g[name] = e.read(A(0x96F4), 1)
    print('    ', g)
    report('E1', g['all good'] == 1 and not any(g[k] for k in ('soak 18500', 'soak 30', 'valve open', '60 passes', '8000 passes', 'leak test out 1', 'no key-on mean')), 'gate of P0451')
    e, _ = base()
    call(e, 0x6F852)
    for a in (0x96F0, 0x96F8, 0x9700):
        e.write(A(a), 4, 0)
    e.write(A(0x65AE), 1, 0)
    e.write(A(0x8E98), 1, 0)
    n = 0
    while n < 60 and e.read(A(0x2502), 1) == 0:
        e.write(A(0x42FC), 4, T.f2b(740. + (n % 2) * 20))
        call(e, 0x6F968)
        n += 1
    mean = T.b2f(e.read(A(0x96F0), 4))
    call(e, 0x6F874)
    report('F1', n == 21 and abs(mean - 750) < .01 and e.R[0] & 255 == 0, f'{n} passes of 1 ms, mean {mean}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
