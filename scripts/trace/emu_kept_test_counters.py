#!/usr/bin/env python3
"""Corrections item 313: small electrical checks with a counter (MAF volts, front heater, crank and cam lines, supply).

  I1  same code and constants in stock, 20.19c and 20.19e
  A1  0x06BAE2 / 0x06BB52: MAF volts too high P0103, too low P0102, and the time each needs
  B1  0x06B864: front heater line, P0031 / P0032
  C1  0x06CAFE / 0x06CB98 (P2257 / P2258), 0x06CC48 (P04DB), 0x06CD00 (P0560): passes needed
  D1  0x06C736, 0x06C95E (8 ms): a pedal signal out of range is stored as a kept flag after a count; which flag
  D2  those flags are cleared at key-on only after a completed key-off
  E1  kept pairs: a damaged pair is reported by the key-on check, defaults repair it
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
EXPECT = [None, 4, 13, None, None, None, None, None, None, None, 13, 13]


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
    for a in (0x582E0, 0x9EDEC, 0x2F8EA):
        e.stub(a, r0=0)
    hit = []
    e.stub(0x9ED90, fn=lambda m: hit.append(code(m.R[4] & 255)))
    return e, hit


def until(e, hit, f, n=1200):
    for i in range(n):
        call(e, f)
        if hit:
            return hit[0], i + 1
    return None


def main():
    spans = ((0x6B410, 0x6BC1A), (0x6C3B4, 0x6CE00), (0x4A4E, 0x4AA0), (0x5900, 0x5970), (0xD8AA0, 0xD8AA4), (0xD8A48, 0xD8A60), (0xC52A4, 0xC52AC), (0xC493E, 0xC4942), (0xC480A, 0xC481A), (0xC47AE, 0xC47B0), (0xC5538, 0xC553C))
    bad = [(k, hex(lo)) for k, b in BINS.items() for lo, hi in spans if b[lo:hi] != C[lo:hi]]
    report('I1', not bad, f'same in the three bins {bad}')
    r = {}
    for v in (4.96, 4.94, 0.23, 0.21):
        e, hit = base()
        e.write(A(0x4042), 2, int(v * 65536 / 5))
        e.write(A(0x9550), 2, 0)
        r[v] = until(e, hit, 0x6BAD8, 40)
    report('A1', r == {4.96: ('P0103', 9), 4.94: None, 0.23: None, 0.21: ('P0102', 9)}, f'volts -> code, passes of 64 ms: {r}')
    h = {}
    for pin in (0, 0x400):
        for duty in (5., 50., 95.):
            e, hit = base()
            e.mmio(0xFFFFF76C, pin)
            e.write(A(0x5C44), 1, 1)
            e.write(A(0x5C14), 4, T.f2b(duty))
            e.write(A(0x9548), 4, 0)
            h[f'pin {int(bool(pin))} duty {duty:.0f}'] = until(e, hit, 0x6B864)
    report('B1', sum(v is not None for v in h.values()) == 4, f'passes of 4 ms: {h}')
    out = {}
    for f, setb in ((0x6CAFE, (0x97F5, 2, 0)), (0x6CB98, (0x97F5, 1, 16)), (0x6CC48, (0x65B5, 0, 0)), (0x6CD00, None)):
        e, hit = base()
        for a in (0x95A8, 0x95AC, 0x95B0):
            e.write(A(a), 4, 0)
        e.write(A(0x4130), 4, T.f2b(13.))
        e.stub(0x6BC4, r0=4 if setb is None else 0)
        if setb:
            e.write(A(setb[0]), 1, setb[1])
            e.mmio(0xFFFFF754, setb[2])
        a = until(e, hit, f)
        e.stub(0x6BC4, r0=0)
        out[hex(f)] = a
    print('    ', out)
    report('C1', [v and v[0] for v in out.values()] == ['P2257', 'P2258', 'P04DB', 'P0560'], 'each sets its own code')
    d = {}
    for f, kept in ((0x6C736, (0x249C, 0x249E)), (0x6C95E, (0x24A0, 0x24A2))):
        for ch in (0, 1):
            for st in (0, 1, 2):
                e, hit = base()
                for k in kept:
                    e.write(A(k), 2, 0x00FF)
                for a in range(0x9590, 0x95A8, 4):
                    e.write(A(a), 4, 0)
                e.write(A(0x8CAA), 1, 1)
                e.write(A(0x233C), 1, 0)
                e.stub(0x5900, fn=lambda m, c=ch, s=st: m.R.__setitem__(0, s if (m.R[4] & 255) == c else 0))
                n = None
                for i in range(60):
                    call(e, f)
                    if any(e.read(A(k), 2) != 0xFF for k in kept):
                        n = i + 1
                        break
                d[f'{f:#x} ch{ch} state{st}'] = (n, [hex(e.read(A(k), 2)) for k in kept])
    for k, v in d.items():
        print('    ', k, v)
    report('D1', [v[0] for v in d.values()] == EXPECT, 'each of the four out-of-range cases stores its own flag')
    k1 = {}
    for clean in (0, 1):
        e, hit = base()
        e.write(A(0x366C), 1, clean)
        for c in (0x249C, 0x249E, 0x24A0, 0x24A2, 0x2498):
            e.write(A(c), 2, 0x01FE)
        for q in (0x6C6A4, 0x6C6BE, 0x6C8CC, 0x6C8E6, 0x6C3B4):
            call(e, q)
        k1[clean] = [hex(e.read(A(c), 2)) for c in (0x249C, 0x249E, 0x24A0, 0x24A2, 0x2498)]
    report('D2', set(k1[1]) == {'0xff'} and set(k1[0]) == {'0x1fe'}, f'at key-on the flags are cleared only when the last key-off was completed: {k1}')
    E = {}
    for name, chk, dflt, cells in (('249C', 0x6C6F8, (0x6C6D8, 0x6C6E8), (0x249C, 0x249E)), ('24A0', 0x6C920, (0x6C900, 0x6C910), (0x24A0, 0x24A2)), ('2498', 0x6C3E6, (0x6C3D6,), (0x2498,)), ('24A4', 0x6CDC0, (0x6CDB0,), (0x24A4,))):
        e, hit = base()
        for c in cells:
            e.write(A(c), 2, 0x1234)
        call(e, chk)
        before = [hex(e.read(A(c), 2)) for c in cells]
        r0 = e.R[0] & 255
        for q in dflt:
            call(e, q)
        E[name] = (r0, before, [hex(e.read(A(c), 2)) for c in cells])
    print('    ', E)
    report('E1', all(set(v[2]) == {'0xff'} for v in E.values()), 'defaults write 0 with a good inverse')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
