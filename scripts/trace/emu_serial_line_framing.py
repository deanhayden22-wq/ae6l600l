#!/usr/bin/env python3
"""Corrections item 311: how the old serial (K-line) connection puts a message together.

  I1  same code in stock, 20.19c and 20.19e
  A1  0x05EC76 / 0x05ED62: a good message reaches the command reader once, after its last byte
  A2  a wrong sum, a wrong ECU address or a wrong tester address does not
  B1  a receive error throws away what was collected
  B2  0x05EBE4: a gap in the message does the same
  C1  0x057A9A: a message that is not an access request (service 0x27) keeps the normal route
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


class Line:
    def __init__(s):
        e = s.e = T.machine(C)
        e.init[:] = b'\x01' * len(e.init)
        s.reg = {0xFFFFF002: 0x50, 0xFFFFF003: 0, 0xFFFFF004: 0, 0xFFFFF005: 0}
        r, w = e.read, e.write
        e.read = lambda a, n: s.reg[a & 0xFFFFFFFF] if a & 0xFFFFFFFF in s.reg else r(a, n)

        def wr(a, n, v):
            a &= 0xFFFFFFFF
            if a == 0xFFFFF004:
                s.reg[a] &= v & 255          # status flags can only be cleared by software, not set
            elif a in s.reg:
                s.reg[a] = v & 255
            else:
                w(a, n, v)
        e.write = wr
        for f in (0xBE81C, 0xBE82C, 0x317C, 0x3190):
            e.stub(f, r0=0)
        for a in range(0x8F28, 0x9054, 4):
            e.write(A(a), 4, 0)
        e.write(A(0x904E), 1, 0xF0)
        s.got = []
        e.stub(0x5F08C, fn=lambda m: s.got.append([m.read(A(0x8F41 + i), 1) for i in range(m.read(A(0x8F40), 1))]))
        e.stub(0x5F022, r0=0)

    def rx(s, b, err=0):
        s.reg[0xFFFFF005] = b
        s.reg[0xFFFFF004] = 0x40 | err
        s.e.steps = 0
        s.e.call(0x5EC76)

    def tick(s, n):
        for _ in range(n):
            s.e.steps = 0
            s.e.call(0x5EBE4)


def msg(body, to=0x10, frm=0xF0, bad=0):
    m = [0x80, to, frm, len(body)] + body
    return m + [(sum(m) + bad) & 255]


def main():
    report('I1', all(b[0x5EBE4:0x5EE64] == C[0x5EBE4:0x5EE64] and b[0x57A88:0x57B76] == C[0x57A88:0x57B76] for b in BINS.values()), 'same in the three bins')
    s = Line()
    seen = []
    for b in msg([0xA8, 0, 1, 2, 3]):
        s.rx(b)
        seen.append(len(s.got))
    report('A1', seen == [0] * 9 + [1] and s.got == [[0xA8, 0, 1, 2, 3]], f'messages passed on after each byte: {seen}; body {[hex(x) for x in s.got[0]]}')
    out = {}
    for name, m in (('wrong sum', msg([0xBF], bad=1)), ('for another unit', msg([0xBF], to=0x18)), ('from another tester', msg([0xBF], frm=0xF2))):
        s = Line()
        for b in m:
            s.rx(b)
        out[name] = len(s.got)
        for b in msg([0xBF]):
            s.rx(b)
        out[name] = (out[name], len(s.got))
    report('A2', all(v == (0, 1) for v in out.values()), f'passed on, then with a good message after it: {out}')
    s = Line()
    m = msg([0xBF])
    for b in m[:3]:
        s.rx(b)
    s.rx(m[3], err=0x20)
    mid = s.e.read(A(0x8F32), 1)
    for b in m:
        s.rx(b)
    report('B1', mid == 0 and len(s.got) == 1, f'bytes kept after a receive error: {mid}; the next good message is passed on')
    res = []
    for n in (11, 12):
        s = Line()
        for b in m[:3]:
            s.rx(b)
        s.tick(n)
        res.append(s.e.read(A(0x8F32), 1))
    report('B2', res == [3, 0], f'bytes kept after a gap of 11 ticks: {res[0]}, 12 ticks: {res[1]}')
    s = Line()
    s.e.stub(0x57D86, r0=1)
    r = []
    for a, b, c in ((0x80, 0x10, 0xF0), (0x80, 0x10, 0xF1), (0x81, 0x10, 0xF0)):
        for i, v in enumerate((a, b, c)):
            s.e.write(A(0x8F3D + i), 1, v)
        s.e.steps = 0
        s.e.call(0x57A9A)
        r.append(s.e.R[0] & 255)
    report('C1', r == [0, 0, 0], 'a message that is not an access request returns 0 and takes the normal route')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
