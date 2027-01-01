#!/usr/bin/env python3
"""Corrections item 318: the engine-off time [8EAC] at key-on.

  I1  same code and constants in stock, 20.19c and 20.19e
  A1  0x00C8E8 + 0x05CBF6: wake-timer chip count -> seconds [8EB0] (60 s or 2 ms per count)
  A2  0x05C9B4: [8EAC] = [8EBC], or 0 if any of eight kept bytes says "do not trust the timer"
  A3  after the kept memory was lost
  B1  0x05CE9C (32 ms): ignition-off flag [36B4]
  C1  kept-value checks and ROM stamp [BF90]..[BF9F]
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
f32 = lambda b: struct.unpack('>f', struct.pack('>I', b & 0xFFFFFFFF))[0]
STOP1 = (0x35E8, 0x35F0, 0x3686, 0x35F8, 0x3600, 0x368E, 0x36AC)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh(regs=None):
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xDCE4, 0xC966):
        e.stub(s, r0=0)
    regs = regs or {}

    def rd(m):
        m.R[0] = regs.get(m.R[4] & 255, 0)
    e.stub(0x6BC4, fn=rd)
    return e


def getf(e, a):
    return f32(e.read(A(a), 4))


def main():
    rng = ((0x5AAD6, 0x5AB14), (0x5C9B4, 0x5CD52), (0x5CE10, 0x5CFC8), (0x5CFF4, 0x5D032), (0xC8E8, 0xC966), (0xD97E6, 0xD97E8))
    bad = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in rng)]
    report('I1', not bad, f'same code {bad}')
    r = {}
    for name, cnt, unit in (('90 counts, minutes', 90, 0), ('1000 counts, minutes', 1000, 0), ('500 counts, fast', 500, 32)):
        e = fresh({21: cnt >> 2 & 255, 22: cnt & 3, 23: cnt >> 2 & 255, 24: cnt & 3, 20: unit})
        # register split read from 0x00C8E8: low 2 bits in 22/24, high 8 bits in 21/23
        e.write(A(0x3692), 1, 1)
        call(e, 0x5CBF6)
        a = getf(e, 0x8EB0)
        e.write(A(0x3692), 1, 0)
        call(e, 0x5CBF6)
        r[name] = (e.read(A(0x8EDE), 2), round(a, 3), getf(e, 0x8EB0))
    report('A1', r['90 counts, minutes'][1:] == (5400., 0.) and abs(r['500 counts, fast'][1] - 1.) < .01, f'(count, seconds [8EB0], seconds if [3692] != 1): {r}')
    out = {}
    for i in (None,) + STOP1 + (0x3692,):
        e = fresh()
        e.write(A(0x8EBC), 4, T.f2b(5400.))
        e.write(A(0x3692), 1, 1)
        if i:
            e.write(A(i), 1, 0 if i == 0x3692 else 1)
        call(e, 0x5C9B4)
        out['all good' if i is None else f'{i:04X}'] = getf(e, 0x8EAC)
    report('A2', out['all good'] == 5400. and all(v == 0 for k, v in out.items() if k != 'all good'), str(out))
    e = fresh({21: 200, 23: 200})
    call(e, 0x5B21A)
    call(e, 0x5CBF6)
    call(e, 0x5C9B4)
    report('A3', getf(e, 0x8EB0) == 0 and getf(e, 0x8EAC) == 0, f'after memory loss: [8EB0] = {getf(e, 0x8EB0)}, [8EAC] = {getf(e, 0x8EAC)} s')
    e = fresh()
    call(e, 0x5CE40)
    e.write(A(0x65A9), 1, 1)
    call(e, 0x5CE6C)
    a = e.read(A(0x36B4), 1)
    call(e, 0x5CE9C)
    e.write(A(0x65A9), 1, 0)
    n = 0
    while e.read(A(0x36B4), 1) and n < 100:
        call(e, 0x5CE9C)
        n += 1
    report('B1', a == 1 and n == 6, f'[36B4] = 1 at key-on, 0 after ignition off for {n} passes = {n * .032:.2f} s')
    e = fresh()
    call(e, 0x5CE40)
    call(e, 0x5CFC8)
    call(e, 0x5AAB2)
    res = []
    for f in (0x5CE10, 0x5CF5C):
        call(e, f)
        res.append(e.R[0] & 255)
    e.write(A(0x36B4), 1, 7)
    e.write(A(0x36BA), 1, 7)
    for f in (0x5CE10, 0x5CF5C):
        call(e, f)
        res.append(e.R[0] & 255)
    call(e, 0x5CF7C)
    st = bytes(e.read(A(0xBF90 + i), 1) for i in range(16))
    want = C[0xC0000:0xC0008] + C[0xFF8:0xFFC] + C[0xFFC:0xFFD] + C[0xFFAF8:0xFFAFB]
    report('C1', res == [0, 0, 1, 1] and st == want, f'checks intact/damaged {res}; stamp = ROM bytes from C0000, 0FF8, 0FFC, FFAF8')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
