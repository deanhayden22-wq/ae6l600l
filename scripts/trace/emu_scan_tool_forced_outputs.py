#!/usr/bin/env python3
"""Corrections item 316: what a scan tool can leave set (test bytes [8F08]..[8F23]).

  I1  same code in stock, 20.19c and 20.19e
  A1  start values of the seven switch bytes
  B1  0x05E994 (512 ms) without the unlock: which test bytes are wiped, which stay
  B2  with the unlock 90 sent once: how long test mode lasts
  C1  the bit tests 0x05EA4E..0x05EB91 return 1 for their own bit only
  D1  0x05D12C / 0x05D16E (32 ms): status bits 7 and 6 of [8F17]
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
BYTES = (0x8F08, 0x8F09, 0x8F14, 0x8F15, 0x8F16, 0x8F1D, 0x8F1E, 0x8F1F, 0x8F20, 0x8F21, 0x8F22, 0x8F23)
TESTS = [(0x5EA4E, 0x8F1D, 0x80), (0x5EA5A, 0x8F1D, 0x40), (0x5EA66, 0x8F1D, 0x20), (0x5EA72, 0x8F1D, 0x10), (0x5EA7E, 0x8F1D, 2), (0x5EA8A, 0x8F1D, 1), (0x5EA96, 0x8F1E, 8), (0x5EAA2, 0x8F1E, 4), (0x5EAAE, 0x8F1E, 1),
         (0x5EABA, 0x8F1F, 1), (0x5EAC6, 0x8F20, 0x80), (0x5EAD2, 0x8F21, 0x80), (0x5EADE, 0x8F21, 0x40), (0x5EAEA, 0x8F21, 0x20), (0x5EAF6, 0x8F21, 8), (0x5EB02, 0x8F21, 4), (0x5EB0E, 0x8F21, 2),
         (0x5EB1A, 0x8F22, 0x80), (0x5EB26, 0x8F22, 0x40), (0x5EB32, 0x8F22, 0x20), (0x5EB3E, 0x8F22, 0x10), (0x5EB4A, 0x8F23, 0x80), (0x5EB56, 0x8F23, 0x40), (0x5EB62, 0x8F23, 0x20), (0x5EB6E, 0x8F23, 0x10), (0x5EB7A, 0x8F23, 8), (0x5EB86, 0x8F23, 4)]


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh():
    e = mk(C)
    e.stub(0xBE81C, r0=0)
    e.stub(0xBE82C, r0=0)
    for a in range(0x8F08, 0x8F28):
        e.write(A(a), 1, 0)
    e.write(A(0x895C), 4, T.f2b(800.))
    return e


def main():
    bad = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in ((0x5D078, 0x5D1E0), (0x5E764, 0x5EB92)))]
    report('I1', not bad, f'same code {bad}')
    e = fresh()
    call(e, 0x5E96C)
    st = {f'{a:04X}': f'{e.read(A(a), 1):02X}' for a in range(0x8F1D, 0x8F24)}
    report('A1', st['8F22'] == st['8F23'] == '00', f'start values {st}')
    for a in BYTES:
        e.write(A(a), 1, 0x55)
    call(e, 0x5E994)
    wiped = [f'{a:04X}' for a in BYTES if e.read(A(a), 1) == 0]
    stay = [f'{a:04X}' for a in BYTES if e.read(A(a), 1) == 0x55]
    report('B1', wiped == ['8F08', '8F09', '8F14', '8F22', '8F23'], f'wiped {wiped}; stay {stay}; idle byte [8F13] = {e.read(A(0x8F13), 1)} x 25 rpm')
    e = fresh()
    e.write(A(0x8F12), 1, 90)
    n = []
    for i in range(12):
        call(e, 0x5E994)
        n.append(e.read(A(0x8F24), 1))
    report('B2', n[0] == 1 and n[-1] == 0 and e.read(A(0x8F12), 1) == 0, f'[8F24] per 512 ms pass after one unlock: {n} = {sum(n) * .512:.1f} s')
    wrong = []
    for f, a, m in TESTS:
        for v in (m, 255 ^ m, 0, 255):
            e = fresh()
            e.write(A(a), 1, v)
            call(e, f)
            if e.R[0] & 255 != int(bool(v & m)):
                wrong.append((hex(f), v))
    report('C1', not wrong, f'{len(TESTS)} bit tests {wrong}')
    r = {}
    for name, (s, x) in {'crank pulses stop': (0, 1), 'both inputs go off': (1, 0)}.items():
        e = fresh()
        seq = []
        for i in range(10):
            on = i < 2
            e.write(A(0x96A0), 1, 1 if on else s)
            e.write(A(0x8DEC), 1, 1 if on else x)
            e.write(A(0x8DED), 1, 1 if on else x)
            call(e, 0x5D12C)
            call(e, 0x5D16E)
            seq.append(f'{e.read(A(0x8F17), 1):02X}')
        r[name] = seq
    report('D1', r['crank pulses stop'] == ['C0'] * 7 + ['40'] * 3 and r['both inputs go off'][0] == 'C0' and r['both inputs go off'][-1] == '80', f'each bit drops after 6 passes of 32 ms: {r}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
