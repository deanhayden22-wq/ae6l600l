#!/usr/bin/env python3
"""Corrections item 317: intake-valve moves per kilometre (gate of the Cruise maps) and the starter leftovers.

  I1  same code and constants in stock, 20.19c and 20.19e
  A1  0x060608 (64 ms): distance [36D0] in km from vehicle speed
  A2  [90A0] = ((moves [36C8] + 2) / 2) / max(km, 100), top 100
  A3  0x0611EC: how many moves make [90C3] = 0 (no new entry into the Cruise maps)
  B1  0x05F89C at start-up: normal key-on against a restart after a power dip while cranking
  B2  0x05FE08 (32 ms): starter asked for and no crank or cam pulse
  B3  0x060254 output bit with this ROM's equipment bits
  C1  kept-value checks 0x05F810 and 0x060548
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
f32 = lambda b: struct.unpack('>f', struct.pack('>I', b & 0xFFFFFFFF))[0]


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh():
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    call(e, 0x06085E)
    call(e, 0x05F87E)
    return e


def putf(e, a, v):
    e.write(A(a), 4, T.f2b(float(v)))


def getf(e, a):
    return f32(e.read(A(a), 4))


def ratio(moves, km):
    e = fresh()
    putf(e, 0x36C8, moves)
    putf(e, 0x36D0, km)
    putf(e, 0x65FC, 0.)
    call(e, 0x60608)
    call(e, 0x611EC)
    return getf(e, 0x90A0), e.read(A(0x90C3), 1)


def main():
    rng = ((0x5F810, 0x5F954), (0x5FDAC, 0x5FE78), (0x60254, 0x602C0), (0x60608, 0x6089C), (0x611EC, 0x61294), (0xD9858, 0xD9868), (0xD9B1C, 0xD9B20), (0xD9B48, 0xD9B4C), (0xD9AD0, 0xD9AD2))
    bad = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in rng)]
    report('I1', not bad, f'same code and constants {bad}')
    e = fresh()
    putf(e, 0x65FC, 100.)
    for i in range(int(36 / .064)):
        call(e, 0x60608)
    km = getf(e, 0x36D0)
    report('A1', .75 < km < 1.01, f'36 s at 100 km/h = 1 km driven, counted {km:.2f} km in steps of 0.2')
    pts = {(m, k): round(ratio(m, k)[0], 3) for m, k in ((0, 0), (200, 0), (200, 100), (200, 1000), (5000, 1000))}
    report('A2', all(abs(v - (m + 2) / 2 / max(k, 100)) < 2e-3 for (m, k), v in pts.items()), f'(moves, km) -> [90A0]: {pts}')
    lim = {}
    for k in (0, 100, 1000, 10000):
        lo, hi = 0, 400000
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if ratio(mid, k)[1] else (lo, mid)
        lim[k] = hi
    report('A3', lim[0] == lim[100] and abs(lim[1000] / 1000 - 12.5) < .02, f'moves at which [90C3] falls to 0, by km driven: {lim} (= 12.5 moves per km)')
    r = {}
    for name, (done, left, sw) in {'normal key-on': (1, 0, 1), 'after dip, 3 tries left': (0, 3, 1), 'after dip, request gone': (0, 3, 0), 'after dip, none left': (0, 0, 1)}.items():
        e = fresh()
        putf(e, 0x6350, 80.)
        e.write(A(0x3670), 1, done)
        e.write(A(0x36C4), 1, 0xAA)
        e.write(A(0x36C5), 1, 0x55)
        e.write(A(0x36C6), 1, left)
        e.write(A(0x36C7), 1, 255 ^ left)
        e.write(A(0x65D6), 1, sw)
        e.write(A(0x69AA), 1, 1)
        call(e, 0x5F89C)
        r[name] = (f'{e.read(A(0x36C4), 1):02X}', e.read(A(0x36C6), 1), e.read(A(0x9058), 1))
    report('B1', r['normal key-on'][:2] == ('00', 3) and r['after dip, 3 tries left'] == ('AA', 2, 2) and r['after dip, none left'][0] == '00' and r['after dip, request gone'][0] == '00', f'(start command [36C4], tries left, [9058]): {r}')
    e = fresh()
    e.write(A(0x65C2), 1, 1)
    n = 0
    while not e.read(A(0x905D), 1) and n < 500:
        call(e, 0x5FE08)
        n += 1
    e.write(A(0x8DEC), 1, 1)
    e.write(A(0x8DED), 1, 1)
    call(e, 0x5FE08)
    report('B2', n == 63 and e.read(A(0x905D), 1) == 0, f'[905D] = 1 after {n} passes = {n * .032:.1f} s without pulses, 0 again once they come')
    e = fresh()
    e.write(A(0x69A9), 1, 0)
    e.write(A(0x69AA), 1, 1)
    call(e, 0x60254)
    x = e.read(A(0x907C), 1)
    e.write(A(0x69AA), 1, 0)
    call(e, 0x60254)
    report('B3', x == 0 and e.read(A(0x907C), 1) == 1, f'[907C] = {x} on this ROM, 1 without the equipment bit')
    e = fresh()
    good = []
    for f in (0x5F810, 0x60548):
        call(e, f)
        good.append(e.R[0] & 255)
    e.write(A(0x36C4), 1, 0x12)
    putf(e, 0x36D0, 5.)
    fail = []
    for f in (0x5F810, 0x60548):
        call(e, f)
        fail.append(e.R[0] & 255)
    report('C1', good == [0, 0] and fail == [1, 1], f'kept-value checks: intact {good}, damaged {fail}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
