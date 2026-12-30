#!/usr/bin/env python3
"""Corrections item 301: the 26 comparisons of 0x07E31C (pair 5 to the second chip, P0606), the throttle-following test 0x0BBCF8 (P2119)
and the ROM regions that are summed while running.

  I1  same code in stock, 20.19c and 20.19e
  A1  all 26 comparisons pass on all three bins, from an all-0 and an all-1 state
  A2  240 random live states: only the pedal sensor comparison (raw input against smoothed value) can differ
  M1  the only tune cell that matters: the last cell of each throttle target map (full request, 6800 rpm), under about 4 %
  M2  every other cell of the three throttle target maps, both axes, and all torque maps scrambled: still pass
  T1  0x07E2D8 with one bad comparison: calls until P0606; motor drive off: not counted
  L1  which kept byte gives which code
  D1  0x0BBCF8: throttle plate not following the motor target: calls until P2119
  G1  0x0BB400: the flag [5D86]
  S1  0x087D28 sums the torque and throttle tables while running (corrects item 299)
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import random
import multiprocessing as mp
import emu_requested_torque as T
import rom_checksum as rc

A = lambda a: 0xFFFF0000 | a
C = bytes(T.REAL)
BINS = {'stock': bytes(T.STOCK), '20.19c': C, '20.19e': bytes(T.REV_E)}
DRV = [0x210DA, 0x4F206, 0x4F368, 0x4FD5E, 0x56AAA, 0x14454, 0x1A138, 0x70602]
SUB = [0x7E664, 0x7E6D2, 0x7E714, 0x7E7D0, 0x7E82A, 0x7E864, 0x7E890, 0x7E8C0, 0x7E8F2, 0x7E91E, 0x7E94A, 0x7E976, 0x7E9B4, 0x7EADC, 0x7EB08, 0x7EB38,
       0x7EB7A, 0x7EBA6, 0x7EBD2, 0x7EC02, 0x7EC42, 0x7EC6E, 0x7ECAE, 0x7ECD0, 0x7ECFC, 0x7EE00]
ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def mk(img, fill=0.):
    e = T.machine(img)
    e.init[:] = b'\x01' * len(e.init)
    for a in range(0x2000, 0xBF00, 4):
        e.write(A(a), 4, T.f2b(fill))
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4):
        e.stub(s, r0=0)
    return e


def call(e, f, **k):
    e.steps = 0
    e.call(f, **k)
    return e.R[0] & 0xFF


def tests(img, fill=0., pre=None):
    """Run the eight functions that fill the test cells, then the 26 comparisons. Returns the failing ones."""
    e = mk(img, fill)
    if pre:
        pre(e)
    for d in DRV:
        call(e, d)
    for a in (0x6155, 0x9704, 0x971C, 0x9735, 0x9736, 0x8CA5):
        e.write(A(a), 1, 0)
    e.write(A(0x6624), 4, T.f2b(3000.))
    return [f'{f:06X}' for f in SUB if call(e, f)], e


def put(b, a, d):
    b = bytearray(b)
    b[a:a + len(d)] = d
    return bytes(b)


def fuzz(seed):
    r = random.Random(seed)

    def pre(e):
        for a in range(0x4000, 0xA000, 4):
            e.write(A(a), 4, T.f2b(r.choice([0., 1., -1., r.uniform(-50, 8000), r.uniform(0, 100), r.uniform(0, 1)])))
        e.write(A(0x90A8), 4, T.f2b(r.random()))
    return tests(C, 0., pre)[0]


SCALE = 0.0019073486328125        # % plate per count, from the table records 0x0AF22C / 0x0AF248


def corner(job):
    """lowest cell value that passes, by halving"""
    cell, blend = job
    lo, hi = 0, 65535
    pre = lambda e: e.write(A(0x90A8), 4, T.f2b(blend))
    if not tests(put(C, cell, b'\0\0'), 0., pre)[0]:
        return None
    while hi - lo > 1:
        m = (lo + hi) // 2
        if tests(put(C, cell, struct.pack('>H', m)), 0., pre)[0]:
            lo = m
        else:
            hi = m
    return round(hi * SCALE, 2)


def region(img):
    e = mk(img)
    for a in range(0x2000, 0xBF00):
        e.write(A(a), 1, 0)
    for k in range(1, 400):
        call(e, 0x87D28)
        if e.read(A(0x2F46), 1) == 1:
            return k
    return None


def flip(img, a):
    return put(img, a, bytes([img[a] ^ 1]))


def scr(k):
    rnd = random.Random(301 + k)
    b = bytearray(C)
    for lo, hi in ((0xF9004, 0xF9202), (0xF9284, 0xF9482), (0xF9504, 0xF9704), (0xF99E0, 0xF9BE0), (0xF9C60, 0xF9E60), (0xF9EE0, 0xFA0E0), (0xF8B54, 0xF8B74)):
        for a in range(lo, hi):
            b[a] = rnd.randrange(256)
    for ax in (0xF8F84, 0xF9204):
        for i, v in enumerate(sorted(rnd.uniform(0, 1.) for _ in range(16))):
            b[ax + 4 * i:ax + 4 * i + 4] = struct.pack('>f', v)
    for ax in (0xF8FC4, 0xF9244):
        for i, v in enumerate(sorted(rnd.uniform(400, 7500) for _ in range(16))):
            b[ax + 4 * i:ax + 4 * i + 4] = struct.pack('>f', v)
    return tests(bytes(b))[0]


def main():
    spans = [(0x7E26C, 0x7EEEC), (0xBB400, 0xBDBCC), (0x4F2FC, 0x4F6E8), (0x707A8, 0x70AE0), (0xC4B90, 0xC4DDC)]
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'comparisons, torque code and fixed test inputs are the same bytes in stock, 20.19c and 20.19e')
    r = {n: [tests(b, f)[0] for f in (0., 1.)] for n, b in BINS.items()}
    report('A1', all(x == [[], []] for x in r.values()), f'failing comparisons: {r}')
    with mp.get_context('fork').Pool(8) as p:
        fz = p.map(fuzz, range(240), chunksize=4)
    names = sorted({x for f in fz for x in f})
    report('A2', names == ['07E664'], f'240 random states: comparisons that ever differ: {names}')

    keys = [(n, c, b) for n, c in (('Cruise', 0xF9202), ('Non-Cruise', 0xF9482)) for b in (0., 1.)]
    with mp.get_context('fork').Pool(4) as p:
        m = {(n, b): v for (n, c, b), v in zip(keys, p.map(corner, [(c, b) for n, c, b in keys]))}
    now = [round(int.from_bytes(C[a:a + 2], 'big') * SCALE, 1) for a in (0xF9202, 0xF9482)]
    report('M1', m['Cruise', 1.] is None and m['Non-Cruise', 0.] is None and 3.8 < m['Cruise', 0.] < 4.2 and 3.8 < m['Non-Cruise', 1.] < 4.2 and min(now) > 60,
           f'lowest last cell that passes (map, blend weight [90A8]): {m} %; 20.19c holds {now} %')
    with mp.get_context('fork').Pool(8) as p:
        bad = sum(p.map(scr, range(40)), [])
        q = p.map(region, [C, flip(C, 0xF99E0), flip(C, 0xD6212)])
    report('M2', bad == [], f'40 bins with every other map cell, both axes and the torque maps random: failing {bad}')

    def until(img, drive, n=200):
        e = mk(img)
        for a in range(0x2000, 0xBF00):
            e.write(A(a), 1, 0)
        call(e, 0x7E294)
        for d in DRV:
            call(e, d)
        e.write(A(0x8CAB), 1, drive)
        for k in range(1, n + 1):
            call(e, 0x7E2D8)
            if e.read(A(0x2E24), 1) == 1:
                return k
        return None
    low = put(C, 0xF9202, b'\0\0')
    t = (until(C, 1), until(low, 1), until(low, 0))
    report('T1', t == (None, 16, None), f'calls until [2E24] = 1: as flashed {t[0]}, one comparison bad {t[1]}, bad with motor drive off {t[2]}')

    def codes(cell):
        e = mk(C)
        for a in range(0x2000, 0xBF00):
            e.write(A(a), 1, 0)
        e.write(A(cell), 1, 1)
        s = []
        e.stub(0x9ED90, fn=lambda q: s.append(q.R[4] & 0xFF))
        e.stub(0x9EDEC, r0=0)
        call(e, 0x707A8)
        return ['P' + C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6].hex().upper() for i in s]
    l = {hex(c): codes(c) for c in (0x2E24, 0x2E28, 0x2540, 0x2508)}
    report('L1', l == {'0x2e24': ['P0606'], '0x2e28': ['P0606'], '0x2540': ['P0606'], '0x2508': ['P2119']}, f'{l}')

    def follow(target, meas, rpm, above, allowed_at=0., n=700):
        e = mk(C)
        for a in range(0x2000, 0xBF00):
            e.write(A(a), 1, 0)
        for a, v in ((0x9758, above), (0x975C, allowed_at), (0x8CE0, target), (0x44B4, meas), (0x6624, rpm)):
            e.write(A(a), 4, T.f2b(v))
        e.write(A(0x9768), 1, 1)
        for k in range(1, n + 1):
            call(e, 0xBBCF8, regs={4: 0})
            if e.read(A(0x2508), 1) == 1:
                return k
        return None
    d = {'plate 20 too far open, 30 above stop': follow(10., 30., 3000., 30.), 'same, 8 above stop': follow(10., 30., 3000., 8.), 'plate 20 too far shut': follow(30., 10., 3000., 10.),
         'engine stopped': follow(30., 10., 0., 10.), 'off by 4': follow(10., 14., 3000., 14.)}
    report('D1', list(d.values()) == [31, 125, 125, 625, None], f'calls until [2508] = 1: {d}')

    def flag(kind, val, rpm, e_state=0):
        e = mk(C)
        for a in range(0x2000, 0xBF00):
            e.write(A(a), 1, 0)
        e.write(A(0x5E96), 1, kind)
        e.write(A(0x5E68), 4, T.f2b(val))
        e.write(A(0x6624), 4, T.f2b(rpm))
        e.stub(0x58524, r0=e_state)
        e.stub(0x2B220, r0=0)
        call(e, 0xBB400, regs={4: 0})
        return e.read(A(0x5D86), 1)
    g = [flag(0, 0., 3000.), flag(1, .5, 3000.), flag(1, 2., 3000.), flag(3, .5, 3000.), flag(3, 2., 3000.), flag(1, .5, 8100.), flag(0, 0., 3000., 1)]
    regions = [(x[2], x[3]) for x in rc.records(C)][1:]
    inside = all(any(lo <= a <= hi for lo, hi in regions) for a in (0xF9004, 0xF9284, 0xF9504, 0xF9788, 0xF98A0, 0xF99E0, 0xF9C60, 0xF9EE0, 0xF8948))
    outside = all(not any(lo <= a <= hi for lo, hi in regions) for a in (0xCC500, 0xD6212, 0xD29C4, 0xC4B90))
    report('G1', g == [0, 1, 0, 0, 1, 0, 1], f'[5D86] for (kind [5E96], value [5E68], rpm): {g}')

    report('S1', inside and outside and q[0] is None and q[1] is not None and q[2] is None, f'calls until [2F46] = 1 (P0605): as flashed {q[0]}; one byte of the Sport torque map changed {q[1]}; one boost byte changed {q[2]}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
