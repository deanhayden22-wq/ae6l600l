#!/usr/bin/env python3
"""Corrections item 309: idle speed control works on manifold pressure (0x051B06, 0x051BCE, 0x051C6A, 0x051D70, 0x051E34; every 8 ms).

  I1  same code and constants in stock, 20.19c and 20.19e; tables "Idle Speed Stability A" and B hold the same data
  A1  0x051D70: wanted manifold pressure [89B8] = steadied pressure [89A0] + table(speed error, speed change)
  A2  which of the two tables is used
  B1  0x051BCE: the speed the regulator aims for on the way down [89B0]
  C1  0x051B06: how the pressure and the speed are steadied
  D1  0x051C6A: the "steady at idle" clock [89E8] and its shrinking window
  E1  0x051E34 / 0x051EF4: the two air terms and their sum, for a stalling, a steady and a falling engine
  F1  nothing runs unless idle feedback is on ([8910] = 1 and mode [8912] = 8)
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import desc_types as dt
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
F = (0x51B06, 0x51BCE, 0x51C6A, 0x51D70, 0x51E34, 0x51EF4)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def wf(e, a, v):
    e.write(A(a), 4, T.f2b(v))


def rf(e, a):
    return T.b2f(e.read(A(a), 4))


def setup(rpm=800., tgt=800., mapp=230., change=0., man=1, on=1, mode=8, img=C):
    e = mk(img)
    e.write(A(0x8912), 2, mode)
    e.write(A(0x8910), 1, on)
    e.write(A(0x8A0E), 1, 1)
    e.write(A(0x65C5), 1, man)
    for a, v in ((0x42FC, mapp), (0x61FC, mapp), (0x89A0, mapp), (0x89FC, mapp), (0x6624, rpm), (0x89AC, rpm), (0x895C, tgt), (0x6634, change)):
        wf(e, a, v)
    return e


def step(e, only=F):
    for f in only:
        call(e, f)


def main():
    spans = ((0x51B06, 0x51FEE), (0xD6538, 0xD6590), (0xD7E80, 0xD81B6), (0xD7120, 0xD71BC), (0xD694C, 0xD69B0), (0xD7950, 0xD7998), (0xD6180, 0xD6184), (0xD6218, 0xD621A))
    same = dt.read_table(C, 0xAF0AC)['values'] == dt.read_table(C, 0xAF0C8)['values']
    report('I1', same and all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same in the three bins; tables A and B are equal')
    out = []
    good = True
    t = dt.read_table(C, 0xAF0C8)
    for i, err in enumerate(t['axes']['y']):
        for j, ch in enumerate(t['axes']['x']):
            e = setup(800. + err, change=ch)
            step(e, (0x51B06, 0x51D70))
            good &= abs(rf(e, 0x89B8) - rf(e, 0x89A0) - t['values'][j][i]) < .02
    for err, ch in ((-150, 0), (0, 0), (0, -50), (300, 0), (300, -50), (300, 20)):
        e = setup(800. + err, change=float(ch))
        step(e, (0x51B06, 0x51D70))
        out.append(f'{err:+d}/{ch:+d}: {rf(e, 0x89B8) - 230:+.1f}')
    report('A1', good, f'all 153 cells match; error/change -> mmHg added: {", ".join(out)}')
    img = bytearray(C)
    p = struct.unpack('>I', C[0xAF0C8 + 12:0xAF0C8 + 16])[0]
    for k in range(153):
        img[p + 2 * k:p + 2 * k + 2] = b'\xff\xff'
    used = []
    for man in (1, 0):
        e = setup(man=man, img=bytes(img))
        step(e, (0x51B06, 0x51D70))
        used.append(rf(e, 0x89C4) > 50)
    report('A2', used == [True, False], f'table B is read with [65C5] = 1, table A with 0')
    path = []
    for rpm in (700., 790., 850., 1000., 1300., 1600.):
        e = setup(rpm)
        step(e, (0x51BCE,))
        path.append(f'{rpm:.0f} -> {rf(e, 0x89B0):.0f}')
    report('B1', path[-1] == '1600 -> 1560' and path[0] == '700 -> 712', f'target 800, speed now -> aimed for next: {", ".join(path)}')
    e = setup(mapp=230.)
    e.write(A(0x8914), 1, 0)
    wf(e, 0x42FC, 240.)
    step(e, (0x51B06,))
    small = rf(e, 0x89A0)
    e = setup(mapp=230.)
    wf(e, 0x42FC, 300.)
    step(e, (0x51B06,))
    large = rf(e, 0x89A0)
    e = setup(rpm=800.)
    wf(e, 0x6624, 900.)
    step(e, (0x51B06,))
    sp = rf(e, 0x89AC)
    report('C1', abs(small - 231.25) < .01 and large == 300. and sp == 825., f'pressure 230 -> 240: {small:.2f} (1/8 per pass); 230 -> 300: {large:.0f} at once; speed 800 -> 900: {sp:.0f} (1/4 per pass)')
    rows = []
    for ms, off in ((0, 390.), (0, 410.), (3000, 110.), (3000, 160.), (5000, 39.), (5000, 45.)):
        e = setup(800. + off)
        e.write(A(0x89E8), 2, ms // 8)
        step(e, (0x51C6A,))
        rows.append((ms, off, e.read(A(0x89E8), 2) > ms // 8))
    report('D1', [r[2] for r in rows] == [True, False, True, False, True, False], '; '.join(f'{ms / 1000:.0f} s, {off:.0f} rpm off: {"counts" if r else "back to 0"}' for ms, off, r in rows))
    res = {}
    for name, rpm, ch in (('100 under, falling', 700., -20.), ('on target', 800., 0.), ('300 over, falling fast', 1100., -50.), ('300 over, steady', 1100., 0.)):
        e = setup(rpm, change=ch)
        step(e)
        res[name] = [rf(e, a) for a in (0x89CC, 0x89D0, 0x89F8)]
    good = all(abs(v[0] + v[1] - v[2]) < .001 for v in res.values()) and res['100 under, falling'][2] > .05 and res['300 over, falling fast'][2] > .3
    report('E1', good, '; '.join(f'{k}: {v[0]:+.2f} {v[1]:+.2f} = {v[2]:+.2f}' for k, v in res.items()))
    off = []
    for on, mode in ((0, 8), (1, 4)):
        e = setup(700., change=-20., on=on, mode=mode)
        step(e, (0x51BCE, 0x51D70, 0x51E34))
        off.append([rf(e, a) for a in (0x89B0, 0x89B8, 0x89CC, 0x89D0)] == [0.] * 4)
    report('F1', all(off), 'no output changes with feedback off or in another mode')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
