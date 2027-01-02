#!/usr/bin/env python3
"""Plan row 1710: does byte 0xFFFFAD44 show a stored code in a log?  The ECU's own report, key-on and lamp routines (class Car of emu_code_storing.py), 20.19e.

  B1  one failed test, then one lamp pass: [AD44] for every enabled code, and after a second drive with a failure      B2  the codes that change the engine at once (items 138 and 300): which of them leave [AD44] at 0 on the first drive
  B3  the test passes again in the same drive: [AD44] stays      B4  [AF70], lamp and number of codes, moves only when a scan tool asks (0x0A6FD2)
  B5  the 33 bytes that carry a code's effect to fuel, timing, boost and cams (0x028210): which are 1 after the first failure, and which only once [AD44] is 1
"""
import os, sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); sys.path[:0] = ['scripts/trace', 'scripts']
import emu_code_storing as S
from emu_torque_self_tests import A, call
ROM = open('rom/AE5L600L 20g rev 20.19e.bin', 'rb').read(); OK = []
ACT = {'wastegate duty 0': ('P0244', 'P0245', 'P0246', 'P0107', 'P0108', 'P0068', 'P2257'), 'timing -5 and no knock advance': ('P0327', 'P0328'), 'duty 0 and timing -5 while a valve reads shut': ('P2006', 'P2007', 'P2009', 'P2010', 'P2011', 'P2012'), 'cams parked': ('P0011', 'P0021', 'P0010', 'P0020', 'P0340', 'P0345', 'P0365', 'P0390'),
       'set value in place of a sensor': ('P0117', 'P0118', 'P0112', 'P0113', 'P0102', 'P0103', 'P0500', 'P0101'), 'throttle limp mode': ('P2101', 'P2102', 'P2103', 'P0638', 'P2138', 'P2109')}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


def ad(c): call(c.e, 0x9DEAC); return c.e.read(A(0xAD44), 1)


def run(code):
    c = S.Car(ROM); c.start(); z = ad(c); c.test(code, 1); a = ad(c); c.test(code, 0); g = ad(c); c.end(); c.start(); k = ad(c); c.test(code, 1); b = ad(c); return z, a, g, k, b


def effect(code):
    c = S.Car(ROM); e = c.e; e.write(A(0x36F4), 2, 0x00FF); o = []; c.start()
    for d in (0, 1):
        if d: c.end(); c.start()
        c.test(code, 1); l = ad(c); call(e, 0x28210); o.append((l, tuple(x for x in range(0x9704, 0x9725) if e.read(A(x), 1))))
    return o


def scan():
    c = S.Car(ROM); c.start(); c.test('P0108', 1); ad(c); x = c.e.read(A(0xAF70), 1); call(c.e, 0xA6FD2); return x, c.e.read(A(0xAF70), 1)


if __name__ == '__main__':
    from multiprocessing import Pool
    en = {x: i for x, i in S.IDX.items() if ROM[0x9A770 + i] == 1}
    with Pool(6) as p: R = dict(zip(en, p.map(run, en, 6))); af = p.apply(scan); E = dict(zip(en, p.map(effect, en, 6)))
    first = [x for x in R if R[x][1]]; second = [x for x in R if not R[x][1] and R[x][4]]; never = [x for x in R if not R[x][4]]
    say('B1', len(first) > 80 and not any(r[0] for r in R.values()), f'{len(R)} enabled codes: [AD44] = 1 right after the first failure for {len(first)}, only in the second failing drive for {len(second)}, never with one plain report a drive: {never}')
    q = {k: {x: 'off' if x not in en else 'at once' if R[x][1] else '2nd drive' for x in v} for k, v in ACT.items()}; say('B2', all(R[x][1] for x in ('P0108', 'P0245', 'P0327')), 'codes that change the engine:'); [print('     ', k, v) for k, v in q.items()]
    say('B3', all(R[x][2] and R[x][3] for x in first), 'after a passed test in the same drive, and at the next key-on, [AD44] is still 1 for all of the first group')
    say('B4', af[0] == 0 and af[1] == 0x81, f'[AF70] before and after a scan tool asks: {af[0]:02X}, {af[1]:02X}'); early = {x: E[x][0][1] for x in E if E[x][0][1] and not E[x][0][0]}; late = [x for x in E if not E[x][0][1] and E[x][1][1]]
    say('B5', E['P0108'][0][1] == (0x9707,), f'an effect byte is 1 after the first failure with the lamp off: {({x: [f"{b:04X}" for b in v] for x, v in early.items()})}; only from the second failing drive on: {late}')
    print('second-drive codes:', *second); print('ALL PASS' if all(OK) else 'FAILED'); sys.exit(not all(OK))
