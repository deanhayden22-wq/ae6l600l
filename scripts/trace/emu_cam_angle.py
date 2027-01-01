#!/usr/bin/env python3
"""Emulation checks for the cam angle measurement 0x00D940, the pulse count check and the rev counter output start (item 334)."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
STEP = (0, 12), (6, 18), (2, 14), (8, 20)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def go(e, f, **r):
    e.steps = 0; e.call(f, regs={int(k[1:]): v for k, v in r.items()})


def mk(rom=C):
    e = T.machine(rom)
    for a in range(0x4400, 0x4524, 4): e.write(A(a), 4, 0)
    for s in (0xBE81C, 0xBE82C, 0xFDB4, 0xE6E4): e.stub(s, r0=0)
    go(e, 0x58800); go(e, 0xD8D0); return e


def angle(ch, rpm, deg, step=None, e=None, seen=1):
    """Edge `deg` crank degrees before the measuring step."""
    e = e or mk(); half = int(30 / rpm * 4e6); now = 0x4000000
    e.write(A(0x4150), 4, T.f2b(float(rpm))); e.write(A(0x4158), 4, half); e.write(A(0x416C), 4, now)
    e.write(A(0x4504 + 2 * ch), 2, ((now - int(half * deg / 180)) >> 4) & 0xFFFF); e.write(A(0x450C + ch), 1, seen)
    go(e, 0xD940, r4=STEP[ch][0] if step is None else step)
    return T.b2f(e.read(A(0x44D4 + 4 * ch), 4)), T.b2f(e.read(A(0x44C4 + 4 * ch), 4)), e


def count(n, laps=6):
    e = mk(); out = []
    for lap in range(laps):
        for s in range(24):
            if s % 6 == 1:
                e.write(A(0x4518), 1, n if lap or s > 6 else n)
            go(e, 0xD940, r4=s); out.append(e.read(A(0x44E4), 1))
    return out[-1]


def main():
    same = all(b[0xD140:0xDC58] == C[0xD140:0xDC58] and b[0x11B74:0x11B98] == C[0x11B74:0x11B98] and b[0xD8A28:0xD8A38] == C[0xD8A28:0xD8A38] and b[0xD8A4F:0xD8A5E] == C[0xD8A4F:0xD8A5E] and b[0xC0108:0xC0118] == C[0xC0108:0xC0118]
               and all(b[p - 0:p + 64] == C[p:p + 64] for p in (0xAF498, 0xAF4A4, 0xAF4D8, 0xAF4E4)) for b in BINS.values())
    report('I1', same, 'code, step lists, count limits and records are the same in every bin compared')
    e = mk(); q = [[e.read(A(0x8DC0 + 2 * c + i), 1) for i in (0, 1)] for c in range(4)]
    report('S1', q == [list(x) for x in STEP], f'crank steps (30 degrees each) at which cam 0..3 is measured: {q}')
    r = {(ch, rpm): tuple(round(x, 2) for x in angle(ch, rpm, 60.)[:2]) for ch in range(4) for rpm in (800, 3000, 6000)}
    report('A1', all(abs(v[1] - (60. if c < 2 else 120.)) < .05 for (c, _), v in r.items()), f'edge 60 degrees before the step: (corrected, raw) by (cam, rpm): {r}')
    d = {rpm: round(angle(0, rpm, 60.)[0] - angle(0, rpm, 60.)[1], 3) for rpm in (400, 800, 2000, 4000, 6000, 7000)}
    us = (d[6000] - d[2000]) / (6 * 4000) * 1e6
    report('D1', abs(us - 100) < 1 and d[7000] == d[6000], f'speed correction cam 0, degrees: {d}; slope = {us:.0f} us of delay')
    a = angle(0, 100, 60.)[0]; b = angle(0, 3000, 60., seen=0)[0]; c = angle(0, 3000, 200.)
    report('Z1', a == b == 0 and c[1] == 0, f'below about 115 rpm: {a}; no edge seen: {b}; edge older than half a turn: raw {c[1]}, shown {c[0]:.2f}')
    x = angle(0, 3000, 60.); y = angle(0, 3000, 90., step=3, e=x[2])
    report('H1', y[0] == x[0], 'at the other steps the last angle is kept')
    lo = max(rpm for rpm in range(100, 130) if angle(0, rpm, 60.)[0] == 0)
    report('L1', 110 <= lo <= 118, f'highest speed with no cam angle: {lo} rpm')
    e = mk(); exp = e.read(A(0x8DCC), 1); k = {n: count(n) for n in range(exp - 2, exp + 3)}
    report('C1', k == {exp - 2: 1, exp - 1: 1, exp: 0, exp + 1: 2, exp + 2: 2}, f'pulses per two crank turns, expected {exp}: result by count {k}')
    e = mk(); seq = []
    for s in range(72):
        e.write(A(0x4518), 1, exp); go(e, 0xD940, r4=s % 24); seq.append(e.read(A(0x44E4), 1))
    i = seq.index(0); report('C2', set(seq[:i]) == {3} and set(seq[i:]) == {0}, f'after start the result stays 3 = not known for {i} steps of 30 degrees, then 0 = right count')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
