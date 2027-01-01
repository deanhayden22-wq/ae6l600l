#!/usr/bin/env python3
"""Emulation checks for the cruise control set speed (item 333): the button chain 0x01A0E0 run every 8 ms with button presses."""
import os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C
import emu_cruise_off_reasons as R
F, B = R.F, R.B


class Car:
    def __init__(s, v=100., unit=0):
        e = s.e = R.mk(); s.v = v; B(e, 0x5F00, unit); B(e, 0x65C5, 1); B(e, 0x65B1, 1); B(e, 0x5F96, 1); F(e, 0x6898, 760.)
        for a in (0x20CC, 0x20C4):
            e.call(0xBDBCC, regs={4: A(a)}, fregs={4: 0.})
        s.run(60)

    def run(s, n, set_=0, res=0, dv=0.):
        e = s.e
        for _ in range(n):
            s.v += dv; F(e, 0x5FFC, s.v); B(e, 0x5FCB, set_); B(e, 0x5FCC, res); B(e, 0x5FC2, set_); B(e, 0x5FC3, res)
            e.steps = 0; e.call(0x1A0E0); e.steps = 0; e.call(0x1B828)
        return s

    g = lambda s, a: round(T.b2f(s.e.read(A(a), 4)), 2)
    on = property(lambda s: s.e.read(A(0x6155), 1))
    state = property(lambda s: (s.on, s.g(0x20CC), s.g(0x61B0)))


def lamp(_):
    out = []
    for main, refused in ((0, 0), (1, 0), (0, 1)):
        e = R.mk(); B(e, 0x65A9, 1); B(e, 0x5FD2, 0); B(e, 0x5FCA, main); B(e, 0x5FC7, refused); B(e, 0x6155, 0); seq = []
        e.stub(0x2F8EA, r0=0)
        for i in range(500):
            e.steps = 0; e.call(0x1BAB0); seq.append(e.read(A(0x61B9), 1))
        out.append((sum(seq), sum(1 for x, y in zip(seq, seq[1:]) if x != y)))
    return out


def case(k):
    if k == 'lamp':
        return lamp(k)
    if k == 'min':
        out = {}
        for v in (30., 36., 38., 143., 150.):
            c = Car(v); c.run(20, set_=1).run(20); out[v] = c.on
        return out
    unit = k.endswith('unit'); c = Car(101. if unit else 100., int(unit)); c.run(10, set_=1).run(100); r = [c.state]
    if k.startswith('down'):
        c.run(15, set_=1).run(100)
    elif k.startswith('up'):
        c.run(15, res=1).run(100)
    elif k == 'up x3':
        pass
    elif k == 'hold up':
        c.run(250, res=1, dv=.02); r.append((round(c.v, 1), *c.state)); c.run(300)
    elif k == 'hold down':
        c.run(250, set_=1, dv=-.02); r.append((round(c.v, 1), *c.state)); c.run(300)
    elif k == 'resume':
        B(c.e, 0x5FCD, 1); c.run(5); B(c.e, 0x5FCD, 0); c.run(50); r.append(c.state); c.v = 80.; c.run(10, res=1); c.run(50); r.append(c.state); c.run(125); r.append(c.state); c.run(1500)
    elif k == 'far':
        c.v = 90.; c.run(5); c.run(15, res=1).run(100)
    r.append(c.state)
    return r


KEYS = ('min', 'down', 'up', 'down unit', 'up unit', 'hold up', 'hold down', 'resume', 'far', 'lamp')


def main():
    ok = True

    def report(k, good, text):
        nonlocal ok
        ok &= bool(good)
        print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')
    with ProcessPoolExecutor(6) as p:
        g = dict(zip(KEYS, p.map(case, KEYS)))
    same = all(b[0x1A0E0:0x1BBF0] == C[0x1A0E0:0x1BBF0] and b[0xC21A0:0xC2A00] == C[0xC21A0:0xC2A00] and b[0xAAAC0:0xAADF0] == C[0xAAAC0:0xAADF0] for b in BINS.values())
    report('I1', same, 'button chain, lamp code, constants and tables are the same in every bin compared')
    report('S1', g['min'] == {30.: 0, 36.: 0, 38.: 1, 143.: 1, 150.: 0}, f'cruise takes a set at these speeds (km/h: 1 = yes): {g["min"]}')
    report('B1', g['down'][-1][1] == 98.4 and g['up'][-1][1] == 101.6, 'one tap of 0.12 s: 1.6 km/h down or up')
    report('B2', g['down unit'][-1][1] == 100. and g['up unit'][-1][1] == 105., 'with the cruise unit byte [5F00] = 1 a tap goes to the next multiple of 5: 101 -> 100 or 105')
    report('H1', g['hold up'][1][3] > g['hold up'][1][0] + 5 and g['hold up'][2][1:] == (105., 105.), f'button held 2 s while the car speeds up: {g["hold up"]}')
    report('H2', g['hold down'][1][3] < 60 and g['hold down'][2][1:] == (95., 95.), f'the other button held 2 s while the car slows: {g["hold down"]}')
    report('R1', g['resume'][1][:2] == (0, 100.) and g['resume'][2][0] == 1 and 90 < g['resume'][2][2] < 92 and 2 < g['resume'][3][2] - g['resume'][2][2] < 3, f'brake, then resume at 80 km/h: (on, set speed, working target): {g["resume"][:4]}')
    report('F1', g['far'][0] == g['far'][1], 'a tap with the car 10 km/h away from the set speed does nothing')
    report('L1', g['lamp'][0] == (0, 0) and g['lamp'][1] == (500, 0) and g['lamp'][2][1] in (3, 4), f'main lamp over 4 s, (passes on, changes) for off / on / refused: {g["lamp"]}')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
