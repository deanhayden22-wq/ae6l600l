#!/usr/bin/env python3
"""Row 158: P0128 (thermostat), P0125 (too slow to 20 C), P0111 (intake air reading stuck)."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from concurrent.futures import ProcessPoolExecutor
F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))
IDX = {'P0128': 54, 'P0125': 12, 'P0111': 47}
def car(rom, code):
    e = mk(rom); got = []
    e.stub(0x9ED90, r0=0, fn=lambda m: got.append('SET')); e.stub(0x9EDEC, r0=0, fn=lambda m: got.append('ok'))
    for f, v in ((0x582D2, 1), (0x584C8, 1), (0x582AC, 0), (0x22F92, 0), (0x3AB20, 0), (0x2F8EA, 0)): e.stub(f, r0=v)
    for a in range(0xADAC, 0xADD0): e.write(A(a), 1, 0xFF)
    return e, got
def thermostat(rom, start, plateau, rate=.12, rpm=2400., load=.5, speed=70., limit=2400):
    """drive from `start` C; coolant rises `rate` C/s up to `plateau`. Returns result, seconds, coolant, model."""
    e, got = car(rom, 'P0128'); cool = start
    for a, v in ((0x6354, start), (0x682C, 20.), (0x2234, 20.), (0x8EAC, 1e6), (0x21A4, 85.), (0x4144, start), (0x6624, 0.), (0x65FC, 0.), (0x63F8, 0.)): F(e, a, v)
    e.write(A(0xA59C), 1, 1)
    for a in range(0xA89C, 0xAB64): e.write(A(a), 1, 0)
    e.call(0x8E408); e.write(A(0x65C2), 1, 1); e.write(A(0x6254), 1, 0); F(e, 0x30A0, min(start, 20.))
    e.call(0x8E4F4); e.call(0x8E4F4); e.call(0x8E4F4)
    e.write(A(0x65C2), 1, 0); F(e, 0x6624, rpm); F(e, 0x65FC, speed); F(e, 0x63F8, load); n = 0
    while n * .064 < limit and not got:
        n += 1; cool = min(plateau, cool + rate * .064); F(e, 0x4144, cool)
        e.write(A(0x67EC), 2, min(n * 8, 65535)); e.write(A(0x67EE), 2, min(int(n / 16), 65535)); e.call(0x8E4F4, max_steps=10**9)
    return (got or ['none'])[0], round(n * .064), round(cool, 1), round(G(e, 0xA8AC), 1)
def slow_warm(rom, start, coolant, speed, limit=1200):
    """P0125: coolant stays at `coolant`; seconds until judged."""
    e, got = car(rom, 'P0125'); n = 0
    for a in range(0xABB0, 0xABC4): e.write(A(a), 1, 0)
    F(e, 0xABB0, start); F(e, 0x635C, start); F(e, 0x4144, coolant); F(e, 0x65FC, speed); e.write(A(0x6254), 1, 0)
    while n * .064 < limit and not got: n += 1; e.call(0x8FA3A, max_steps=10**9)
    return (got or ['none'])[0], round(n * .064)
def air_stuck(rom, swing):
    """P0111: intake air reading moves by `swing` C while every other condition is met."""
    e, got = car(rom, 'P0111'); e.write(A(0xA864), 2, 0x0001); F(e, 0xA85C, 25.); F(e, 0xA858, 25. + swing); e.call(0x8D6BE); return (got or ['none'])[0]
def job(a):
    f = {'t': thermostat, 'w': slow_warm}[a[0]]
    return f(BINS[a[1]], *a[2:])
OK = []
def report(n, ok, t): OK.append(ok); print(n, ' PASS ' if ok else ' FAIL ', t)
if __name__ == '__main__':
    J = [('t', '20.19c', 20., p, .3) for p in (70., 73., 76.)] + [('t', '20.19c', 20., 88., r) for r in (.14, .18)] + [('t', '20.19c', 20., 88., r, 1800., .3, 50.) for r in (.05, .08)] + [('t', 'stock', 20., 73., .3), ('t', '20.19e', 20., 76., .3)] + [('w', '20.19c', -10., 10., 0.), ('w', '20.19c', -10., 10., 60.), ('w', '20.19c', -10., 25., 60.)]
    with ProcessPoolExecutor(6) as ex: r = list(ex.map(job, J))
    for j, x in zip(J, r): print(j, x)
    report('W1', [x[0] for x in r[:3]] == ['SET', 'SET', 'ok'], 'steady coolant 70 or 73 C: P0128 fails; 76 C passes')
    report('W2', [x[0] for x in r[3:5]] == ['SET', 'ok'], 'cruise 2400 rpm, load 0.5: warming 0.14 C/s fails, 0.18 C/s passes')
    report('W3', [x[0] for x in r[5:7]] == ['SET', 'ok'], 'light cruise 1800 rpm, load 0.3: 0.05 C/s fails, 0.08 C/s passes')
    report('W4', r[7] == r[1] and r[8] == r[2], 'same in stock and 20.19e')
    report('W5', [x[0] for x in r[9:]] == ['SET', 'SET', 'ok'] and r[9][1] > r[10][1], f'P0125: coolant still under 20 C fails after {r[9][1]} s standing, {r[10][1]} s driving')
    report('W6', (air_stuck(C, .01), air_stuck(C, .5)) == ('SET', 'ok'), 'P0111: intake air reading that never moves by 0.02 C fails')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK))
