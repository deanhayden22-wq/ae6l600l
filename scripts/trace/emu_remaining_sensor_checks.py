#!/usr/bin/env python3
"""Corrections item 305: the second P0101 check, P0030, the network codes and the gate of the tank pressure jump code.

  I1  same code and limits in stock, 20.19c and 20.19e
  A1  0x06BBEC: which of the two MAF checks runs for each value of the mode byte class (0x0582AC)
  A2  0x06BE98: voltage limits and number of 64 ms calls, loaded and idle
  B1  0x06B4C4 (512 ms): P0030 by sensor resistance, time to the code
  B2  what holds P0030 back
  C1  0x06D20C (64 ms): one receive flag, one code; how many calls
  C2  what holds the network codes back
  D1  0x06F5C2 (64 ms): how long the tank pressure must be steady before the jump test may run
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
CODE = lambda i: '%s%04X' % ('PCBU'[C[0x9A834 + 20 * i + 4] >> 6], (C[0x9A834 + 20 * i + 4] & 0x3F) << 8 | C[0x9A834 + 20 * i + 5])


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fw(e, a, v):
    e.write(A(a), 4, struct.unpack('>I', struct.pack('>f', v))[0])


def machine(clear=()):
    e = mk(C)
    e.log = []
    e.stub(0x9ED90, fn=lambda m: e.log.append(('set', CODE(m.R[4] & 255))))
    e.stub(0x9EDEC, fn=lambda m: e.log.append(('clear', CODE(m.R[4] & 255))))
    e.stub(0x582D2, r0=1)
    e.stub(0x584C8, r0=1)
    e.stub(0x584BE, r0=1)
    e.stub(0x582E0, r0=0)
    for lo, hi in clear:
        for a in range(lo, hi):
            e.write(A(a), 1, 0)
    return e


def maf(volts, rpm, plate, press):
    e = machine(((0x9554, 0x9570),))
    e.write(A(0x9554), 1, 1)
    e.write(A(0x4042), 2, int(volts * 65536 / 5))
    for a, v in ((0x6624, rpm), (0x62DC, plate), (0x620C, press)):
        fw(e, a, v)
    for n in range(1, 101):
        call(e, 0x6BE98)
        if e.read(A(0x9555), 1) or e.read(A(0x9557), 1):
            return n
    return None


def edge(f, lo, hi):
    while hi - lo > 1e-3:
        m = (lo + hi) / 2
        lo, hi = (m, hi) if f(m) else (lo, m)
    return round(hi, 2)


def heater(ohm, n=130, cut=lambda i: 0, usable=1, b=1):
    e = machine(((0x9530, 0x9580), (0x2470, 0x2480)))
    e.stub(0x582AC, r0=0)
    c = [0]
    e.stub(0x3AB20, fn=lambda m: m.R.__setitem__(0, c[0]))
    e.write(A(0x5C44), 1, usable)
    e.write(A(0x5C4B), 1, b)
    fw(e, 0x40C8, ohm)
    for i in range(1, n + 1):
        c[0] = cut(i)
        call(e, 0x6B4C4)
        if e.log:
            return i, e.log[0]
    return None


FLAGS = (0x5E40, 0x5F58, 0x5F5A, 0x5EAE, 0x5EB0, 0x5EBC, 0x5EBE)


def net(flag, n=30, volt=13., **over):
    e = machine(((0x95D8, 0x95F0),))
    for a in FLAGS + (0x5DBC, 0x65AE, 0x65F6):
        e.write(A(a), 1, over.get(f'x{a:X}', 0))
    if flag:
        e.write(A(flag), 1, 1)
    fw(e, 0x4130, volt)
    out = {}
    for i in range(1, n + 1):
        e.log.clear()
        call(e, 0x6D20C)
        for k in e.log:
            out.setdefault(k, i)
    return out


def tank(step_at=None, n=900, step=6.0):
    e = machine(((0x96B0, 0x96F0), (0xAD50, 0xADB0)))
    for a in (0x24F6, 0x7E58, 0x7E60):
        e.write(A(a), 1, 0)
    e.write(A(0x67EC), 2, 5000)
    fw(e, 0x7E68, 0.)
    call(e, 0x6F504)
    e.write(A(0x96EC), 2, 0)
    got = []
    for i in range(1, n + 1):
        if i == step_at:
            fw(e, 0x7E68, step)
        call(e, 0x6F5B4)
        got.append(e.read(A(0x96B9), 1))
    return got


def main():
    spans = ((0x6BBEC, 0x6BC1A), (0x6BDFE, 0x6BE2E), (0x6BE98, 0x6BFF4), (0xC49B4, 0xC49BC), (0xC548C, 0xC54A8), (0x6B4C4, 0x6B716), (0xC479A, 0xC479E),
             (0xC52AC, 0xC52B0), (0x6D20C, 0x6D5B0), (0xC4856, 0xC4858), (0xC4DF8, 0xC4DFC), (0x6F5C2, 0x6F6B4), (0xC4AFC, 0xC4B02), (0xC577C, 0xC5780))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same code and limits in the three bins')
    runs = []
    for v in (0, 1, 2, 3):
        e = machine()
        hit = []
        e.stub(0x582AC, r0=v)
        for f in (0x6BC1A, 0x6BC5C, 0x6BDFE, 0x6BE98, 0x6BF6E):
            e.stub(f, fn=lambda m, f=f: hit.append(f))
        call(e, 0x6BBEC)
        runs.append([f'{f:06X}' for f in hit if f in (0x6BC5C, 0x6BE98)])
    report('A1', runs == [['06BC5C'], ['06BC5C'], ['06BE98'], []], f'check run for class 0, 1, 2, 3: {runs}')
    lo = edge(lambda v: maf(v, 3000, 30, 700) is not None, 0.5, 4)
    hi = edge(lambda v: maf(v, 800, 1, 250) is None, 0.5, 4)
    n = maf(1, 3000, 30, 700), maf(3, 800, 1, 250)
    report('A2', lo == 1.5 and hi == 2.5 and n[0] == n[1], f'loaded: fault under {lo} V; idle: fault at {hi} V and more; after {n} calls = {n[0] * .064:.1f} s')
    h = {r: heater(r) for r in (30, 50, 51, 80)}
    report('B1', h[50][1] == ('clear', 'P0030') and h[51][1] == ('set', 'P0030'), 'sensor resistance: ' + ', '.join(f'{r} ohm: {x[1][0]} {x[1][1]} at {x[0] * .512:.0f} s' for r, x in h.items()))
    w = {'fuel cut every 15 s': heater(80, cut=lambda i: i % 30 == 0), '[5C44] = 0': heater(80, usable=0), '[5C4B] = 0': heater(80, b=0)}
    report('B2', not any(w.values()), 'no code with: ' + ', '.join(w))
    c = {f'[{f:04X}]': [(k[1], i) for k, i in net(f).items() if k[0] == 'set'] for f in FLAGS}
    report('C1', all(len(v) == 1 and v[0][1] == 1 for v in c.values()), 'flag -> code: ' + ', '.join(f'{k} {v[0][0]}' for k, v in c.items()) + '; set on the first call')
    first = {k: i for k, i in net(0).items()}
    q = {'10.5 V': net(0x5F58, volt=10.5), 'starter on': net(0x5F58, x65AE=1), 'engine stopped': net(0x5F58, x65F6=1), 'bus fault': net(0x5F58, x5E40=1)}
    held = {k: [z for z in v if z[0] == 'set' and z[1] != 'U0073'] for k, v in q.items()}
    report('C2', not any(held.values()), f'U0122 held back by: {", ".join(held)}; cleared after {min(first.values())} good calls = {min(first.values()) * .064:.1f} s')
    g = tank()
    a = g.index(1) + 1 if 1 in g else None
    g2 = tank(step_at=400)
    b = [i + 1 for i in range(399, 900) if not g2[i]]
    report('D1', a and b and g2[-1] == 1, f'steady tank: test allowed from call {a} = {a * .064:.0f} s; a 6 mmHg step at call 400 stops it for {len(b)} calls = {len(b) * .064:.0f} s')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
