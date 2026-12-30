#!/usr/bin/env python3
"""Emulation checks for the kept throttle rest positions and kept coolant values (item 338)."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
F = lambda e, a, v: e.write(A(a), 4, T.f2b(float(v)))
G = lambda e, a: round(T.b2f(e.read(A(a), 4)), 3)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def machine():
    e = T.machine(C)
    for a in (0x317C, 0x3190): e.stub(a, r0=0)
    return e


def call(e, f, **k):
    e.steps = 0; e.call(f, **k)


rec = lambda e, a, v: call(e, 0xBDBCC, regs={4: A(a)}, fregs={4: float(v)})


def pair(e, a, v):
    call(e, 0xBE9A0, regs={4: v}); e.write(A(a), 2, e.R[0] & 0xFFFF)


def keyoff(pos, spring_fault=0, key_back=None):
    """0x01EDD4 every 8 ms after key-off; [627A] is the pass counter since then"""
    e = machine(); call(e, 0x1EC58); F(e, 0x622C, 22); done = None
    for a, v in ((0x2EB8, spring_fault), (0xA5DF, 1), (0xA44B, 1), (0x62D1, 0), (0x62D0, 0), (0x8CA0, 0), (0x65A9, 0)): e.write(A(a), 1, v)
    for i in range(600):
        e.write(A(0x627A), 2, i); F(e, 0x6228, pos(i) if callable(pos) else pos)
        if key_back is not None and i == key_back: e.write(A(0x65A9), 1, 1)
        call(e, 0x1EDD4)
        if done is None and e.read(A(0x2178), 1): done = i
    return done, e.read(A(0x2176), 1), G(e, 0x2158)


def zero(rest_on, rest_off, learned=1, both=1):
    e = machine(); call(e, 0x1D1FC); rec(e, 0x20EC, 0)
    if learned: rec(e, 0x211C, 10.0); rec(e, 0x2124, 10.0); pair(e, 0x212C, 1); pair(e, 0x2130, 1)
    rec(e, 0x2150, rest_on); rec(e, 0x2158, rest_off)
    for a in (0x2174, 0x2176): pair(e, a, both)
    for a, v in ((0xA36E, 1), (0x366E, 1), (0x62A8, 1), (0x62A9, 0)): e.write(A(a), 1, v)
    call(e, 0x1DC9E); return G(e, 0x20F4)


def temps(start_kind=0):
    e = machine(); e.write(A(0x726D), 1, 0); e.write(A(0x8E98), 1, 0); e.write(A(0x72A1), 1, start_kind); out = []
    e.write(A(0x61E0), 1, 0); F(e, 0x4144, 15); call(e, 0x1F896); out.append([G(e, a) for a in (0x217C, 0x2184, 0x218C, 0x2194)])
    e.write(A(0x6363), 1, 1); F(e, 0x6350, 90)
    for stopped in (0, 0, 1): e.write(A(0x65F6), 1, stopped); call(e, 0x1F7E0)
    out.append([G(e, a) for a in (0x217C, 0x2184, 0x218C, 0x2194)])
    F(e, 0x6350, 60); call(e, 0x1F7E0); out.append([G(e, a) for a in (0x217C, 0x2184, 0x218C, 0x2194)])
    return out


def main():
    fs = [(0x1DC14, 0x1DE14), (0x1E0CC, 0x1E208), (0x1E74A, 0x1E816), (0x1EC20, 0x1F314), (0x1F396, 0x1F478), (0x1F7E0, 0x1F91C), (0xC308A, 0xC30A0), (0xC3300, 0xC3320), (0xC3388, 0xC339C)]
    report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in fs), 'code and constants are the same in every bin compared')
    k = keyoff(21.8); report('K1', k[1] == 1 and abs(k[2] - 21.8) < .01, f'key-off, plate at rest at 21.8: stored at pass {k[0]} ({k[0] * 8 / 1000:.2f} s), valid {k[1]}, value {k[2]}')
    k = [keyoff(21.8, spring_fault=1), keyoff(12.), keyoff(21.8, key_back=300)]
    report('K2', all(x[1] == 0 and x[2] == 22 for x in k), f'not stored: spring test failed {k[0]}, plate away from its rest {k[1]}, key back on {k[2]}')
    z = {(a, b): zero(a, b) for a, b in ((22, 22), (22.2, 22), (21.7, 22), (23, 22), (20, 22))}
    report('Z1', z == {(22, 22): 10., (22.2, 22): 10.2, (21.7, 22): 9.7, (23, 22): 10.5, (20, 22): 9.5}, f'closed position used after start, learned 10.0, for (rest at key-on, rest at key-off): {z}')
    n = zero(22.2, 22, learned=0), zero(22.2, 22, both=0)
    report('Z2', n[0] == 10.384 and n[1] == 10.384, f'nothing learned: {n[0]}; learned but no valid key-off rest: value left as it was {n[1]}')
    t = temps(); report('T1', t == [[15, -40, -40, -40], [15, 90, 90, 90], [15, 90, 90, 90]], f'coolant kept [217C] [2184] [218C] [2194]: after a battery disconnect, at engine stop with 90 C, later at 60 C: {t}')
    t3 = temps(3); report('T2', t3[1][3] == -40, 'start kind 3: the fourth value is not written at engine stop')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
