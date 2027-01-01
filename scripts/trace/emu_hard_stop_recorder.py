#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/hard_stop_recorder_trace.txt -- the kept record of the last hard stop [2278]..[2330]
(Batch 13 row 55, corrections item 250).

    python3 scripts/trace/emu_hard_stop_recorder.py          (under half a minute)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x025F76 (8 ms) + 0x025FEC (256 ms): byte [2330] is set by one wheel falling 10 km/h or more in 256 ms to under 20 km/h
  A2  it is cleared at 40 km/h
  B1  0x025D4A (512 ms): the record is 15 samples, 10 of them up to the trigger's detection and 4 after, with rpm, pedal, brake, plate, speed, gear
  B2  no record when the wheel-speed message is not valid or a network fault is stored
  B3  a second event overwrites the first
  C1  0x025CB4: 0 for a good record, 1 with one byte damaged
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
W = (0x5FA8, 0x5FA4, 0x5FB0, 0x5FAC)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for a in range(0x6928, 0x69A8, 4): s.e.write(A(a), 4, 0)
        s.b(0x5F95, 1); s.b(0x971C, 0); s.b(0x5FCE, 0); s.b(0x6810, 3); s.w(0x3140, 1234)
        s.call(0x25C2C); s.t = 0; s.ever = 0
        for a in W: s.f(a, 0.0)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def call(s, x): s.e.steps = 0; s.e.call(x); return s.e.R[0]

    def run(s, sec, prof):
        """prof(t) -> (wheel speeds, vehicle speed, rpm, pedal, plate, brake)"""
        for _ in range(int(sec / .008)):
            w, v, r, p, th, br = prof(s.t * .008)
            for a, x in zip(W, w): s.f(a, x)
            s.f(0x65FC, v); s.f(0x6624, r); s.f(0x64D8, p); s.f(0x62DC, th); s.b(0x5FCE, br)
            s.call(0x25F76)
            if s.t % 32 == 0: s.call(0x25FEC); s.ever |= s.g(0x2330)
            if s.t % 64 == 0: s.call(0x25D4A)
            s.t += 1
        return s

    def rec(s):
        return [[s.g(b + 2 * i) for i in range(15)] for b in (0x227C, 0x229A, 0x22B8, 0x22D6, 0x22F4, 0x2312)]


def drop(rate, end, hold=0.0, start=60.0, t0=8.0, wheels=(0, 1, 2, 3)):
    def p(t):
        v = start if t < t0 else max(end, start - rate * (t - t0))
        w = [v if i in wheels else start for i in range(4)]
        return w, min(w) if len(wheels) == 4 else start, 1000 + 50 * v, 40.0 if t < t0 - 1 else 0.0, 20.0 if t < t0 - 1 else 2.0, 0 if t < t0 - 1 else 1
    return p


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x25C2C, 0x25E94), (0x25EC8, 0x26104), (0xC34B0, 0xC34C8))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    o = {}
    for name, p in (('all wheels -36 km/h per s', drop(36, 0)), ('all wheels -48 km/h per s', drop(48, 0)), ('one wheel locks', drop(400, 0, wheels=(2,))), ('one wheel locks at 30 km/h', drop(400, 0, wheels=(2,), start=30.0)), ('drop to 25 only', drop(400, 25))):
        m = M().run(14, p); o[name] = (m.ever, m.g(0x2330))
    report('A1', list(o.values()) == [(0, 0), (1, 1), (1, 0), (1, 1), (0, 0)], f'[2330] (ever 1, at the end): {o}')
    m = M().run(12, drop(400, 0)); a = m.g(0x2330); m.t = 0; m.run(1, lambda t: ([45.0] * 4, 39.0, 1500, 10., 5., 0)); b = m.g(0x2330); m.run(1, lambda t: ([45.0] * 4, 41.0, 1500, 10., 5., 0))
    report('A2', (a, b, m.g(0x2330)) == (1, 1, 0), f'after the stop {a}, at 39 km/h {b}, at 41 km/h {m.g(0x2330)}')
    m = M().run(14, drop(48, 0)); q = m.rec(); names = ('rpm/27.34', 'pedal', 'brake', 'plate', 'km/h', 'gear')
    print('      newest first:'); [print(f'      {n:9s} {x}') for n, x in zip(names, q)]
    report('B1', q[4][-1] == 60 and q[4][0] == 0 and q[2][0] == 1 and q[2][-1] == 0 and m.e.read(A(0x2278), 2) == 1234, f'speed {q[4][-1]} -> {q[4][0]}; word [2278] = {m.e.read(A(0x2278), 2)} = [3140]')
    z = []
    for k in (0, 1):
        m = M(); m.b(0x5F95, k); m.b(0x971C, k); m.run(14, drop(48, 0)); z.append(sum(map(sum, m.rec())))
    report('B2', z == [0, 0], f'sum of the record with (message invalid, network fault): {z}')
    m = M().run(14, drop(48, 0)); r1 = m.rec(); m.t = 0; m.run(14, drop(48, 0, start=100.0)); r2 = m.rec()
    report('B3', r2[4][-1] == 100, f'oldest speed sample first {r1[4][-1]}, then {r2[4][-1]}')
    g0 = m.call(0x25CB4); m.e.write(A(0x22F4), 1, m.g(0x22F4) ^ 1); g1 = m.call(0x25CB4)
    report('C1', (g0, g1) == (0, 1), f'{g0} then {g1}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
