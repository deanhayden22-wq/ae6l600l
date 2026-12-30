#!/usr/bin/env python3
"""Emulation checks for the 8 ms sensor pass 0x01D31C, its learned plate correction and the equipment bits (item 337)."""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
f32 = lambda b, a: struct.unpack('>f', b[a:a + 4])[0]
F = lambda e, a, v: e.write(A(a), 4, T.f2b(float(v)))
G = lambda e, a: T.b2f(e.read(A(a), 4))


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def machine(b=C):
    e = T.machine(b)
    for a in (0x317C, 0x3190): e.stub(a, r0=0)
    return e


def rec(e, a, v):
    e.steps = 0; e.call(0xBDBCC, regs={4: A(a)}, fregs={4: float(v)})


def learn(coolant, idle_sum, passes):
    e = machine(); rec(e, 0x20EC, 0)
    F(e, 0x8B30, 0); F(e, 0x8998, idle_sum); F(e, 0x8A14, 0); F(e, 0x6220, idle_sum); F(e, 0x6350, coolant)
    for a, v in ((0x5BE3, 0), (0x8A20, 1), (0x8CA3, 0), (0x6254, 1)): e.write(A(a), 1, v)
    first = None
    for i in range(passes):
        e.steps = 0; e.call(0x1D540)
        if first is None and G(e, 0x20EC): first = i + 1
    return first, round(G(e, 0x20EC), 4)


def equip(b0, b1, b2):
    b = bytearray(C); b[0xC3037:0xC303A] = bytes((b0, b1, b2)); e = machine(bytes(b)); e.steps = 0; e.call(0x1CB68)
    return [e.read(A(0x61E7 + i), 1) for i in range(10)]


def main():
    fs = [(0x1CA48, 0x1CF00), (0x1D0B0, 0x1D700), (0x1D85A, 0x1DAAE), (0xC3037, 0xC303A), (0xC307C, 0xC30A2), (0xC33B0, 0xC33C4)]
    report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in fs), 'code and constants are the same in every bin compared')
    a = learn(120, 5, 3000); h = learn(201, 5, 3000); l = learn(201, -5, 3000)
    report('D1', a == (None, 0.0) and h[0] and h[1] > 0 > l[1], f'plate correction [20EC], (first pass, value) after 24 s: coolant 120 C, the most the sensor table gives, {a}; 201 C {h}; 201 C and the other sign {l}')
    x = learn(201, 5, 90 * 375); report('D2', abs(x[1] - 0.875) < 1e-3, f'its limit if it could run: {x[1]} (3 s per step of 0.01)')
    q = equip(*C[0xC3037:0xC303A]); report('O1', C[0xC3037:0xC303A] == b'\x03\x02\x02' and sum(q) == 64 and q[1] == 64, f'equipment bytes 03 02 02 -> [61E7]..[61F0] = {q}')
    seen = [equip(p, 1 << i, 1 << j) for p in (2, 4, 8) for i in range(5) for j in range(6)]
    report('O2', all(sum(v != 0 for v in s) <= 1 for s in seen), f'{len(seen)} other settings: never more than one bit set')
    e = machine(); names = (0x1D1A0, 0x1F8D0, 0x1FA80, 0x1FE18, 0x20F80, 0x211A6, 0x21DC8, 0x3E67A, 0x23104, 0x24302, 0x24CC0, 0x24D96, 0x25210, 0x25888, 0x25CB4, 0x26764); r = []
    for bad in (None,) + names:
        for n in names: e.stub(n, r0=int(n == bad))
        e.steps = 0; e.call(0x1CA48); r.append(e.R[0])
    report('K1', r == [0] + [1] * 16, 'key-on check: one damaged block out of 16 is enough for 1')
    e = machine(); F(e, 0x42FC, 700); e.steps = 0; e.call(0x1D0E0)
    for p in (500, 900, 650): F(e, 0x42FC, p); e.steps = 0; e.call(0x1D0B0)
    report('P1', (G(e, 0x6214), G(e, 0x6218)) == (900., 500.), f'manifold pressure, each 1 ms: highest {G(e, 0x6214)}, lowest {G(e, 0x6218)} since the last crank sample')
    e = machine(); order = []; subs = (0x1F416, 0x1E816, 0x1E9F0, 0x1E208, 0x1EACA, 0x1ED6C, 0x1EDD4, 0x1EECC, 0x1DF06, 0x1D540, 0x1DC9E, 0x1F3D8, 0x1F478, 0x1F4AE, 0x1F3F6, 0x1F588, 0x1F5F2, 0x1F4E0, 0x1F5D0, 0x1F6C0, 0x1F492, 0x1DAAE)
    for n in subs: e.stub(n, fn=lambda m, n=n: order.append(n))
    e.steps = 0; e.call(0x1D31C); report('R1', order == list(subs), f'one pass calls {len(order)} functions; the only one that writes [6254], 0x01DAAE, is last')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
