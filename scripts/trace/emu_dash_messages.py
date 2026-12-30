#!/usr/bin/env python3
"""Emulation checks for the values the ECU prepares for the dash and other units (item 339)."""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C

ok = True
F = lambda e, a, v: e.write(A(a), 4, T.f2b(float(v)))
G = lambda e, a: T.b2f(e.read(A(a), 4))
B = lambda e, a, v: e.write(A(a), 1, v)


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def call(e, f):
    e.steps = 0; e.call(f)


def machine(b=C):
    e = T.machine(b)
    for a in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0x5FD8, 0x5FFA): e.stub(a, r0=0)
    e.stub(0x16708, r0=1)
    return e


def fuel(us, rpm, flow=None):
    b = bytearray(C)
    if flow: b[0xC14D0:0xC14D4] = struct.pack('>f', flow)
    e = machine(bytes(b)); F(e, 0x7D94, us); F(e, 0x6624, rpm); call(e, 0x14A18); return round(G(e, 0x5D1C), 3)


def coolant(t, fault=0):
    e = machine(); B(e, 0x9705, fault); F(e, 0x6350, t); call(e, 0x15AA4); return e.read(A(0x5D25), 1)


def rpm(v):
    e = machine(); F(e, 0x6624, v); call(e, 0x14540); return e.read(A(0x5D2C), 1) | e.read(A(0x5D2D), 1) << 8


def shift(first):
    b = bytearray(C); b[0xC1495] = first; e = machine(bytes(b)); seen = {}
    for gear in range(1, 7):
        for load in (.2, .8, 1.5):
            for a in (0x5DD0, 0x5DD1, 0x5E30, 0x5E31, 0x5E32, 0x65C0, 0x85D7, 0x65BE): B(e, a, 0)
            e.write(A(0x5DC0), 2, 0); e.write(A(0x5DC2), 2, 0); F(e, 0x65FC, 50); F(e, 0x63F8, load); B(e, 0x6811, gear); B(e, 0x6812, gear); state = set()
            for i in range(700):
                F(e, 0x6624, 1000 + 5 * i)
                for f in (0x156F6, 0x15736, 0x15820, 0x158EC, 0x15924): call(e, f)
                n = e.read(A(0x5DD1), 1)
                if n == 2 and 2 not in state: seen[gear, load] = 1000 + 5 * i
                state.add(n)
    return seen


def codes(service, n=8):
    e = machine(); B(e, 0xAD45, 1); B(e, 0xAE0F, 0); e.stub(0x582AC, r0=service); B(e, 0x5DF5, 0)
    for i in (3, 8): B(e, 0x3B06 + 2 * C[0x9A836 + 20 * i], e.read(A(0x3B06 + 2 * C[0x9A836 + 20 * i]), 1) | C[0x9A837 + 20 * i])
    out = []
    for _ in range(n): call(e, 0x153D0); out.append(hex(e.read(A(0x5D20), 2)))
    return out, [hex(struct.unpack('>H', C[0x9A838 + 20 * i:0x9A83A + 20 * i])[0]) for i in (3, 8)]


def main():
    fs = [(0x14274, 0x16558), (0xC148A, 0xC159C), (0xAAA40, 0xAAA64)]
    report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in fs), 'code and constants are the same in every bin compared')
    a = fuel(3000, 3000); want = 3000e-6 * 9.025 * 2 * 3000 / 60
    report('F1', abs(a - want) < .01, f'fuel use sent at 3.0 ms and 3000 rpm: {a} cc/s = pulse x 9.025 x 2 per turn, whole engine ({want:.3f})')
    b = fuel(3000 * 550.67 / 1000, 3000), fuel(3000 * 550.67 / 1000, 3000, 9.025 * 1000 / 550.67)
    report('F2', abs(b[0] / a - .551) < .002 and abs(b[1] / a - 1) < .002, f'same fuel through 1000 cc/min injectors: {b[0]} with the constant left alone, {b[1]} with it scaled')
    c = {t: coolant(t) for t in (-40, 20.4, 70, 95.6)}; report('C1', c == {-40: 0, 20.4: 60, 70: 110, 95.6: 136} and coolant(90, 1) == 255, f'coolant byte = [6350] + 40, whole degrees: {c}; sensor fault: {coolant(90, 1)}')
    r = {v: rpm(v) for v in (751.4, 3000, 6700.6)}; report('R1', r == {751.4: 751, 3000: 3000, 6700.6: 6701}, f'engine speed sent as is, to 1 rpm: {r}')
    s, t = shift(0), shift(7); report('S1', s == {} and len(t) > 0, f'shift-up hint as shipped (gear limit 0): never {s}; with a limit of 7, rpm where it starts: {t}')
    q, n = codes(0); report('D1', len(q) == 8 and q[:4] == q[4:], f'stored codes in the u16 [5D20], two bits of slot number on top: {q}, codes {n}')
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(0 if ok else 1)


main()
