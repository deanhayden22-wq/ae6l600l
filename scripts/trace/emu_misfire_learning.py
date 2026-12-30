#!/usr/bin/env python3
"""Corrections item 323: when the misfire monitor counts at all, and how it learns each cylinder's normal crank speed pattern.

  I1  same code and tables in stock, 20.19c and 20.19e
  G1  0x077774: conditions for counting, one at a time
  G2  0x077868 / 0x0778E4 / 0x0778BC: how long counting stays off after a condition fails
  G3  0x07760E: least manifold pressure for counting, and how spark retard moves it
  L1  0x07A210: which learning cell (13 rpm x 6 load)
  L2  0x07AB36: conditions for learning, one at a time
  L3  0x07AF32 / 0x07B05A: samples for one cell; first value taken as is, later ones 1/8
  L4  0x07A7E8: what spoils a learning run
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b
UF = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]
u16 = lambda a: int.from_bytes(C[a:a + 2], 'big')


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh():
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    return e


def put(e, d):
    for (a, n), v in d.items():
        e.write(A(a), n, F(v) if isinstance(v, float) else v)


B = lambda a: (a, 1)
W = lambda a: (a, 2)
L = lambda a: (a, 4)
report('I1', all(b[0x77000:0x7C600] == C[0x77000:0x7C600] and b[0xAB2B0:0xABEC8] == C[0xAB2B0:0xABEC8] and b[0xC4750:0xC5040] == C[0xC4750:0xC5040] for b in BINS.values()),
       'code, records and constants equal in all three bins')

GOOD = {L(0xA198): 3000.0, L(0x61FC): 500.0, L(0x637C): 30.0, W(0x67EC): 100, L(0x9A54): 200.0, L(0x9A50): 0.0, B(0xA161): 1, B(0xA162): 1,
        B(0x7C68): 0, B(0xACF0): 0, B(0xACEE): 0, B(0xACE6): 0, B(0xA56B): 0, L(0x6354): 80.0, L(0x6350): 80.0}


def gate(ch=(), allowed=1, codes=0):
    e = fresh(); put(e, GOOD); put(e, dict(ch)); e.stub(0x582D2, r0=allowed); e.stub(0x584BE, r0=codes if codes else 1)
    call(e, 0x77774); return e.read(A(0xA175), 1) & 1


cases = {'all good': ({}, 1), 'fuel cut': ({B(0x7C68): 1}, 0), '6650 rpm': ({L(0xA198): 6650.0}, 1), '6750 rpm': ({L(0xA198): 6750.0}, 0), '500 rpm': ({L(0xA198): 500.0}, 0),
         'pressure 190 (limit 200)': ({L(0x61FC): 190.0}, 0), 'fuel 9.5 l': ({L(0x637C): 9.5}, 0), 'fuel 9.7 l': ({L(0x637C): 9.7}, 1),
         'load not steady [A161]': ({B(0xA161): 0}, 0), 'throttle not steady [A162]': ({B(0xA162): 0}, 0), 'rpm jump 1100': ({L(0x9A50): 1100.0}, 0), 'leak test [A56B]': ({B(0xA56B): 1}, 0),
         'start -10 C, now 10 C': ({L(0x6354): -10.0, L(0x6350): 10.0}, 0), 'start -10 C, now 25 C': ({L(0x6354): -10.0, L(0x6350): 25.0}, 1)}
got = {k: gate(v[0]) for k, v in cases.items()}
report('G1', all(got[k] == cases[k][1] for k in cases) and gate(allowed=0) == 0, f'{got}')


def off(ticks_every, start=False):
    e = fresh(); put(e, {L(0xA198): 3000.0, L(0x4130): 14.0, B(0xA175): 0, B(0xA211): 0}); call(e, 0x77868)
    first = (e.read(A(0x9FC7), 1), e.read(A(0x9FA2), 2)); e.write(A(0xA175), 1, 1)
    n = 0
    while True:
        call(e, 0x77868); n += 1
        if ticks_every and n % ticks_every == 0:
            call(e, 0x778BC)
        call(e, 0x778E4)
        if e.read(A(0xA176), 1) & 1 or n > 3000:
            return first, n


a, b = off(1), off(40)
report('G2', a[0] == (255, 16) and a[1] == 16 and b[1] == 255, f'after a failed condition: [9FC7], [9FA2] = {a[0]}; counting again after 16 ticks (64 ms each) or 255 firings, whichever comes first: {a[1]} passes with one tick a firing, {b[1]} with one tick in 40')
e = fresh(); put(e, {L(0xA198): 500.0, B(0xA211): 1}); call(e, 0x77868)
st = e.read(A(0x9FC7), 1)
report('G2b', st == 4, f'at the first start: {st} firings')

p = {}
for rpm in (1000.0, 3000.0, 6500.0):
    for tim in (0.0, 45.0):
        e = fresh(); put(e, {L(0x65FC): 50.0, L(0xA198): rpm, L(0x6898): 752.0, B(0x9FC6): 0, L(0x7E90): tim}); call(e, 0x7760E)
        p[int(rpm), int(tim)] = round(UF(e.read(A(0x9A54), 4)))
report('G3', all(p[r, 0] >= p[r, 45] - 1 for r in (1000, 3000, 6500)), f'(rpm, timing) -> least manifold pressure, mmHg: {p}')

cell = {}
for ld in (0.4, 0.8, 1.2, 1.6, 2.0, 2.4):
    for rpm in (700.0, 3000.0, 6500.0):
        e = fresh(); put(e, {L(0x63F8): ld, L(0xA198): rpm, B(0xA166): 0, B(0xA167): 1}); call(e, 0x7A210); cell[ld, int(rpm)] = e.read(A(0xA01B), 1)
report('L1', [cell[l, r] for l in (0.4, 0.8, 1.2, 1.6, 2.0, 2.4) for r in (700, 3000, 6500)] == [13 * i + j for i in range(6) for j in (0, 5, 12)], f'(load, rpm) -> cell: {cell}')

LG = {W(0x67EC): 2500, B(0x65AE): 0, L(0x62F0): 0.0, L(0x6200): 0.0, B(0x7C68): 0, B(0x6552): 1, B(0x6553): 1, L(0x6350): 80.0, L(0x69F0): 0.0, L(0xA198): 3000.0, L(0x7D68): 0.0,
      W(0x6A22): 0, B(0x65B1): 1, B(0x5BE3): 0, B(0x65AB): 0, B(0x8E0A): 0, B(0x8E0B): 0, B(0x7C9F): 0, B(0x7C9C): 0, B(0xA20C): 0, B(0xA20D): 0, B(0xA20E): 0, B(0xA20F): 0,
      B(0xA212): 0, B(0xA213): 0, B(0xA214): 0, W(0xA208): 16, B(0xA1F6): 8, B(0xA1F7): 16, B(0xA1F8): 8, B(0xA176): 1}


def learn(ch=()):
    e = fresh(); put(e, LG); put(e, dict(ch)); call(e, 0x7AB36); return e.read(A(0xA168), 1) & 1


lc = {'all good': ({}, 1), 'coolant 65 C': ({L(0x6350): 65.0}, 0), 'fuel cut': ({B(0x7C68): 1}, 0), 'throttle moves': ({L(0x62F0): 1.0}, 0), 'pressure moves 10': ({L(0x6200): 10.0}, 0),
      'counting off': ({B(0xA176): 0}, 0), 'A/C just switched': ({B(0x5BE3): 1}, 0), 'fan just switched': ({B(0x8E0A): 1}, 0), '2400 passes': ({W(0x67EC): 2400}, 0),
      '6750 rpm': ({L(0xA198): 6750.0}, 0), 'vapour 0.3 g': ({L(0x69F0): 0.1, L(0x7D68): 0.3}, 0), 'front sensor cold': ({B(0x6552): 0}, 0), '[7C9F] = 1': ({B(0x7C9F): 1}, 0)}
g = {k: learn(v[0]) for k, v in lc.items()}
report('L2', all(g[k] == lc[k][1] for k in lc), f'{g}')


def store(old_state, old, new, n):
    e = fresh(); put(e, {L(0x6624): 3000.0, L(0x63F8): 1.0, W(0x9FAC): 0, B(0xA16A): 0, B(0xA01E + 5): n, L(0x9A94 + 20): new, B(0x2AB4 + 5): old_state})
    raw = round((old + 500) * 65.536); e.write(A(0x25CC + 20), 4, (raw << 16) | (raw ^ 0xFFFF))
    call(e, 0x7B05A); return round(e.read(A(0x25CC + 20), 2) / 65.536 - 500, 1)


v = {'29 samples': store(2, 0.0, 40.0, 29), '30 samples, first time': store(2, 0.0, 40.0, 30), '30 samples, later': store(1, 0.0, 40.0, 30)}
report('L3', abs(v['29 samples']) < .1 and abs(v['30 samples, first time'] - 40) < .1 and abs(v['30 samples, later'] - 5) < .1, f'stored 0, new average 40 -> {v}; needs {C[0xC476F]} samples')


def spoil(ch=()):
    e = fresh(); put(e, {L(0x97B4): 1.0, B(0x9FC9): 0, W(0x9FA8): 0, W(0x9FAC): 31, B(0xA16A): 0, B(0xA16B): 0, B(0xA160): 0})
    for a in (0x9958, 0x9978, 0x9978 - 32): put(e, {L(a): -5000.0})
    for a in (0x9A20, 0x9A20 - 24): put(e, {L(a): 0.0})
    for a in range(0x3836, 0x3A00, 2): e.write(A(a), 2, 0x00FF)
    put(e, dict(ch)); call(e, 0x7A7E8); return e.read(A(0xA16A), 1) & 1


s = {'clean': spoil(), 'one misfire': spoil({W(0x9FA8): 1}), 'one rough pass': spoil({B(0x9FC9): 1}), 'lambda sum 0.80': spoil({L(0x97B4): 0.80}), 'lambda sum 1.20': spoil({L(0x97B4): 1.20}),
     'no run open': spoil({W(0x9FA8): 1, W(0x9FAC): 0})}
print('    ', s)
report('L4', (s['clean'], s['one misfire'], s['one rough pass'], s['lambda sum 0.80'], s['lambda sum 1.20'], s['no run open']) == (0, 1, 1, 1, 1, 0), f'learning run thrown away: {s}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
