#!/usr/bin/env python3
"""Corrections item 325: the misfire monitor's built-in "make a misfire" function, and why it never runs.

  I1  code and settings equal in stock, 20.19c and 20.19e; the four cylinder settings are 0
  Z1  with the settings as shipped: 5000 passes, no coil and no injector is stopped
  Z2  memory-lost defaults and start-up (0x074C7E, 0x074A82) give the same
  C1  with a cylinder bit set by hand: which coil is stopped, and how often
  C2  with an injector pattern set by hand: which injectors are stopped
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh(start=True):
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    if start:
        call(e, 0x74C7E); call(e, 0x74A82)
    return e


r = lambda e, a, n=1: e.read(A(a), n)
report('I1', all(b[0x7BF3C:0x7C4D4] == C[0x7BF3C:0x7C4D4] and b[0xC4770:0xC4776] == C[0xC4770:0xC4776] and b[0xC48B8:0xC48BC] == C[0xC48B8:0xC48BC] for b in BINS.values()) and C[0xC4772:0xC4776] == bytes(4),
       f'settings 0x0C4772..75 = {list(C[0xC4772:0xC4776])}; cylinder passes 0x0C4771 = {C[0xC4771]}, 0x0C48B8 = {int.from_bytes(C[0xC48B8:0xC48BA], "big")}, 0x0C48BA = {int.from_bytes(C[0xC48BA:0xC48BC], "big")}')
e = fresh()
report('Z2', [r(e, x) for x in (0xA157, 0xA158, 0xA159, 0xA15A)] == [0] * 4, f'after defaults and start-up: [A157]..[A15A] = {[r(e, x) for x in (0xA157, 0xA158, 0xA159, 0xA15A)]}, [2BFA] = {r(e, 0x2BFA)}, [2BFC] = {r(e, 0x2BFC, 2)}, [2BFE] = {r(e, 0x2BFE, 2)}')


def run(e, n, watch):
    seen = {}
    for i in range(n):
        e.write(A(0x9FA4), 2, i % 400 + 1); e.call(0x7BF3C, regs={4: i & 3}); call(e, 0x7C242); call(e, 0x7C280)
        v = tuple(r(e, x) & 1 for x in watch)
        if any(v):
            seen.setdefault(v, []).append(i)
    return seen


COIL, INJ = (0xA182, 0xA183, 0xA184, 0xA185), (0xA17E, 0xA17F, 0xA180, 0xA181)
s = run(fresh(), 5000, COIL + INJ)
report('Z1', s == {}, f'5000 passes with the shipped settings: stop bits seen {s}')
o = {}
for bit in (1, 2, 4, 8):
    e = fresh(); e.write(A(0xA157), 1, bit); e.write(A(0x2BFA), 1, 20); e.write(A(0x2BFE), 2, 400)
    q = run(e, 400, COIL)
    o[bit] = {k: (len(v), v[:9]) for k, v in q.items()}
report('C1', [list(v) for v in o.values()] == [[(1, 0, 0, 0)], [(0, 1, 0, 0)], [(0, 0, 1, 0)], [(0, 0, 0, 1)]] and all(n == 60 for v in o.values() for n, _ in v.values()), f'[A157] bit by hand, every 20 passes -> (coil stop bits): (passes set in 400, first ones): {o}')
o2 = {}
for i, a in enumerate((0xA158, 0xA159, 0xA15A)):
    for bit in (1, 2, 4, 8) if i < 2 else (1, 2):
        e = fresh(); e.write(A(a), 1, bit); e.write(A(0x2BFC), 2, 400)
        q = run(e, 1200, INJ); o2[hex(a)[-4:], bit] = {k: (v[0], v[-1]) for k, v in q.items()}
want = {('a158', 1): 1, ('a158', 2): 2, ('a158', 4): 4, ('a158', 8): 8, ('a159', 1): 5, ('a159', 2): 6, ('a159', 4): 10, ('a159', 8): 9, ('a15a', 1): 3, ('a15a', 2): 12}
got = {k: sum(b << i for i, b in enumerate(next(iter(v)))) if len(v) == 1 else None for k, v in o2.items()}
report('C2', got == want, f'[A158]..[A15A] bit by hand -> injector stop mask: {got}; from pass {o2["a158", 1]}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
