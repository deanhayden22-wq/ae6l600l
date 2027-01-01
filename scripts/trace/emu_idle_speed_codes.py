#!/usr/bin/env python3
"""Corrections item 326: when the idle speed codes P0506 (too low) and P0507 (too high) are set.

  I1  code and settings equal in stock, 20.19c and 20.19e
  L1  P0506: how far below target, for how long, and that the feedback air must be at its upper cap
  H1  P0507: how far above target, for how long, with the feedback air at its lower limit or not
  G1  conditions for judging, one at a time
  M1  an uneven manifold pressure stops the judging
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:4s} {"PASS" if good else "FAIL"}  {text}')


B = lambda a: (a, 1)
W = lambda a: (a, 2)
L = lambda a: (a, 4)
report('I1', all(b[0x7F02C:0x7F584] == C[0x7F02C:0x7F584] and b[0xC540C:0xC542C] == C[0xC540C:0xC542C] and b[0xC47A6:0xC47AA] == C[0xC47A6:0xC47AA] and b[0x9A770 + 18] == b[0x9A770 + 19] == 1 for b in BINS.values()), 'equal in all three bins; both codes are on')
WARM = {L(0x620C): 300.0, B(0x5BE3): 0, B(0x65C0): 1, L(0x6350): 85.0, W(0x67EA): 100, B(0x8910): 1, L(0x653C): 1.0, L(0x65FC): 0.0, L(0x62F8): 0.0, L(0x8B60): 0.0, B(0x65B1): 1, B(0x726C): 0,
        L(0x6624): 1000.0, L(0x895C): 1000.0, L(0x8998): 0.0, L(0x8AE4): 0.0, B(0x89EB): 0, B(0x89EA): 0, B(0x89ED): 0}


def run(ch=(), n=700, wobble=0.0, prev=0):
    """-> (pass of the first P0506 report, of the first P0507 report, first P0506 clear, first P0507 clear), None = not within n"""
    e = mk(C); out = {}
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C):
        e.stub(s, r0=0)
    now = [0]
    e.stub(0x582AC, r0=prev); e.stub(0x582D2, r0=1); e.stub(0x584DC, r0=1)
    e.stub(0x9ED90, fn=lambda m: out.setdefault(('set', m.R[4]), now[0])); e.stub(0x9EDEC, fn=lambda m: out.setdefault(('clear', m.R[4]), now[0]))
    d = dict(WARM); d.update(dict(ch))
    for (a, s), v in d.items():
        e.write(A(a), s, F(v) if isinstance(v, float) else v)
    call(e, 0x7F02C)
    for i in range(1, n + 1):
        now[0] = i
        e.write(A(0x620C), 4, F(d[L(0x620C)] + (wobble if (i // 4) & 1 else 0.0)))
        call(e, 0x7F054)
    return tuple(out.get(k) for k in (('set', 18), ('set', 19), ('clear', 18), ('clear', 19)))


low = {(r, c): run({L(0x6624): float(r), B(0x89ED): c})[0] for r in (890, 905) for c in (0, 1)}
report('L1', low[890, 1] and not low[905, 1] and not low[890, 0] and 30 < low[890, 1] * .128 < 40, f'target 1000; (rpm, feedback air at its cap) -> pass of P0506 (128 ms each): {low}; {low[890, 1] * .128:.0f} s')
hi = {(r, m): run({L(0x6624): float(r), B(0x89EB): m})[1] for r in (1190, 1210, 1690, 1710) for m in (0, 1)}
report('H1', hi[1210, 1] and not hi[1190, 1] and not hi[1210, 0] and not hi[1690, 0] and hi[1710, 0], f'(rpm, feedback air at its lower limit) -> pass of P0507: {hi}')
again = run({L(0x6624): 890.0, B(0x89ED): 1}, prev=1)[0]
report('L2', again and again < low[890, 1], f'when service byte [36F4] is 0xFF (0x0582AC answers 1): one 10 s step is enough, pass {again}')
G = {'all good': {}, 'coolant 65 C': {L(0x6350): 65.0}, '9 s since the start': {W(0x67EA): 9}, 'moving 2 km/h': {L(0x65FC): 2.0}, 'lambda 0.88': {L(0x653C): 0.88}, 'lambda 1.12': {L(0x653C): 1.12}, 'plate 0.5 above idle': {L(0x62F8): 0.5},
     'idle feedback off': {B(0x8910): 0}, 'anti-stall air on': {L(0x8B60): 0.5}, 'cranking flag': {B(0x726C): 1}}
g = {k: run({L(0x6624): 890.0, B(0x89ED): 1, **v})[0] for k, v in G.items()}
report('G1', bool(g['all good']) and not any(v for k, v in g.items() if k != 'all good'), f'P0506 pass by condition: {g}')
w = {x: run({L(0x6624): 890.0, B(0x89ED): 1}, wobble=float(x))[0] for x in (0, 25, 35)}
report('M1', w[25] == w[0] and w[35] is None, f'manifold pressure swinging by x mmHg -> P0506 pass: {w}')
n = run()
report('N1', n[:2] == (None, None) and n[2] and n[3], f'on target: no code, both judged good at pass {n[2]} and {n[3]}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
