#!/usr/bin/env python3
"""Row 218: closed-loop RAM cells whose names were guesses; each checked against the code that writes it."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(b=(), f=(), R=C):
    e = mk(R)
    for a, v in b: e.write(A(a), 1, v)
    for a, v in f: e.write(A(a), 4, T.f2b(v))
    return e
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 4)
B = lambda e, a: e.read(A(a), 1)
if __name__ == '__main__':
    sp = ((0x31528, 0x3160A), (0x31C08, 0x31C32), (0x31DB4, 0x31EE2), (0x33186, 0x331C6), (0x332A2, 0x33304), (0x339E4, 0x33A22), (0x33F9E, 0x33FCE), (0x340A0, 0x3439E), (0x344EE, 0x3452A), (0x34CC8, 0x34D52), (0x34DA6, 0x34E0E), (0x35318, 0x35340))
    report('N1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    e = rig(((0x8E98, 7), (0x8F08, 5), (0x8F24, 0), (0x6552, 1))); e.call(0x31528); r = [B(e, a) for a in (0x744B, 0x744C, 0x744D, 0x744E)]
    report('N2', r == [7, 5, 0, 2], f'0x031528 copies: [744B] = key-off state [8E98], [744C] = [8F08], [744D] = [8F24], [744E] = front sensor state: {r}')
    e = rig(); e.call(0x31600); report('N3', (B(e, 0x745B), B(e, 0x745C)) == (255, 255), 'both pass counters [745B] [745C] start full (255)')
    r = {}
    for maf, rpm in ((5., 800.), (40., 2500.), (200., 5000.)):
        e = rig(((0x6254, 0),), ((0x63C4, maf), (0x6624, rpm), (0x6350, 85.))); e.call(0x31DB4, regs={4: 0x63978, 5: 0}, max_steps=9000); r[(maf, rpm)] = (G(e, 0x7478), G(e, 0x76E8), G(e, 0x76EC))
    report('N4', len({v[0] for v in r.values()}) == 3 and len({v[1] for v in r.values()}) == 3, f'(MAF, rpm) -> dead time [7478], time constant [76E8], coolant factor [76EC]: {r}')
    e = rig(((0x8E7E, 1), (0x7871, 1), (0x85D7, 0)), ((0x6350, 20.), (0x6624, 1500.), (0x63F8, .5), (0x68DC, 1.), (0x78B0, 5000.), (0x65FC, 0.), (0x780C, 1.))); e.call(0x340A0, max_steps=9000)
    r = {f'{a:04X}': G(e, a) for a in (0x7838, 0x783C, 0x7840, 0x7844, 0x7848, 0x784C, 0x7850, 0x7804, 0x7808, 0x780C, 0x7810)}
    e = rig(((0x8E7E, 0),)); e.call(0x340A0, max_steps=9000); z = G(e, 0x7810)
    report('N5', abs(r['7804'] - (r['7838'] + r['783C']) * r['7840']) < 1e-4 and r['7804'] == .2 and r['7808'] == 0 and z == 0, f'"P" and "I" cells are table parts of one addend of the target: {r}; without [8E7E] {z}')
    v = set()
    for lam in (.7, .85, 1., 1.15, 1.3, 1.9):
        e = rig(((0x7448, 1), (0x7865, 0), (0x7828, 1)), ((0x77C8, 1.), (0x6540, lam)))
        for k in range(20): e.steps = 0; e.call(0x342A8); v |= {G(e, 0x7814), G(e, 0x7818)}
    report('N6', v == {0.}, f'"afc_p_term" [7814] and "afc_i_accum" [7818], lambda 0.7 to 1.9 at the start of closed loop: {v} (they need an error above {T.b2f(int.from_bytes(C[0xCC000:0xCC004], "big")):g})')
    s = []
    for mode in ((1, 0), (1, 1), (0, 1)):
        e = rig(((0x7448, mode[0]), (0x7453, mode[1]))); p = [int.from_bytes(C[0x63A5C + 4 * i:0x63A60 + 4 * i], 'big') for i in range(3)]
        for a in p[1:]: e.write(a, 1, 9)
        e.call(0x34DD6); s.append([e.read(a, 1) for a in p[1:]])
    report('N7', s == [[10, 0], [10, 10], [0, 10]], f'0x034DD6: calls in a row with [7448] and with [7453] at 1 ({[hex(x & 0xFFFF) for x in p[1:]]}): {s}')
    e = rig(((0x726C, 0),), ((0x63CC, 30.), (0x78B0, 0.))); a = []
    for k in range(3): e.steps = 0; e.call(0x35318); a.append(G(e, 0x78B0))
    e.write(A(0x78B0), 4, T.f2b(76790.)); e.call(0x35318); a.append(G(e, 0x78B0))
    report('N8', a == [30., 60., 90., 76800.], f'[78B0] adds up the airflow [63CC] each call, stops at 76800: {a}')
    e = rig(((0x65F6, 1), (0x8E7E, 1))); e.call(0x332A2); a = [G(e, x) for x in (0x77BC, 0x77C0, 0x77C4, 0x77C8, 0x7814, 0x7818)]; e = rig(f=((0x77C0, 7.),)); e.call(0x332A2)
    report('N9', a == [1, 1, 1, 1, 0, 0] and G(e, 0x77C0) == 7, f'engine stopped: target cells and ramps {a}; running: unchanged')
    r = {}
    for on in (0, 1):
        e = rig(((0x90BE, on),), ((0x6354, 20.), (0x6350, 20.), (0x63F8, 1.0))); e.call(0x339E4, max_steps=4000); r[on] = (G(e, 0x77D0), G(e, 0x77D4))
    e = rig(((0x7C9A, 1), (0x7468, 4))); e.call(0x31C08); c = B(e, 0x7468); e = rig(((0x7C9A, 0), (0x7468, 4))); e.call(0x31C08)
    report('N10', c == 5 and B(e, 0x7468) == 0, f'[7468] counts calls in an overrun cut ({c}), 0 without; cold target part [77D0] and what is used [77D4], cruise off / on at 20 C: {r}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
