#!/usr/bin/env python3
"""Row 225: what the cells called "scheduler", "sched", "cl_readiness" and "afc_enable" really hold."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 3)
def F(e, a, v): e.write(A(a), 4, T.f2b(v))
def sweep(rom, ects, cruise=0, kph=30.):
    e = mk(rom); e.write(A(0x8E0E), 1, cruise); o = []
    for t in ects:
        F(e, 0x6350, t); F(e, 0x65FC, kph); e.steps = 0; e.call(0x58E28, max_steps=2000); o.append(e.read(A(0x8E12), 1))
    return o
if __name__ == '__main__':
    up = [90., 94., 95., 96., 97., 98.]; dn = [96., 94., 93., 91., 90.]
    t = {n: sweep(R, up + dn) for n, R in BINS.items()}; c = sweep(C, [95., 99., 100., 101., 102., 103.], 1)
    report('V1', all(v == t['20.19c'] for v in t.values()) and max(c[:2]) == 0, f'fan coolant step at {up + dn} C: {t["20.19c"]}; with [8E0E] set at 95 99 100 101 102 103: {c}')
    e = mk(C); o = []
    for v in (0., 19., 21., 65., 71., 107., 101., 99., 63., 9.): F(e, 0x6350, 80.); F(e, 0x65FC, v); e.steps = 0; e.call(0x58E28, max_steps=2000); o.append((v, e.read(A(0x8E13), 1)))
    report('V2', o[0][1] == 0 and o[5][1] == 3, f'fan speed step by km/h: {o}')
    o = []
    for ect, iat in ((-15., -15.), (20., 20.), (35., 20.), (70., 20.)):
        e = mk(C); e.write(A(0x8E46), 1, 0); F(e, 0x6350, ect); F(e, 0x6364, iat); e.call(0x596F8, max_steps=6000); o.append((ect, iat, G(e, 0x8E34), e.read(A(0x8E3C), 2), e.read(A(0x8E3E), 2)))
    report('V3', o[2][2] == 35., f'(coolant, air, [8E34], first limit, second limit) of the cold-start air pump: {o}')
    o = []
    for on, v in ((0, 20), (1, 0), (1, 10), (1, 50), (1, 0xF6)):
        e = mk(C); e.write(A(0x8F24), 1, on); e.write(A(0x8F08), 1, v); e.call(0x2FFA2, max_steps=2000); o.append((on, v, G(e, 0x7340)))
    report('V4', o[0][2] == 1. and o[2][2] == 1.1 and o[3][2] == 1.2 and o[4][2] == 1., f'(test mode, [8F08], fuel factor [7340]): {o}')
    e = mk(C); e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); e.stub(0x5D078, r0=0); o = []
    e.write(A(0x8F12), 1, 90)
    for k in range(9): e.steps = 0; e.call(0x5E99E, max_steps=2000); o.append(e.read(A(0x8F24), 1)); e.write(A(0x8F12), 1, 0)
    report('V5', o[0] == 1 and o[-1] == 0, f'test mode after one unlock, 512 ms passes: {o}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
