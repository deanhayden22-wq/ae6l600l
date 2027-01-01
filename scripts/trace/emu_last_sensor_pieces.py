#!/usr/bin/env python3
"""Row 217: the last pieces of the sensor and misfire code without an answer."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def f(e, a, v): e.write(A(a), 4, T.f2b(v))
def chip(e, bad=None, start=0):
    reg = {20: start, 23: 0, 24: 0}
    for x in (0xBE81C, 0xBE82C): e.stub(x, r0=0)
    def rd(m): m.R[0] = reg.get(m.R[4] & 255, 0)
    def wr(m): reg[m.R[4] & 255] = (m.R[5] & 255) ^ (2 if m.R[4] & 255 == bad else 0)
    e.stub(0x6BC4, fn=rd); e.stub(0x6BF0, fn=wr); return reg
def alarm(sec, fast=0, arg=0, bad=None):
    e = mk(C); reg = chip(e, bad); f(e, 0x3674, sec); e.write(A(0x367C), 1, fast); e.write(A(0x367E), 1, arg)
    e.call(0x5CD04, max_steps=5000); return e.read(A(0x8EF8), 1), reg[20], reg[23] << 2 | reg[24] & 3
if __name__ == '__main__':
    sp = ((0x77B8E, 0x77BBA), (0x990B6, 0x990EA), (0xC7D6, 0xC8E8), (0xC966, 0xC9CC), (0x5CD04, 0x5CD52), (0x98832, 0x9884E), (0x37450, 0x37492))
    report('L1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    v = set()
    for R in BINS.values():
        for on in (0, 1):
            for rpm in (0., 1500., 6500.):
                for load in (.2, 1., 3.): e = mk(R); f(e, 0x6624, rpm); f(e, 0x63F8, load); e.write(A(0x90C8), 1, on); e.call(0x77B8E); v.add(T.b2f(e.read(A(0x9A44), 4)))
    report('L2', v == {1.0}, f'misfire limit factor [9A44] over 54 cases (three bins): {v}')
    e = mk(C)
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    e.write(A(0xB71C), 1, 1); e.call(0x990B6); r = (e.read(A(0xB71C), 1), [e.read(A(0xB030 + 4 * i), 4) for i in range(4)])
    report('L3', r == (0, [4, 1, 8, 0]), f'end of "clear codes": [B71C] = {r[0]} (code judging allowed again), answer words {r[1]}')
    t = {s: alarm(s) for s in (60., 3600., 18000., 61380.)}; q = alarm(2., 1)
    report('L4', [x[2] for x in t.values()] == [0, 59, 299, 1022] and q[2] == 999 and {x[0] for x in t.values()} == {0}, f'wake-up alarm: seconds -> (fault, control register, count minus 1): {t}; fast mode 2 s: {q}')
    b = {r: alarm(3600., bad=r)[0] for r in (20, 23, 24)}
    report('L5', set(b.values()) == {1}, f'a chip register that reads back wrong -> fault byte [8EF8]: {b}')
    out = {}
    for a in (0, 1):
        e = mk(C); reg = chip(e, start=0x82); e.call(0xC966, regs={4: a}, max_steps=3000); out[a] = (e.R[0] & 255, hex(reg[20]))
    report('L6', all(x[0] == 0 for x in out.values()), f'0x00C966, control register 0x82 -> (fault, register) by argument: {out}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
