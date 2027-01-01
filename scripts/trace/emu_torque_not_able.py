#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/torque_not_able_trace.txt -- when the engine refuses a torque request from
another control unit (Batch 16 row 75, corrections item 270).

    python3 scripts/trace/emu_torque_not_able.py          (a few seconds)

  I1  code and limits identical in 20.19c, stock and 20.19e
  A1  0x0152A4: byte [5DE0] (no cylinder cut) is 1 at every coolant temperature
  A2  because one of two coolant conditions is always true
  B1  the pressure, rpm and torque limits
  C1  0x01511C: byte [5DDF] (no throttle cap) for each condition alone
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


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x5D9C, 0x5E28, 4): e.write(A(a), 4, 0)
    return e


def put(e, **k):
    for n, v in dict(dict(rpm=3000., ect=90., map=1000., tq=50., hot=0.), **k).items():
        a = dict(rpm=0x6624, ect=0x6350, map=0x620C, tq=0x7D04, hot=0x7A20)[n]; e.write(A(a), 4, T.f2b(v))


def cut(hold=0, base=0, seq=None, **k):
    e = mk(); e.write(A(0x7D0C), 2, hold); e.write(A(0x5DDF), 1, base); r = []
    for s in (seq or [k]):
        put(e, **s); e.steps = 0; e.call(0x152A4); r.append(e.read(A(0x5DE0), 1))
    return r if seq else r[0]


def subs(**k):
    e = mk(); e.write(A(0x7D0C), 2, 0); put(e, **k); e.steps = 0; e.call(0x152A4)
    return [e.read(A(0x5D9F + i), 1) for i in range(5)]


def cap(crank=0, b76=0, de1=0, c2=0, volt=14., st=0, f95=1, ect=90., cl=1, da4=1):
    e = mk(); e.stub(0x2F8EA, r0=crank); e.stub(0x299BC, r0=st); e.stub(0x22CF4, r0=1)
    e.write(A(0x4130), 4, T.f2b(volt)); e.write(A(0x6350), 4, T.f2b(ect)); e.write(A(0x7E76), 1, b76); e.write(A(0x65C2), 1, c2)
    e.write(A(0x5F95), 1, f95); e.write(A(0x7448), 1, cl); e.write(A(0x5DE1), 1, de1); e.write(A(0x5DA4), 1, da4)
    e.stub(0x164BA, r0=0); e.steps = 0; e.call(0x1511C)
    return e.read(A(0x5DDF), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x1511C, 0x1539C), (0x1628A, 0x16352), (0x163A6, 0x16520), (0xC14AA, 0xC14AC), (0xC1538, 0xC1570))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    w = {t: cut(ect=float(t)) for t in (-45, -41, -38, -10, 0, 20, 90, 110)}
    report('A1', all(v == 1 for v in w.values()), f'[5DE0] with everything else normal, by coolant: {w}')
    a = [subs(ect=float(t)) for t in (-45, -38, 90)]
    report('A2', [x[1] for x in a] == [0, 1, 1] and [x[2] for x in a] == [1, 1, 0], f'[5DA0] (above -39) and [5DA1] (below -5) at -45, -38, 90: {[(x[1], x[2]) for x in a]}')
    p = [subs(map=x)[3] for x in (1719., 1721.)]; r = [subs(rpm=x)[0] for x in (1376., 1349.)]; q = [subs(tq=x)[4] for x in (99., 100.)]
    report('B1', p == [0, 1] and r == [0, 1] and q == [0, 1], f'own bytes at 1719/1721 mmHg {p}, 1376/1349 rpm {r}, 99/100 % {q}')
    c = dict(normal=cap(), crank=cap(crank=1), b7E76=cap(b76=1), b5DE1=cap(de1=1), b65C2=cap(c2=1), volt7=cap(volt=7.), state2=cap(st=2), b5F95=cap(f95=0),
             coolant141=cap(ect=141.), notready=cap(cl=0))
    report('C1', c['normal'] == 0 and all(v == 1 for k, v in c.items() if k != 'normal'), f'{c}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
