#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/start_and_sensor_leftovers_trace.txt -- option bytes, equipment bits, vehicle speed fallback
(Batch 17 row 87, corrections item 282).

    python3 scripts/trace/emu_start_and_sensor_leftovers.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x01CF0C: option byte [61F4] is a copy of ROM byte 0x0C303A
  B1  0x026104: equipment bits [69A8] [69A9] [69AA] on this ROM
  C1  0x02303E: vehicle speed [65FC] with and without a fault
  C2  the launch control detour 0x0F1000 at that fallback speed: rpm handed to the rev limiter
  D1  0x02BF54: how many calls a missing answer from the second chip needs before fault byte [307C] (P0606) is stored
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
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); return e


def equip(b, a, c, i):
    e = mk()
    for x, v in ((0x837B, i), (0x61E4, b), (0x20C0, a), (0x20C2, c)): e.write(A(x), 1, v)
    e.steps = 0; e.call(0x26104); return tuple(e.read(A(0x69A8 + k), 1) for k in range(3))


def speed(bus=88., n=100, **f):
    e = mk(); e.write(A(0x5FA0), 4, T.f2b(bus)); e.write(A(0x6624), 4, T.f2b(2500.)); e.write(A(0x67EC), 2, n)
    for a in (0x9704, 0x971C, 0x5E40, 0x5F58, 0x5F5A, 0x61F4): e.write(A(a), 1, f.get('x%04X' % a, 0))
    for x in (0x23008, 0x2303E): e.steps = 0; e.call(x)
    return T.b2f(e.read(A(0x65FC), 4))


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x26104, 0x2637C), (0x23008, 0x230F4), (0x1CF0C, 0x1CF84), (0xC301C, 0xC303C), (0xD8A6A, 0xD8A6C), (0x2BF54, 0x2C1E0), (0x2C37C, 0x2C404))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    e = mk(); e.write(A(0x61F4), 1, 0xFF); e.steps = 0; e.call(0x1CF0C); v = e.read(A(0x61F4), 1)
    report('A1', v == C[0xC303A], f'[61F4] = {v:#04x} = byte 0x0C303A in the three bins {[hex(x[0xC303A]) for x in R]}')
    q = {b: {equip(b, a, c, i) for a in (0, 0x5A, 0xA5) for c in (0, 0x5A, 0xA5) for i in (0, 1)} for b in (0, 1)}
    report('B1', q == {0: {(0, 0, 1)}, 1: {(1, 0, 1)}}, f'byte 0x0C3036 = {C[0xC3036]:#x}; ([69A8], [69A9], [69AA]) with bit 0 of [61E4] = 0 / 1: {q}')
    s = {'no fault': speed(), 'code for the speed sensor [9704]': speed(x9704=1), 'network code [971C]': speed(x971C=1), '[5E40]': speed(x5E40=1), '[5F58]': speed(x5F58=1), '[5F5A]': speed(x5F5A=1), 'first pass': speed(n=0), 'bit 7 of [61F4]': speed(x61F4=0x80)}
    report('C1', list(s.values()) == [88., 10., 10., 10., 10., 10., 88., 0.], f'real speed 88 km/h, value used: {s}')

    def launch(v):
        e = mk(); e.write(A(0x65FC), 4, T.f2b(v)); e.write(A(0x65D0), 1, 0); e.FR[15] = T.f2b(3000.); e.steps = 0
        e.call(0xF1000, stop_at=(0x3B6B2,)); return T.b2f(e.FR[15])
    q = {v: launch(v) for v in (0., 8., 10., 88.)}
    report('C2', q == {0.: 5700., 8.: 5700., 10.: 3000., 88.: 3000.}, f'at 3000 rpm the rev limiter sees, by speed in km/h: {q}')
    def chip(flag):
        e = mk(); e.write(A(0x6C40), 4, 0); e.write(A(0x6C44), 4, 0x00010000); e.write(A(0x6ACA), 1, 0); e.write(A(0x65A2), 1, flag); e.write(A(0x307C), 2, 0x00FF)
        for n in range(1, 400):
            e.steps = 0; e.call(0x2BF54)
            if e.read(A(0x307C), 1): return n
        return None
    q = {f: chip(f) for f in (1, 0)}
    report('D1', q == {1: 7, 0: None}, f'calls until [307C] is stored, with [65A2] = 1 / 0: {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
