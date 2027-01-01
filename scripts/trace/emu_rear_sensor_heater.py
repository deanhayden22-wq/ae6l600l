#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/rear_sensor_heater_trace.txt -- heater duty [8D7C] (Batch 14 row 61, corrections item 256).

    python3 scripts/trace/emu_rear_sensor_heater.py          (a few seconds)

  I1  code, constants and tables identical in 20.19c, stock and 20.19e
  A1  duty over the time since start [67EA], cold and warm start
  A2  a restart with the engine still warm skips the warm-up steps
  B1  duty by load and rpm: off above a load limit that falls with rpm
  C1  0 when cranking, at key-off, below 11 V, above 15.9 V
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


def duty(**k):
    p = dict(sec=5, coolant=20., last=90., load=.3, rpm=1500., volt=14., crank=0, keyoff=0); p.update(k)
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    w = lambda a, v: e.write(A(a), 4, T.f2b(v))
    for a in (0xC70C, 0x317C, 0x3190): e.stub(a, r0=0)
    for a in range(0x8D7C, 0x8DA0, 4): e.write(A(a), 4, 0)
    for a, v in ((0x4130, p['volt']), (0x6624, p['rpm']), (0x6350, p['coolant']), (0x6354, p['coolant']), (0x63F8, p['load']), (0x63E8, p['load']), (0x218C, p['last'])): w(a, v)
    e.write(A(0x67EE), 2, p['sec']); e.write(A(0x67EA), 2, p['sec']); e.write(A(0x8E98), 1, p['keyoff']); e.write(A(0x726C), 1, p['crank']); e.write(A(0x9706), 2, 0)
    for a in range(0x9700, 0x9730): e.write(A(a), 1, 0)
    e.steps = 0; e.call(0x57FCC)
    return round(T.b2f(e.read(A(0x8D7C), 4)), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x57FCC, 0x58200), (0xD86FC, 0xD8724), (0xAF3AC, 0xAF438))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    q = {t: {s: duty(coolant=float(t), sec=s) for s in (5, 12, 18, 30, 50, 80, 300)} for t in (-10, 20, 80)}
    report('A1', q[20][5] > q[20][30] > q[20][300] > 0 and q[-10][5] == 0, f'coolant: (counts since start: duty %) {q}')
    r = {l: duty(coolant=80., last=l, sec=5) for l in (90., 84., 80.)}
    report('A2', r[84.] == r[80.] == duty(sec=300) and r[90.] > r[84.], f'coolant 80, coolant at the last stop: {r}')
    b = {(n, l): duty(rpm=float(n), load=l, sec=300) for n in (2000, 2800, 3600, 4400) for l in (.3, .6, .9)}
    report('B1', b[(2000, .6)] > 0 and b[(2000, .9)] == 0 and b[(3600, .6)] == 0 and b[(4400, .3)] == 0, f'(rpm, load): {b}')
    c = [duty(crank=1), duty(keyoff=1), duty(volt=10.9), duty(volt=16.)]
    report('C1', c == [0, 0, 0, 0] and duty() > 0, f'{c}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
