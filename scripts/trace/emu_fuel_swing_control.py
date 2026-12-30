#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/fuel_swing_control_trace.txt -- the settings that start the +-3 % fuel swing and the
functions that centre and measure it (Batch 16 row 79, corrections item 274).

    python3 scripts/trace/emu_fuel_swing_control.py          (about 30 seconds)

  I1  code and settings identical in 20.19c, stock and 20.19e
  A1  start gate with one setting changed IN A COPY IN MEMORY: which single cell keeps the test from starting
  B1  0x069D38: the centre of the swing moves when the average lambda is more than 0.025 off target
"""
import os
import struct
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_front_sensor_test as X         # noqa: E402
T = X.T

FAILS = []
REAL = bytes(T.REAL)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def gate(ch):
    b = bytearray(REAL)
    if ch: b[ch[0]:ch[0] + 4] = struct.pack('>f', ch[1])
    X.C = bytes(b)
    return X.start()


def centre(avg, target=1.0):
    m = X.M()
    m.b(0x94B1, 1); m.b(0x94B9, 0); m.b(0x94A4, 5)
    for a, v in ((0x9414, avg), (0x93F0, avg), (0x93EC, target), (0x9418, 0.0)): m.f(a, v)
    m.call(0x69D38)
    return round(m.gf(0x9418), 3)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x68096, 0x68480), (0x69158, 0x6A2E0), (0xC4910, 0xC493A), (0xC51A8, 0xC5244), (0x97740, 0x97894))
    report('I1', all(x[a:b] == REAL[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    ch = {'unchanged': None, 'speed 40 -> 250 km/h': (0xC51B0, 250.), 'rpm floor 1000 -> 9000': (0xC51B8, 9000.), 'air floor 10 -> 400 g/s': (0xC51C0, 400.), 'coolant 70 -> 130 C': (0xC51AC, 130.)}
    with Pool(5) as P: q = dict(zip(ch, P.map(gate, list(ch.values()))))
    report('A1', q['unchanged'] == 170 and all(v is None for k, v in q.items() if k != 'unchanged'), f'seconds until the swing starts (None = never): {q}')
    c = {a: centre(a) for a in (0.96, 0.98, 1.0, 1.02, 1.03)}
    report('B1', c[0.98] == c[1.0] == c[1.02] == 0 and abs(c[1.03] - .03) < .002 and abs(c[0.96] + .04) < .002, f'change of the centre by average lambda, target 1.00: {c}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
