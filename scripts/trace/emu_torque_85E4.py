#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/torque_85E4_cruise_gate_trace.txt -- what [85E4] is, and what the cruise torque gate
means in pedal terms (Batch 9 row 24, corrections item 219).

    python3 scripts/trace/emu_torque_85E4.py          (about 40 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.  The chain harness (boot, inputs, one pass of 0x04F2FC) is
the one of emu_requested_torque.py.

  Q1  [85E4] == [8558] (the logged requested torque) on every pass of random pedal / speed histories
  Q2  the one thing that separates them: byte [8C54] = 1 caps [8558] and not [85E4]
  P1  the SET / CLEAR curves turned into pedal positions through the live pedal map, 20.19c / stock / 20.19e
  D1  cruise and non-cruise tables: where the two sides differ in each bin
"""
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

RNG = random.Random(219)
FAILS = []
BINS = dict(T.SHIPPED)
C = T.REAL
f = lambda b: struct.unpack('>f', struct.pack('>I', b))[0]
SPORT, SET, CLEAR = 0x0AF2D4, 0x0AF630, 0x0AF644


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


# Q1
n, worst, moved = 0, 0.0, 0
for nm, img in BINS.items():
    for _ in range(4):
        e = T.boot(img)
        rpm, ped, gear = RNG.uniform(1500, 5000), 0.0, RNG.choice((1, 2, 3, 4, 5, 6))
        for k in range(70):
            if RNG.random() < 0.12:
                ped = RNG.choice((0.0, RNG.uniform(1, 30), RNG.uniform(30, 100)))
            rpm = min(6300.0, max(900.0, rpm + RNG.uniform(-40, 40)))
            T.set_inputs(e, ped, rpm, 80.0, gear)
            T.one_pass(e)
            a, b = e.read_u32(0xFFFF85E4), e.read_u32(0xFFFF8558)
            n += 1
            moved += a != e.read_u32(0xFFFF85B8)
            worst = max(worst, abs(f(a) - f(b)))
report('Q1', worst == 0.0 and moved > 50, f'{n} passes of random pedal histories (3 bins): [85E4] == [8558] bit for bit on every one '
       f'({moved} of them mid-ramp, where both differ from the pedal map)')

e = T.boot(C)
T.set_inputs(e, 20.0, 3000.0, 80.0, 5)
for _ in range(60):
    T.one_pass(e)
e.write(0xFFFF8C54, 1, 1)
e.write(0xFFFF8C50, 4, T.f2b(50.0))
T.one_pass(e)
report('Q2', f(e.read_u32(0xFFFF8558)) == 50.0 and f(e.read_u32(0xFFFF85E4)) > 100, f'with byte [8C54] = 1 and a cap of 50: [8558] = '
       f'{f(e.read_u32(0xFFFF8558)):.1f}, [85E4] = {f(e.read_u32(0xFFFF85E4)):.1f}')


def pedal_for(img, tq, rpm):
    """lowest pedal (0.1 % steps) at which the map asks for tq or more."""
    lo, hi = 0, 1000                       # the map rises with pedal in this range
    while lo < hi:
        k = (lo + hi) // 2
        if f(T.lookup2(img, SPORT, T.f2b(k / 10), T.f2b(float(rpm)))) >= tq:
            hi = k
        else:
            lo = k + 1
    return lo / 10


ROWS = (1600, 2000, 2400, 2800, 3000, 3200, 3400, 3600)
ok = True
for nm, img in BINS.items():
    row = []
    for r in ROWS:
        s, c = (f(T.lookup1(img, x, T.f2b(float(r)))) for x in (SET, CLEAR))
        row.append(f'{r}: {s:.0f} = {pedal_for(img, s, r):.1f} % / {c:.0f} = {pedal_for(img, c, r):.1f} %')
        ok &= s <= c
    print(f'        {nm:7s} rpm: enter below / leave at -- ' + '; '.join(row))
report('P1', ok, 'entry and exit torque of the cruise gate as pedal positions')

import defs                                # noqa: E402
d = defs.load()
PAIRS = [(x, x.replace('Cruise', 'Non-Cruise')) for x in (
    'Target Throttle Plate Position Cruise (Requested Torque Ratio)', 'Base Timing Primary Cruise', 'Knock Correction Advance Max Cruise',
    'Intake Cam Advance Angle Cruise (AVCS)', 'Engine Load Compensation Cruise (MP)', 'CL Fueling Target Compensation Imm. Cruise (ECT)')]


def flat(v):
    return [y for x in v for y in flat(x)] if isinstance(v, (list, tuple)) or hasattr(v, 'tolist') else [float(v)]


for nm, img in BINS.items():
    out = []
    for a, b in PAIRS:
        x, y = flat(d.get(a).read(img)), flat(d.get(b).read(img))
        k = sum(p != q for p, q in zip(x, y))
        out.append(f'{a.split(" Cruise")[0]} {k}/{len(x)} cells, max {max(abs(p - q) for p, q in zip(x, y)):.2f}, axes '
                   + ('same' if [flat(z.read(img)) for z in d.get(a).axes if z.address] == [flat(z.read(img)) for z in d.get(b).axes if z.address]
                      else 'DIFFER'))
    print(f'        {nm:7s} ' + '; '.join(out))
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
