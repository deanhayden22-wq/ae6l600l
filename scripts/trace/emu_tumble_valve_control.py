#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/tumble_valve_control_trace.txt -- the second machine behind the cruise decision is the
tumble-valve (TGV) motor control (Batch 10 row 27, corrections item 222).

    python3 scripts/trace/emu_tumble_valve_control.py          (about 40 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.  The ROM's own init 0x06081C and task call 0x060568 run pass by
pass; the motor output 0x0133D8 is caught at its entry and drives a toy valve (0 = low stop, 100 = high stop, 0.3 s end to end
above 10 % duty), whose position goes back in as [6458] / [645C] and as sensor volts [6468] / [646C].

  I1  code, tables and constants are the same in the three bins
  S1  start: coolant between -40 and 120 picks the low stop first ([90C1] = 0), outside it the high stop
  V1  cruise flag on -> motor sign negative, valve goes to 0; off -> positive, valve goes to 100
  V2  time order: duty while travelling and once the timers end
  M1  the map ratio [90A8] and the valve move together: both within about 1 s of the flag
  D1  final duty = [9094] * T(battery, coolant), limited to 100, sign by [90BB]
  F1  valve faults [9715] / [9716] / [9717] stop or park the motor, and do NOT stop the cruise flag or the map ratio
"""
import multiprocessing
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import desc_types as D                    # noqa: E402
import emu_requested_torque as T          # noqa: E402

RNG = random.Random(222)
FAILS = []
BINS = {'20.19c': T.REAL, 'stock': T.STOCK, '20.19e': T.REV_E}
C = T.REAL
b2f = lambda b: struct.unpack('>f', struct.pack('>I', b))[0]
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


R = ((0x60568, 0x60608), (0x6081C, 0x61496), (0x133D8, 0x13422), (0xD9AC4, 0xD9B54), (0xAF5E0, 0xAF6D8))
same = all(img[a:b] == C[a:b] for img in BINS.values() for a, b in R)
same &= all(D.read_table(i, x)['values'] == D.read_table(C, x)['values'] for i in BINS.values() for x in (0xAF5E0, 0xAF5F4, 0xAF608, 0xAF61C, 0xAF6BC))
report('I1', same, 'code, constants and tables identical in 20.19c, stock, 20.19e')


class Car:
    def __init__(s, img, ect=85.0, pos=100.0, batt=14.0):
        e = s.e = T.machine(img)
        e.init[:] = b'\x01' * len(e.init)
        e.steps = 0
        s.pos, s.duty, s.batt, s.ect = pos, 0.0, batt, ect
        for a, v in ((0x21AC, 1.0), (0x21B4, 1.0), (0x21BC, 4.0), (0x21C4, 4.0), (0x217C, ect)):
            s.f(a, v)
        s.b(0x21CC, 1)
        s.f(0x6350, ect)
        s.b(0x65C5, 1)
        for x in (0x317C, 0x3190, 0xDCE4, 0xBDBCC):
            e.stub(x, r0=0)
        e.stub(0x133D8, fn=lambda m: setattr(s, 'duty', b2f(m.FR[4]) if isinstance(m.FR[4], int) else m.FR[4]))
        e.call(0x6081C)

    def f(s, a, v=None):
        if v is None:
            return b2f(s.e.read(A(a), 4))
        s.e.write(A(a), 4, T.f2b(v))

    def b(s, a, v=None):
        if v is None:
            return s.e.read(A(a), 1)
        s.e.write(A(a), 1, v)

    def step(s, torque=20.0, rpm=2000.0, maf=15.0, speed=90.0, faults=()):
        s.f(0x6350, s.ect); s.f(0x6364, 30.0); s.f(0x6624, rpm); s.f(0x63C4, maf); s.f(0x65FC, speed)
        s.f(0x85E4, torque); s.f(0x4130, s.batt); s.b(0x65BD, 1); s.b(0x65C5, 1)
        for a in (0x9715, 0x9716, 0x9717):
            s.b(a, int(a in faults))
        for a in (0x6458, 0x645C):
            s.f(a, s.pos)
        for a in (0x6468, 0x646C):
            s.f(a, 1.0 + 0.03 * s.pos)
        s.e.steps = 0
        s.e.call(0x60568)
        if abs(s.duty) > 0.10:
            s.pos = min(100.0, max(0.0, s.pos + (2.7 if s.duty > 0 else -2.7)))


ok = True
for img in BINS.values():
    for ect, want in ((-45.0, 1), (-39.0, 0), (20.0, 0), (85.0, 0), (119.0, 0), (121.0, 1)):
        c = Car(img, ect)
        ok &= c.b(0x90C1) == want and c.b(0x90BB) == want
        for _ in range(60):
            c.step(torque=500.0)
        ok &= c.pos == (100.0 if want else 0.0)
report('S1', ok, 'start: coolant -40 to 120 -> low stop first, else high stop (18 starts)')

def valve_run(nm):
    okv = okm = True
    img = BINS[nm]
    c = Car(img)
    for _ in range(800):
        c.step(torque=500.0)
    okv &= c.b(0x90BE) == 0 and c.pos == 100.0 and c.f(0x90A8) == 1.0
    hold_open = c.duty
    k = 0
    while c.b(0x90BE) == 0 and k < 600:
        c.step(); k += 1
    seq, tp, tw = [], None, None
    for i in range(700):
        c.step()
        if i in (0, 60, 600):
            seq.append(round(100 * c.duty, 1))
        tp = i if tp is None and c.pos == 0.0 else tp
        tw = i if tw is None and c.f(0x90A8) == 0.0 else tw
    okv &= c.pos == 0.0 and seq[0] < 0
    c.step(torque=500.0)
    okv &= c.b(0x90BE) == 0
    seq2, up, uw = [], None, None
    for i in range(700):
        c.step(torque=500.0)
        if i in (0, 60, 640):
            seq2.append(round(100 * c.duty, 1))
        up = i if up is None and c.pos == 100.0 else up
        uw = i if uw is None and c.f(0x90A8) == 1.0 else uw
    okv &= c.pos == 100.0 and seq2[0] > 0
    okm &= max(tp, tw, up, uw) < 130
    return okv, okm, ((k, seq, seq2, tp, tw, up, uw, round(100 * hold_open, 1)))


POOL = multiprocessing.get_context('fork').Pool(4)
VR = POOL.map_async(valve_run, list(BINS), chunksize=1)
res = VR.get()
okv, okm, txt = all(r[0] for r in res), all(r[1] for r in res), [r[2] for r in res]
report('V1', okv, 'cruise flag on: motor negative, valve to 0; off: motor positive, valve to 100')
report('V2', all(t == txt[0] for t in txt), f'motor duty % at pass 0 / 60 / 600+: closing-side {txt[0][1]}, opening-side {txt[0][2]}')
report('M1', okm, f'passes (8 ms) from the flag to the end: on: valve {txt[0][3]}, map ratio {txt[0][4]}; off: valve {txt[0][5]}, ratio {txt[0][6]}')

worst = n = 0
for img in BINS.values():
    c = Car(img)
    t = D.read_table(img, 0xAF6BC)
    e2 = T.machine(img)
    e2.init[:] = b'\x01' * len(e2.init)
    for _ in range(300):
        batt, ect, v, sgn = RNG.uniform(9, 17), RNG.uniform(-30, 110), RNG.uniform(0, 90), RNG.randrange(2)
        c.f(0x4130, batt); c.f(0x90E0, ect); c.f(0x9094, v); c.b(0x90BB, sgn); c.b(0x90BA, 0)
        c.e.steps = 0
        c.e.call(0x6089C)
        e2.steps = 0
        e2.call(0xBE8E4, regs={4: 0xAF6BC}, fregs={4: ect, 5: batt})
        m = b2f(e2.FR[0]) if isinstance(e2.FR[0], int) else e2.FR[0]
        want = min(v * m, 100.0) / 100 * (1 if sgn else -1)
        worst = max(worst, abs(c.duty - want))
        n += 1
report('D1', worst < 1e-4, f'{n} random points, output within {worst:.6f} of [9094] * table / 100 with the sign of [90BB]')

def fault_run(fault):
    c = Car(C)
    for _ in range(500):
        c.step(torque=500.0)
    for _ in range(500):
        c.step(faults=(fault,))
    on = (c.b(0x90BE), round(c.f(0x90A8), 3), round(100 * c.duty, 1))
    for _ in range(160):
        c.step(torque=500.0, faults=(fault,))
    off = (c.b(0x90BE), round(c.f(0x90A8), 3), round(100 * c.duty, 1))
    return on[:2] == (1, 0.0) and off[:2] == (0, 1.0) and on[2] == off[2], f'[{fault:X}] motor {on[2]} %'


POOL2 = multiprocessing.get_context('fork').Pool(3)
FR_ = POOL2.map(fault_run, (0x9715, 0x9716, 0x9717), chunksize=1)
ok, note = all(a for a, _ in FR_), [b for _, b in FR_]
report('F1', ok, 'valve fault: maps still switch both ways, motor fixed: ' + ', '.join(note))
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
