#!/usr/bin/env python3
"""Sensor readings and their first filters (plan row 146, item 340).

Item 200 (emu_lag_filter_sites.py) already ran the lag of every channel.  This adds the pedal spike filter, the voltage windows
that decide "sensor out of range", the intake air cells the maps read, and the fuel pump output word.
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok_all = True
def check(n, ok, t):
    global ok_all; ok_all &= bool(ok); print(f"{n:<3} {'PASS' if ok else 'FAIL'}  {t}")

R = [(0x56F4, 0x5736), (0x5834, 0x594C), (0x57DA, 0x5806), (0x5980, 0x59EC), (0x5A20, 0x5A62), (0x7FDC, 0x80EC), (0x812C, 0x8196),
     (0x81C8, 0x8236), (0xC5FC, 0xC64E), (0xD4FC, 0xD592), (0x1F97C, 0x1FA4A), (0x58800, 0x588F0), (0xC0094, 0xC0095), (0xD8AC2, 0xD8ACA), (0xD8AE8, 0xD8AF0)]
same = all(b[a:z] == C[a:z] for b in BINS.values() for a, z in R)
check('I1', same, 'code and constants are the same in every bin compared')

u = lambda a: struct.unpack('>H', C[a:a+2])[0]
v = lambda n: round(n*5/65536, 3)

# P1: pedal channels
def pedal():
    e = T.machine(C); e.call(0x58800)
    for a in (0x4036, 0x4038): e.write(A(a), 2, 0x4000)
    e.call(0x5834); e.call(0x5840); return e
e = pedal(); hist = []
for raw in (0x4000, 0x7000, 0xFFF0, 0xFFF0, 0xFFF0, 0x4000, 0x0010, 0x4100):
    e.write(A(0x4036), 2, raw); e.call(0x5840); hist.append(round(T.b2f(e.read(A(0x4118), 4)), 3))
check('P1', hist[0] == 8.25 == hist[5] == hist[6] and hist[1] > 14 and hist[1] == hist[2] == hist[3] and hist[4] > 32,
      f'pedal 1 value (6.6 per volt) for good, step, 3 x too high, good, 1 x too low, good: {hist}')
hi, lo = [u(0xD8AC2), u(0xD8AC6)], [u(0xD8AC4), u(0xD8AC8)]
def judge(ch, raw):
    e = pedal(); e.write(A(0x4036 + 2*ch), 2, raw); e.call(0x5900, regs={4: ch}); return e.R[0] & 0xFF
r = [(judge(c, hi[c]), judge(c, hi[c]-1), judge(c, lo[c]), judge(c, lo[c]-1)) for c in (0, 1)]
check('P2', all(x == (1, 0, 0, 2) for x in r), f'pedal windows, volts: pedal 1 {v(lo[0])}..{v(hi[0])}, pedal 2 {v(lo[1])}..{v(hi[1])}; 1 = too high, 2 = too low')

# J1: intake air window
def j(raw):
    e = T.machine(C); e.write(A(0x412C), 2, raw); e.call(0x59C0); return e.R[0] & 0xFF
a, b = u(0xD8A8C), u(0xD8A8E)
check('J1', (j(a), j(a-1), j(b), j(b-1)) == (1, 0, 0, 2) or (j(a), j(a-1)) == (1, 0), f'intake air sensor window {v(b)}..{v(a)} V: at/above high {j(a)}, inside {j(a-1)}, at low {j(b)}, below {j(b-1)}')

# T1: intake air step through both functions, 128 ms passes
def temp(vv):
    return round(vv*65536/5)
e = T.machine(C)
e.stub(0x2F8EA, r0=0); e.stub(0x297C0, r0=0)
e.write(A(0x4060), 2, temp(3.0)); e.write(A(0x412C), 2, temp(3.0)); e.call(0x5980); e.call(0x1F97C)
f = lambda a: T.b2f(e.read(A(a), 4))
t0 = f(0x6364); e.write(A(0x4060), 2, temp(2.0)); out = []
for i in range(40): e.call(0x5980); e.call(0x1F97C); out.append(f(0x6364))
end = out[-1]; n = next(i for i, x in enumerate(out) if abs(x-end) < 0.1*abs(t0-end)) + 1
check('T1', abs(out[0]-t0) < abs(end-t0)*0.35 and 4 <= n <= 12, f'intake air {t0:.1f} -> {end:.1f} C after a sensor step: 90 % there after {n} passes of 128 ms = {n*0.128:.2f} s')
e = T.machine(C); e.stub(0x2F8EA, r0=0); e.stub(0x297C0, r0=1); e.write(A(0x4060), 2, temp(2.0)); e.write(A(0x412C), 2, temp(2.0)); e.call(0x5980); e.call(0x1F97C)
check('T2', T.b2f(e.read(A(0x6364), 4)) == 20.0, 'intake air with a sensor fault reads 20.0 C')

# B1: battery and pressure: no filter
e = T.machine(C); e.write(A(0x402C), 2, 0); e.call(0x5A20); e.write(A(0x402C), 2, round(14/20*65536)); e.call(0x5A20); bv = T.b2f(e.read(A(0x4130), 4))
e.write(A(0x402E), 2, 0); e.call(0x56F4); e.write(A(0x402E), 2, round(2.788*65536/5)); e.call(0x56F4); p = T.b2f(e.read(A(0x4108), 4))
check('B1', abs(bv-14) < .01 and abs(p-760) < .2, f'battery {bv:.2f} V and air pressure {p:.1f} mmHg at 2.788 V: both take the full step in one pass')
print('ALL PASS' if ok_all else 'FAILED'); sys.exit(not ok_all)
