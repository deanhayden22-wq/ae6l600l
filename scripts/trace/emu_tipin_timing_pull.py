#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/tipin_timing_pull_trace.txt -- the timing pulled just after the pedal is pressed
(Batch 10 row 29, corrections item 224).

    python3 scripts/trace/emu_tipin_timing_pull.py          (about 15 s)

Runs the ROM's own chain in the order of 0x04907C: 0x041EEE, 0x04209A, 0x042368, 0x04248C, 0x042506, with 0x0429D2.  Its output is
[805C], a term of the timing sum (item 128).  Reference bin 20.19c; also stock and 20.19e.

  I1  code, constants and tables are the same in the three bins
  W1  the window bit (bit 0 of [8075]): 88 calls after [64F5] falls, and each condition that closes it
  R1  the trigger in 0x04209A: engine speed over its own lagged value by 22 rpm under 3000 rpm, 50 from 3000
  G1  depth by gear, deepest case
  G2  the first pull by gear, rpm and peak plate movement [62F4]; later pulls while armed are smaller
  N1  no pull without a quick plate opening, without a speed rise, or in gear code 6
  L1  a logged press (11-20 log0001, t = 928.92 s) replayed: pull in the same place and of the same size
"""
import bisect
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
BINS = {'20.19c': T.REAL, 'stock': T.STOCK, '20.19e': T.REV_E}
C = T.REAL
CHAIN = (0x41EEE, 0x4209A, 0x42368, 0x4248C, 0x42506, 0x429D2)
GEAR = (13.416, 18.048, 23.545, 32.543)        # tune's gear thresholds, km/h per 1000 rpm (item 107)
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    def __init__(s, img=C, **k):
        s.e = T.machine(img)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        v = dict(rpm=2000.0, speed=50.0, ect=85.0, lim=1.0, neutral=0, gear=3, released=1, rising=1, b=0.0)
        v.update(k)
        s.b(0x65C5, 1); s.b(0x6254, 0)
        s.set(**v)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def gf(s, a): return struct.unpack('>f', struct.pack('>I', s.e.read(A(a), 4)))[0]

    def set(s, **k):
        for n, v in k.items():
            if n in ('neutral', 'gear', 'released', 'rising'):
                s.b({'neutral': 0x65C0, 'gear': 0x6810, 'released': 0x64F5, 'rising': 0x64F4}[n], v)
            else:
                s.f({'rpm': 0x6624, 'speed': 0x65FC, 'ect': 0x6350, 'lim': 0x73E8, 'b': 0x62F4, 'plate': 0x62DC}[n], v)

    def go(s, fns=CHAIN):
        for x in fns:
            s.e.steps = 0
            s.e.call(x)
        return s.gf(0x805C)


R = ((0x41EEE, 0x42A30), (0xD2C2C, 0xD2CA8), (0xD29CE, 0xD29D8), (0x1F5F2, 0x1F626), (0xD3E00, 0xD4000), (0xAB058, 0xAB074), (0xADE44, 0xADF5C), (0xD34B0, 0xD3700))
report('I1', all(i[a:b] == C[a:b] for i in BINS.values() for a, b in R), 'code, constants and tables identical in 20.19c, stock and 20.19e')


def window(**k):
    m = M(**{**dict(released=1), **k})
    for _ in range(3):
        m.go((0x41EEE,))
    m.set(released=0)
    n = 0
    for _ in range(130):
        m.go((0x41EEE,))
        n += m.e.read(A(0x8075), 1) & 1
    return n


w = {nm: window(**k) for nm, k in {'normal': {}, 'rpm 600': dict(rpm=600.0), 'rpm 599': dict(rpm=599.0), 'rpm 6000': dict(rpm=6000.0), 'speed 4': dict(speed=4.0),
     'speed 3.9': dict(speed=3.9), 'speed 201': dict(speed=201.0), 'coolant -1': dict(ect=-1.0), 'neutral': dict(neutral=1), '[73E8] 1.26': dict(lim=1.26)}.items()}
m = M()
for _ in range(20):
    m.go((0x41EEE,))
open_ = [k for k, v in w.items() if v == 88]
report('W1', open_ == ['normal', 'rpm 600', 'speed 4'] and all(v in (0, 88) for v in w.values()) and m.e.read(A(0x8075), 1) & 1 == 0,
       f'window = 88 calls (0.7 s) for {open_}; 0 for {[k for k, v in w.items() if v == 0]}; closed while released')


def trig(rpm, step):
    """step the speed once after the window opens; True if the over-speed bit 0x4000 comes on"""
    m = M(rpm=rpm)
    for _ in range(3):
        m.go()
    m.set(released=0, b=5.0)
    for _ in range(3):
        m.go()
    m.set(rpm=rpm + step)
    m.go()
    return bool(m.e.read(A(0x8080), 2) & 0x4000)


th = {r: next((s for s in range(1, 90) if trig(r, s)), None) for r in (1500.0, 2900.0, 3000.0, 4500.0)}
# after one call the lagged value has already moved 0.2 of the step: step * 0.8 over it
report('R1', th == {1500.0: 28, 2900.0: 28, 3000.0: 63, 4500.0: 63}, f'smallest one-call speed step that triggers: {th} rpm (x 0.8 = 22 and 50 over the lagged speed)')


def press(rise, gear=3, rpm=2000.0, b=5.0, img=C, n=130):
    m = M(img, rpm=rpm, gear=gear)
    for _ in range(3):
        m.go()
    o = []
    for i in range(n):
        m.set(released=0, rpm=rpm + rise * i * 0.008, b=b if 2 <= i < 5 else min(b, 0.6))
        o.append(m.go())
    return o


d = {g: min(press(1000.0, g)) for g in (1, 2, 3, 4, 5, 6)}
ln = sum(v < -1 for v in press(1000.0, 3))
report('G1', [round(d[g], 1) for g in (1, 2, 3, 4, 5, 6)] == [-30.6, -24.5, -24.5, -18.4, -12.2, 0.0] and all(min(press(1000.0, 3, img=i, n=20)) < -20 for i in BINS.values()),
       'speed rising 1000 rpm/s from 2000: deepest ' + ', '.join(f'gear {g} {v:.1f}' for g, v in d.items()) + f' deg; {ln} of 88 calls pulled in gear 3')


def pulls(gear, b, rpm=2000.0, rise=1000.0, n=60, shape=None):
    """[62F4] held at b from the press on; the depth of each separate pull, in order"""
    m = M(rpm=rpm, gear=gear)
    for _ in range(3):
        m.go()
    o, prev = [], 0.0
    for i in range(n):
        m.set(released=0, rpm=shape(i) if shape else rpm + rise * i * 0.008, b=b)
        v = m.go()
        if v < -1 <= prev:
            o.append(round(v, 1))
        prev = v
    return o


def bumps(i):          # speed rises, dips and rises again inside one window
    seg, k = divmod(i, 12)
    return 2000.0 + seg * 40 + (k * 12 if k < 8 else 96 - (k - 8) * 30)


f1 = {b: [pulls(g, b)[0] for g in (1, 2, 3, 4, 5)] for b in (1.6, 5.0, 12.5, 50.0)}
hi = [pulls(g, 1.6, rpm=3500.0, rise=2500.0)[0] for g in (1, 2)]
rep = {g: pulls(g, 1.6, n=88, shape=bumps) for g in (1, 2)}
report('G2', f1 == {1.6: [-29.6, -23.7, -23.7, -17.8, -11.9], 5.0: [-26.3, -21.0, -21.0, -15.8, -10.5], 12.5: [-18.9, -15.1, -15.1, -11.3, -7.6],
                    50.0: [-18.9, -15.1, -15.1, -11.3, -7.6]} and hi == [-23.7, -23.7] and rep == {1: [-29.6, -17.8, -5.9], 2: [-23.7, -11.9]},
       f'first pull, gears 1..5, by [62F4] held: {f1}; from 3500 rpm gears 1, 2: {hi}; speed dipping and rising again: {rep}')
no = {'slow plate': min(press(1000.0, b=1.5)), 'speed flat': min(press(0.0)), 'speed +300/s': min(press(300.0)), 'speed falling': min(press(-1000.0)), 'gear 6': d[6],
      'at 3200, +1000/s': min(press(1000.0, rpm=3200.0))}
report('N1', all(v == 0 for v in no.values()), 'no pull: ' + ', '.join(no))

LOG = (
      -0.28, 3064.75, 38.5, 9.4, 23.0, -0.24, 3007.0, 38.5, 9.4, 22.5, -0.2, 2939.25, 38.5, 9.4, 21.5, -0.16, 2873.75, 38.5, 9.0, 21.0, -0.12, 2802.5, 38.5, 9.0, 20.0,
      -0.08, 2735.5, 38.5, 9.0, 20.0, -0.04, 2673.75, 38.5, 9.0, 20.0, 0.0, 2614.5, 38.5, 9.0, 20.0, 0.04, 2588.0, 38.5, 12.2, 20.5, 0.08, 2562.25, 38.5, 18.8, 21.5,
      0.12, 2564.5, 37.9, 21.2, 22.0, 0.16, 2676.75, 37.9, 21.2, 11.0, 0.2, 2668.25, 37.9, 20.4, 6.5, 0.24, 2560.75, 38.5, 20.4, 21.5, 0.28, 2505.75, 38.5, 18.8, 21.0,
      0.32, 2451.75, 38.5, 17.3, 21.0, 0.36, 2379.0, 38.5, 16.9, 21.5, 0.4, 2356.25, 38.5, 16.9, 21.5, 0.44, 2399.75, 38.5, 16.5, 22.5, 0.48, 2395.0, 38.5, 16.1, 19.5,
      0.52, 2363.0, 38.5, 16.1, 23.5, 0.56, 2372.5, 38.5, 15.3, 24.0, 0.6, 2414.75, 38.5, 15.3, 24.5, 0.64, 2383.5, 38.5, 15.3, 24.5, 0.68, 2371.5, 38.5, 14.9, 25.0,
      0.72, 2420.75, 38.5, 14.1, 25.5, 0.76, 2390.75, 38.5, 13.7, 25.5, 0.8, 2381.5, 38.5, 13.7, 26.0, 0.84, 2403.75, 38.5, 13.7, 26.5)
rows = [LOG[i:i + 5] for i in range(0, len(LOG), 5)]
ts = [r[0] for r in rows]
m = M(C)
t, out = ts[0] + 0.001, []
while t < 0.8:
    j = max(1, bisect.bisect_left(ts, t))
    a, b = rows[j - 1], rows[j]
    u = (t - a[0]) / (b[0] - a[0])
    rpm, mph, thr = (a[k] + (b[k] - a[k]) * u for k in (1, 2, 3))
    kmh = mph * 1.609344
    m.set(rpm=rpm, speed=kmh, plate=thr * 0.84, released=int(t < 0), gear=1 + sum(kmh / rpm * 1000 >= x for x in GEAR))
    out.append((t, m.go((0x1F5F2,) + CHAIN)))
    t += 0.008
pull = [x for x, v in out if v < -5]
seen = [r[0] for r in rows if 0 <= r[0] < 0.4 and r[4] < 15]
lv = min(v for x, v in out)
report('L1', pull and abs(pull[0] - seen[0]) < 0.06 and abs(pull[-1] - seen[-1]) < 0.06,
       f'log: timing low at {seen[0]:.2f}..{seen[-1]:.2f} s after the press, 22 -> 6.5 deg; ROM replay: {pull[0]:.2f}..{pull[-1]:.2f} s, {lv:.1f} deg')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
