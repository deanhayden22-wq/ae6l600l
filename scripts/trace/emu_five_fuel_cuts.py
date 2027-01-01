#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/five_fuel_cuts_trace.txt -- the five cut sources beside the overrun ladder
(Batch 10 row 28, corrections item 223).

    python3 scripts/trace/emu_five_fuel_cuts.py          (about 50 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.  The callee 0x03D2FC (it merges the cut bytes into the injector
word [7D80]) is run for real in M1 and stubbed elsewhere.

  I1  code and constants are the same in the three bins
  P1  parked rev limit 0x03B810 + 0x03B8E6: time to the cut at a held engine speed, pedal down, car stopped
  P2  what arms it: pedal down, coolant >= 60, speed < 6 (or a suspect speed signal and neutral), no fault; and how it ends
  P3  the suspect-speed flag [7CD3]: two ways to set it, cleared by any speed of 1 or more
  S1  speed limiter 0x03BB6C: cuts only at 10,000 rpm or more
  K1  anti-theft cut 0x03BDF8: its truth table
  T1  throttle-fault cut 0x03BE70: none with the fault bytes clear; the limits with them set
  M1  each full-cut byte gives [7D80] = 0xFFFF through 0x03D2FC
"""
import itertools
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
BINS = {'20.19c': T.REAL, 'stock': T.STOCK, '20.19e': T.REV_E}
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


R = ((0x3B7C4, 0x3BD34), (0x3BDF8, 0x3C34A), (0x3D2FC, 0x3D45A), (0xCC51C, 0xCC534), (0xCC570, 0xCC5F0), (0xCBD96, 0xCBDA2), (0xCBC0B, 0xCBC0D))
report('I1', all(i[a:b] == C[a:b] for i in BINS.values() for a, b in R), 'code and constants identical in 20.19c, stock, 20.19e')


class M:
    def __init__(s, img=C, merge=False):
        s.e = T.machine(img)
        s.e.init[:] = b'\x01' * len(s.e.init)
        s.n = 0
        for x in (0x317C, 0x3190) + (() if merge else (0x3D2FC,)):
            s.e.stub(x, r0=0)

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def g(s, a): return s.e.read(A(a), 1)

    def run(s, a):
        s.e.steps = 0
        s.e.call(a)

    def tick(s, rpm, speed=0.0, load=0.3, ect=85.0, released=0, neutral=0, bad=()):
        """8 ms: 0x03B810; every eighth call also the 64 ms 0x03B8E6"""
        s.f(0x6624, rpm); s.f(0x65FC, speed); s.f(0x63F8, load); s.f(0x6350, ect)
        s.b(0x85D7, released); s.b(0x65C0, neutral)
        for a in (0x972E, 0x9704):
            s.b(a, int(a in bad))
        s.run(0x3B810)
        s.n += 1
        if s.n % 8 == 0:
            s.run(0x3B8E6)


def slow(m, rpm, limit, **k):
    """only the 64 ms part (the 8 ms part changes nothing while the speed is steady and no flag is armed)"""
    m.tick(rpm, **k)
    for i in range(limit):
        m.run(0x3B8E6)
        if m.g(0x7CD5) == 1:
            return (i + 1) * 0.064
    return None


ok, txt = True, []
for nm, img in BINS.items():
    for rpm, want in ((2599.0, None), (2600.0, 4688), (3999.0, 4688), (4000.0, 1094), (5599.0, 1094), (5600.0, 469), (6700.0, 469)):
        t = slow(M(img), rpm, 4750 if nm == '20.19c' else 1200)
        w = want if want and (nm == '20.19c' or want < 1200) else None
        ok &= t == (None if w is None else w * 0.064)
        if nm == '20.19c':
            txt.append(f'{rpm:.0f} rpm: {"never" if t is None else f"{t:.0f} s"}')
report('P1', ok, 'stopped, pedal down: ' + ', '.join(txt))

arm = {'normal': {}, 'pedal released': dict(released=1), 'coolant 59': dict(ect=59.0), 'speed 6': dict(speed=6.0), 'speed 5.9': dict(speed=5.9),
       'neutral': dict(neutral=1), 'throttle fault': dict(bad=(0x972E,)), 'speed-sensor fault': dict(bad=(0x9704,))}
got = {k: slow(M(), 5600.0, 480, **v) is not None for k, v in arm.items()}
ok = got == {'normal': True, 'pedal released': False, 'coolant 59': False, 'speed 6': False, 'speed 5.9': True, 'neutral': True,
             'throttle fault': False, 'speed-sensor fault': False}
m = M()
slow(m, 5600.0, 480)
seq = []
for rpm in (2000.0, 1500.0, 1300.0, 1249.0, 1400.0, 1500.0):
    m.f(0x6624, rpm); m.run(0x3B8E6); seq.append(m.g(0x7CD5))
m.b(0x85D7, 1); m.f(0x6624, 2000.0); m.run(0x3B8E6); seq.append(m.g(0x7CD5))
ok &= seq == [1, 1, 1, 0, 0, 1, 0]
report('P2', ok, f'cut armed: {[k for k, v in got.items() if v]}; not: {[k for k, v in got.items() if not v]}; once cut, fuel at 1249 rpm, cut again at 1500, over at pedal release')

m = M()
n1 = next(i + 1 for i in range(300) if (m.tick(1500.0, load=0.5), m.g(0x7CD3))[1] == 1)
q = []
for k in (dict(rpm=1500.0, load=0.45), dict(rpm=999.0, load=0.5), dict(rpm=2000.0, load=0.5), dict(rpm=1500.0, load=0.5, neutral=1), dict(rpm=1500.0, load=0.5, speed=1.0)):
    m2 = M()
    for _ in range(300):
        m2.tick(**k)
    q.append(m2.g(0x7CD3))
m3 = M()
for _ in range(300):
    m3.tick(3000.0, speed=80.0)
a0 = m3.g(0x7CD3)
for _ in range(130):
    m3.tick(3000.0, speed=0.0)
a1 = m3.g(0x7CD3)
for _ in range(300):
    m3.tick(3000.0, speed=0.0)
a2 = m3.g(0x7CD3)
m3.tick(3000.0, speed=1.0)
report('P3', n1 == 125 and q == [0] * 5 and (a0, a1, a2, m3.g(0x7CD3)) == (0, 1, 1, 0),
       f'suspect-speed flag: {n1} calls (1.0 s) at 1000-2000 rpm, load >= 0.46, in gear, speed 0; or speed 80 -> 0 within a second at 3000 rpm; cleared at speed 1')

hits = []
for img in BINS.values():
    for spd, rpm, vf, cf, n65 in itertools.product((0.0, 200.0, 504.0, 511.0), (3000.0, 7000.0, 9999.0, 10000.0), (0, 1), (0, 1), (0, 1)):
        m = M(img)
        m.b(0x7CE6, 255)
        m.f(0x65FC, spd); m.f(0x6624, rpm); m.f(0x620C, 2000.0); m.b(0x9704, vf); m.b(0x971C, cf); m.b(0x65C5, n65)
        for _ in range(6):
            m.run(0x3BB6C)
        if any(m.g(a) for a in (0x7CE1, 0x7CE2, 0x7CE3, 0x7CE4, 0x7CE5)):
            hits.append((spd, rpm, vf, cf))
report('S1', hits and min(h[1] for h in hits) == 10000.0 and all(h[0] >= 510 or h[2] or h[3] for h in hits),
       f'speed limiter: {len(hits)} of 384 cases cut, all at 10,000 rpm (510 km/h or a speed / network fault)')

bad = 0
m = M()
for c, k8, k9, kA, x, y in itertools.product((0, 1), repeat=6):
    for a, v in ((0x33F4, c), (0x69A8, k8), (0x69A9, k9), (0x69AA, kA), (0x83AD, x), (0x840C, y)):
        m.b(a, v)
    m.run(0x4E818)
    g = m.e.R[0] & 0xFF
    m.run(0x3BDF8)
    want = 1 if kA == 0 else 0 if k8 == 0 else int(c == 1 or (g == 1 and k9 == 0) or (y == 1 and k9 == 1))
    bad += m.g(0x7CF4) != want
report('K1', bad == 0, f'anti-theft cut [7CF4]: 64 input combinations, {bad} wrong')

FB = (0x9741, 0x973B, 0x972C, 0x972D, 0x972F, 0x973C, 0x9740)


def limp(faults, rpm, pedal=10.0, plate=30.0):
    m = M()
    for a in FB:
        m.b(a, int(a in faults))
    m.f(0x6624, rpm); m.f(0x64D8, pedal); m.f(0x62DC, plate)
    for _ in range(4):
        m.run(0x3BE70)
    return sum(m.g(a) for a in range(0x7CF9, 0x7CFE))


none = max(limp((), r, p) for r in range(500, 7500, 500) for p in (0.0, 20.0, 50.0, 100.0))
first = {}
for nm, fl, kw in (('[9741]', (0x9741,), {}), ('[973C] and plate over 22.75', (0x973C,), {}), ('[973C] and plate under', (0x973C,), dict(plate=20.0)),
                   ('[973B] pedal 0-34', (0x973B,), dict(pedal=10.0)), ('[973B] pedal 35-68', (0x973B,), dict(pedal=50.0)), ('[973B] pedal 69+', (0x973B,), dict(pedal=80.0))):
    first[nm] = [next((r for r in range(500, 7100, 100) if limp(fl, r, **kw) >= n), None) for n in (1, 5)]
report('T1', none == 0 and first['[9741]'][1] == 3000 and first['[973C] and plate over 22.75'][1] == 1000,
       'throttle-fault cut: nothing without a fault; first rpm with (some, all) cut bytes: ' + '; '.join(f'{k} {v}' for k, v in first.items()))

ok = True
for a in (0x7CD5, 0x7CF4, 0x7CE8, 0x7CB8, 0x7CBC):
    m = M(merge=True)
    m.run(0x3D2FC)
    z = m.e.read(A(0x7D80), 2)
    m.b(a, 1)
    m.run(0x3D2FC)
    ok &= m.e.read(A(0x7D80), 2) == 0xFFFF and z == 0
report('M1', ok, '[7CD5], [7CF4], [7CE8], [7CB8], [7CBC]: each alone sets [7D80] = 0xFFFF')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
