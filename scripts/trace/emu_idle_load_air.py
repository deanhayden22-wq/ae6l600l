#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/idle_load_air_trace.txt -- the five load addends of the idle air ([8A50]), the learned minimum air
[345C] and the learning permit [8A20] against speed (Batch 11 row 40, corrections item 235).

    python3 scripts/trace/emu_idle_load_air.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  L1  permit [8A20]: standing warm idle against moving, pedal, cold
  G1  [8A8C]: the in-gear air is 0 with [65C5] = 1 (this car); it exists only with [65C5] = 0
  L2  [8A68]: power steering       L3  [8A5C]: air conditioning       L4  [8AC4]: lights, blower, defogger, fans, heater
  L5  [8A54]: idle target above its base
  M1  [3464]: the average learned at idle, what it needs
  M2  [345C]: one step per key-off
  H1  [8BD8]: the small speed-warmth term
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


class M:
    F = dict(rpm=0x6624, v=0x65FC, ect=0x6350, ect2=0x6354, fb=0x8998, tgt=0x895C)

    def __init__(s, **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for lo, hi in ((0x8A00, 0x8B80), (0x8BD0, 0x8C00), (0x3420, 0x3480), (0x65A8, 0x65D4), (0x8900, 0x8A00), (0x8780, 0x8800)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for a in (0x726C, 0x5BE3, 0x8E46, 0x8E0A, 0x8E0B, 0x8E98, 0x8F24, 0x61F4, 0x9705, 0x9741, 0x971C, 0x5E92, 0x6644, 0x5BE2): s.b(a, 0)
        for a in (0x73D8, 0x8434, 0x6634, 0x5E5C): s.f(a, 0.)
        s.b(0x65C5, 1); s.b(0x65C0, 1); s.b(0x6254, 1); s.w(0x67EC, 9000)
        for a in (0x3428, 0x3430, 0x3438, 0x345C, 0x3464): s.rec(a, 0.)
        s.set(dict(rpm=1000., v=0., ect=90., ect2=90., fb=0., tgt=1000.))
        s.set(kw)

    def rec(s, a, v):
        s.e.steps = 0; s.e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})

    def set(s, d):
        for k, v in d.items():
            if k in s.F: s.f(s.F[k], v)
            else: (s.f if k[0] == 'f' else s.w if k[0] == 'w' else s.b)(int(k[1:], 16), v)
        return s

    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a): return s.e.read(A(a), 1)
    def gf(s, a): return T.b2f(s.e.read(A(a), 4))

    def run(s, *fns, n=1):
        for _ in range(n):
            for x in fns:
                s.e.steps = 0; s.e.call(x)
        return s


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x53124, 0x53BD8), (0x54FD6, 0x553C4), (0xD61C0, 0xD61C4), (0xD6248, 0xD6264), (0xD6310, 0xD6330), (0xD663C, 0xD66F0), (0xAEC74, 0xAED20), (0xAEF18, 0xAEF54), (0xAEFC0, 0xAEFE4))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

warm = dict(b85D7=1, b8910=1, f87A0=2., f8434=0.)


def permit(**kw):
    m = M(**dict(warm, **kw)); hit = None
    for i in range(600):
        m.w(0x8912, 8 if i % 8 == 0 else 1); m.run(0x52644)
        if m.g(0x8A20) and hit is None: hit = i + 1
    return hit


p = {'standing idle': permit(), '0.9 km/h': permit(v=.9), '1.5 km/h': permit(v=1.5), '30 km/h': permit(v=30.), 'accelerator not released': permit(b85D7=0), '60 C': permit(ect=60.)}
report('L1', p['standing idle'] and p['0.9 km/h'] and not any(p[k] for k in list(p)[2:]), f'passes until [8A20] = 1: {p}')

rows = {}
for car in (1, 0):
    for t in (0., 90.):
        m = M(ect=t, b65C5=car); m.run(0x535A0, n=5); n0 = m.gf(0x8A8C); m.b(0x65C0, 0); m.run(0x535A0); a = m.gf(0x8A8C)
        m.run(0x535A0, n=1500); rows[(car, t)] = tuple(round(x, 2) for x in (n0, a, m.gf(0x8A8C)))
report('G1', rows[(1, 0.)] == rows[(1, 90.)] == (0, 0, 0) and rows[(0, 0.)][2] > 0, f'([65C5], coolant) -> [8A8C] (neutral, just in gear, 12 s later) {rows}')

ps = {}
for n, kw in (('off', {}), ('on', dict(b65BF=1)), ('on, 450 rpm', dict(b65BF=1, rpm=450.)), ('on, 30 C', dict(b65BF=1, ect=30.)), ('on, 2000 rpm', dict(b65BF=1, rpm=2000.))):
    m = M(**dict(dict(f6898=750.), **kw)); m.run(0x53228, n=20); ps[n] = round(m.gf(0x8A68), 2)
report('L2', ps['off'] == 0 and ps['on'] == .8 and ps['on, 450 rpm'] == 1.8, f'{ps}')
ac = [round(M(b5BE3=x, b65C3=y).run(0x531C4).gf(0x8A5C), 2) for x, y in ((0, 0), (1, 0), (1, 1))]
report('L3', ac == [0, 1.1, 1.1], f'([5BE3], [65C3]) (0,0) (1,0) (1,1) -> {ac}')
ld = {}
for n, kw in (('none', {}), ('lights', dict(b65C6=1)), ('blower', dict(b65C7=1)), ('defogger', dict(b65C8=1)), ('fan [8E0A]', dict(b8E0A=1)), ('both fans', dict(b8E0A=1, b8E0B=1)), ('all', dict(b65C6=1, b65C7=1, b65C8=1, b8E0A=1, b8E0B=1)), ('[8E46], 20 C', dict(b8E46=1, ect=20.)), ('[8E46], 90 C', dict(b8E46=1))):
    m = M(**kw); m.run(0x539B0, n=3); ld[n] = round(m.gf(0x8AC4), 2)
report('L4', ld['none'] == 0 and ld['all'] == .6, f'{ld}')
tg = {d: round(M(f8964=1000. + d, f8924=1000.).run(0x53124).gf(0x8A54), 2) for d in (-300., 0., 100., 400.)}
report('L5', tg[0.] == 0 and tg[100.] == .5, f'[8964] - [8924] rpm -> {tg}')


def learn(n=1500, **kw):
    m = M(**dict(dict(b8A20=1, b3470=1, f8A14=.5), **kw)); m.rec(0x3464, 0.)
    m.run(0x550EE, n=n); return round(m.gf(0x3464), 4), m.e.read(A(0x346C), 2)


b = learn(); q = {'no permit': learn(b8A20=0), 'feedback 0.2': learn(fb=.2), '50 s after start': learn(w67EC=6000), '70 C': learn(ect=70.)}
report('M1', b[1] == 5 and b[0] > 0 and all(v[1] == 0 for v in q.values()), f'12 s of permitted idle with [8A14] = 0.5 -> ([3464], count) {b}, so over 100 counts need 202 s; refused: {q}')
st = {}
for v3464, v0, cnt in ((.3, 1., 120), (-.3, 1., 120), (.05, 1., 120), (.3, 1., 90)):
    m = M(b3470=1); m.rec(0x345C, v0); m.rec(0x3464, v3464); m.e.steps = 0
    m.e.write(A(0x346C), 2, cnt); m.e.write(A(0x346E), 2, 0xFFFF ^ cnt); m.b(0x3471, 0xFE)
    m.b(0x8E98, 0); m.run(0x55062); m.b(0x8E98, 1); m.run(0x55062, n=3)
    st[(v3464, cnt)] = round(m.gf(0x345C) - v0, 3)
report('M2', st == {(.3, 120): .07, (-.3, 120): -.04, (.05, 120): 0, (.3, 90): 0}, f'([3464], count) at key-off -> step of [345C] {st}')


def warmth(v, n, ect=90.):
    m = M(v=v, ect=ect)
    for _ in range(n): m.w(0x8BF0, 249); m.run(0x552CE)
    return round(m.gf(0x8BDC), 1), round(m.gf(0x8BE8 - 16), 3)


h = {(v, n): warmth(v, n) for v, n in ((0., 60), (15., 60), (60., 10), (60., 60))}
report('H1', h[(0., 60)][1] == -.2 and h[(60., 60)][1] == .2, f'(km/h, 2 s steps) -> ([8BDC], [8BD8]) {h}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
