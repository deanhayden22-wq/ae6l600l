#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/start_hold_6620_trace.txt -- start hold [6620] / [65F5] and the spark gate [82B4]
(Batch 12 row 46, corrections item 241).

    python3 scripts/trace/emu_start_hold_6620.py          (a few seconds)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  H1  which kept bytes start the hold
  H2  hold after a normal key-on: ends when the throttle motor has reached its target
  H3  hold after a remembered throttle fault: 5 s, or until all throttle monitors have passed
  H4  a throttle code ends the hold at once
  G1  [82B4] (spark) equals [7CF4] (fuel) for every input
"""
import itertools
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
    def __init__(s, **k):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init); s.v = {}
        s.v = dict(c1=0, c2=0); s.e.stub(0x29B10, fn=lambda m: m.R.__setitem__(0, s.v['c1'])); s.e.stub(0x29B20, fn=lambda m: m.R.__setitem__(0, s.v['c2']))
        for a in (0x6FFC, 0x46BCC, 0x3D2FC): s.e.stub(a, r0=0)
        for a in range(0x9700, 0x9800, 4): s.e.write(A(a), 4, 0)
        for a in range(0x8C90, 0x8CF0, 4): s.e.write(A(a), 4, 0)
        for a in (0x2220, 0x2222): s.e.write(A(a), 2, 0 if a == 0x2220 else 0xFFFF)
        for a, v in ((0x212C, 1), (0x2504, 0), (0x3474, 1), (0x3670, 0), (0x366C, 1), (0x65E9, 0), (0x6620, 9)): s.b(a, k.get('k%04X' % a, v))
        s.f(0x8CE0, 0.); s.f(0x44B4, 0.)

    def b(s, a, v): s.e.write(A(a), 1, v)
    def f(s, a, v): s.e.write(A(a), 4, T.f2b(v))
    def g(s, a): return s.e.read(A(a), 1)
    def call(s, x): s.e.steps = 0; s.e.call(x); return s

    def start(s): return s.call(0x231C2).call(0x6FC70).call(0x6FC56)

    def tick(s, n, every=None):
        """n passes of 4 ms; the hold function runs every second pass. Returns the time the hold ended, or None."""
        for i in range(n):
            s.call(0x70006); s.call(0x22E8A)
            if i % 2: s.call(0x23120)
            if every: every(i)
            if s.g(0x6620) == 0: s.call(0x22E8A); return round(.004 * (i + 1), 3)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x23120, 0x23270), (0x22E8A, 0x22EB4), (0x46B54, 0x46BCC), (0x3BDF8, 0x3BE70), (0x70006, 0x70188), (0xC305A, 0xC305E), (0xC31E4, 0xC31E8), (0xD61F4, 0xD61F6))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
h = {}
for n, k in (('nothing kept', {}), ('[2504]=1', dict(k2504=1)), ('[2504]=1, no completed key-off', dict(k2504=1, k366C=0)), ('[212C]=0', dict(k212C=0)), ('[3474]=0', dict(k3474=0)), ('[3670]=1', dict(k3670=1))):
    m = M(**k).start(); h[n] = (m.g(0x6620), m.e.read(A(0x2220), 2), m.g(0x973F), m.g(0x2504))
report('H1', h['nothing kept'][0] == 0 and all(h[n][0] == 1 for n in ('[2504]=1', '[212C]=0', '[3474]=0')), f'kept state -> ([6620], word [2220], [973F], [2504]) {h}')


def held(ok_at, monitors=0, code_at=None, **k):
    m = M(**k).start()
    if '[212C]' and k.get('k212C') == 0: m.b(0x212C, 1)
    m.b(0x3474, 1)
    if monitors:
        for a in monitors: m.b(a, 1)
    def ev(i):
        if .004 * i >= ok_at: m.f(0x8CE0, 2.); m.f(0x44B4, 1.9)
        if code_at is not None and .004 * i >= code_at: m.v['c1'] = 2
    t = m.tick(1700, ev); return t, m.g(0x65F5)


r2 = {t: held(t, k3474=0) for t in (.1, .5, 1.)}
report('H2', all(v[0] and abs(v[0] - t) < .02 and v[1] == 0 for t, v in r2.items()), f'motor within 80 % of its target at t -> (hold ended at s, [65F5]) {r2}')
import re                                  # noqa: E402
import subprocess                          # noqa: E402
txt = subprocess.run([sys.executable, os.path.join(REPO, 'scripts/mapping/fn_dump.py'), '0x070006'], capture_output=True, text=True).stdout
mons = {int(x, 16) for x in re.findall(r'= 0xFFFF([0-9A-F]{4}) RAM', txt)} - {0x973F, 0x9728, 0x2504}
r3 = (held(.1, k2504=1), held(.1, mons, k2504=1))
report('H3', abs(r3[0][0] - 5.0) < .02 and r3[1][0] < .15, f'remembered fault: monitors not finished {r3[0]}, all {len(mons)} monitor bytes passed {r3[1]}')
r4 = held(99, code_at=.2, k2504=1), held(99, k2504=1)
report('H4', abs(r4[0][0] - .2) < .02 and r4[1][0] is None, f'throttle code at 0.2 s: {r4[0]}; motor never reaches its target and no code: {r4[1]} (still held after 6.8 s)')
m = M(); n = 0; diff = 0; stop = 0
for a, b, c, d, e, g in itertools.product((0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 2, 4)):
    for x, v in ((0x69A8, a), (0x69A9, b), (0x69AA, c), (0x33F4, d), (0x840C, e), (0x83AD, g)): m.b(x, v)
    m.call(0x46B54).call(0x3BDF8); n += 1; diff += m.g(0x82B4) != m.g(0x7CF4); stop += m.g(0x82B4)
report('G1', diff == 0 and 0 < stop < n, f'{n} input states: [82B4] != [7CF4] in {diff}; both kinds of answer occur')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
