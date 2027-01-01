#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/distance_counter_trace.txt -- [3140] counts driven distance (Batch 14 row 64, corrections item 259).

    python3 scripts/trace/emu_distance_counter.py          (about 20 seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x02D67E every 64 ms: kilometres per count at 50, 100 and 200 km/h; nothing at standstill
  A2  one count sets all three copies [3140], [3144], [3148]
  B1  0x02D398 at start-up: three chip words, two of three win; all different = 0
  C1  0x05E1F2 / 0x05E1E0 give a scan tool the low / high byte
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


def machine(count=0):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in (0x3140, 0x3144, 0x3148): e.write(A(a), 2, count)
    e.write(A(0x314C), 4, 0)
    return e


def km(kmh, limit=4000):
    """distance driven for the first count, or None"""
    e = machine(); e.write(A(0x65FC), 4, T.f2b(float(kmh)))
    for k in range(1, limit):
        e.steps = 0; e.call(0x2D67E)
        if e.read(A(0x3140), 2): return round(k * .064 * kmh / 3600, 3), [e.read(A(a), 2) for a in (0x3140, 0x3144, 0x3148)]
    return None, None


def boot(words):
    e = machine(); at = {}

    def address(m): at['w'] = m.R[5] & 0xFFFF; m.R[0] = 0

    def read(m): m.R[0] = words[at['w'] - 0x33]
    e.stub(0x6B5A, fn=address); e.stub(0x67A6, fn=read); e.steps = 0; e.call(0x2D398)
    return [e.read(A(a), 2) for a in (0x3140, 0x3144, 0x3148)]


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x2D398, 0x2D718), (0x5E1E0, 0x5E1F8))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    q = {v: km(v) for v in (50, 100, 200)}
    report('A1', all(abs(d - 2) < .01 for d, _ in q.values()) and km(0, 300)[0] is None, f'km for one count: { {v: d for v, (d, _) in q.items()} }; none at 0 km/h')
    report('A2', all(c == [1, 1, 1] for _, c in q.values()), f'{q[100][1]}')
    b = [boot(w) for w in ((5000, 5000, 5000), (5000, 7, 5000), (7, 5000, 5000), (5000, 5000, 7), (1, 2, 3))]
    report('B1', b == [[5000] * 3] * 4 + [[0] * 3], f'{b}')
    e = machine(0x1234); g = []
    for a in (0x5E1F2, 0x5E1E0): e.steps = 0; e.call(a); g.append(e.R[0] & 0xFF)
    report('C1', g == [0x34, 0x12], f'{[hex(x) for x in g]} for 0x1234')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
