#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_fault_bytes_trace.txt -- the throttle-system fault bytes [972A]..[9742]
(Batch 11 row 33, corrections item 228).

    python3 scripts/trace/emu_throttle_fault_bytes.py          (a few seconds)

  I1  code, fault table and constants are the same in 20.19c, stock and 20.19e
  R1  0x0707A8: which trouble-code record each kept fault byte reports
  T1  the 22-row table 0x0979F0: level each row gives [972B] and [972A]
  Z1  0x06FF7C / 0x06FFDC over every state: the five throttle bytes and the two pedal bytes
  D1  the two throttle sensors disagree: motor-off after 6 calls, kept fault and code after 53; a shorter one leaves no code
  D2  the same disagreement cuts fuel from 3000 rpm
  G1  a sensor out of range: motor-off and kept fault in the same call
  V1  [9740]: throttle-motor supply under 6.0 V with the relay on
"""
import os
import struct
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
    def __init__(s):
        s.e = T.machine(C)
        s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190):
            s.e.stub(x, r0=0)
        for lo, hi in ((0x2000, 0x4000), (0x9000, 0xB400)):
            for a in range(lo, hi):
                s.b(a, 0)
        for a in range(0x2490, 0x24A4, 2):
            s.pair(a, 0)
        for a in range(0x30B0, 0x30BE, 2):
            s.pair(a, 0)
        s.pair(0x2504, 0)

    def b(s, a, v):
        s.e.write(A(a), 1, v)

    def pair(s, a, v):
        s.e.write(A(a), 2, (v << 8) | (~v & 0xFF))

    def w(s, a, v):
        s.e.write(A(a), 2, v & 0xFFFF)

    def f(s, a, v):
        s.e.write(A(a), 4, T.f2b(v))

    def g(s, a, n=1):
        return s.e.read(A(a), n)

    def run(s, a, **k):
        s.e.steps = 0
        s.e.call(a, **k)


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x6FC04, 0x70500), (0x707A8, 0x70F9C), (0x979F0, 0x97B50), (0xD6150, 0xD6400), (0x8EFC8, 0x8FA30), (0xC47E0, 0xC4834), (0xC4B40, 0xC4B68))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

WANT = {0x30B0: 76, 0x30B4: 9, 0x30B6: 8, 0x30B8: 65, 0x30BA: 64, 0x30BC: 179, 0x2498: 71, 0x249C: 75, 0x249E: 74, 0x24A0: 73, 0x24A2: 72,
        0x2508: 182, 0x2E38: 182, 0x2560: 69, 0x2E3E: 68, 0x2E3C: 67, 0x2F48: 66, 0x2EB8: 66, 0x2E2C: 63, 0x2F1C: 2, 0x2F1E: 2,
        0x2F44: 82, 0x2F46: 82, 0x2540: 181, 0x2E28: 181, 0x2E24: 181, 0x233C: 179, 0x2570: 180, 0x307C: 181}
code = lambda k: struct.unpack('>H', C[0x9A834 + 20 * k + 4:0x9A834 + 20 * k + 6])[0]
CLEAR = 0x9EDEC


def codes(m):
    seen = []
    m.e.stub(0x9ED90, fn=lambda e: (seen.append(e.R[4] & 0xFFFF), 0)[1])
    m.e.stub(CLEAR, fn=lambda e: 0)
    m.run(0x707A8)
    return sorted(set(seen))


got = {}
for src in [0] + sorted(WANT):
    m = M()
    if src:
        m.b(src, 1)
    got[src] = codes(m)
report('R1', got[0] == [] and all(got[s] == [WANT[s]] for s in WANT) and all(C[0x9A770 + k] == 1 for k in WANT.values()),
       'nothing set: no code; ' + ', '.join(f'[{s:04X}] P{code(WANT[s]):04X}' for s in sorted(WANT)))

rows, ok = [], True
for i in range(22):
    fn, p1, p2 = struct.unpack('>III', C[0x979F0 + 16 * i:0x979FC + 16 * i])
    ram = struct.unpack('>I', C[(fn & ~3) + 4 + (C[fn + 1] * 4):(fn & ~3) + 8 + (C[fn + 1] * 4)])[0] & 0xFFFF
    if C[fn] != 0xD6 and C[fn] != 0xD2:
        ok = False
    m = M()
    m.b(ram, 1)
    m.b(0x65A9, 1)
    for a in (0x7034A, 0x6FF1A, 0x6FF7C, 0x6FFC8, 0x6FFDC, 0x70252, 0x70242, 0x703E4):
        m.run(a)
    rows.append((ram, m.g(0x972B), m.g(0x972A), m.g(0x973A), m.g(0x9741)))
    lv1 = C[p1]
    ok &= m.g(0x973A) == int(m.g(0x972B) >= 3) and m.g(0x972B) in (lv1, 0) and m.g(0x972A) == (3 if m.g(0x972B) >= 4 else C[p2])
report('T1', ok, '(byte, [972B], [972A], motor off [973A], cut [9741]): ' + ' '.join(f'({a:04X} {b} {c} {d} {x})' for a, b, c, d, x in rows))

bad = 0
for v in range(256):
    m = M()
    m.b(0x972B, v)
    m.b(0x973B, 1)
    m.b(0x973C, 1)
    m.run(0x6FF7C)
    bad += tuple(m.g(a) for a in range(0x9738, 0x973D)) != ((0, 0, 0, 0, 0), (1, 0, 0, 0, 0), (1, 1, 0, 0, 0), (0, 0, 1, 0, 0), (0, 0, 1, 1, 1))[min(v, 4)]
    m.b(0x972A, v)
    m.run(0x6FFDC)
    bad += (m.g(0x973D), m.g(0x973E)) != ((0, 0) if v == 0 else (0, 1) if v == 1 else (1, 0))
report('Z1', bad == 0, f'256 states: motor off [973A] from state 3, [973B] = [973C] = 1 only from state 4; [973E] = 1 at pedal state 1, [973D] = 1 from 2 ({bad} wrong)')


def sensors(m, main, second):
    m.w(0x6242, int(main * 32.768))
    m.f(0x622C, second)


def tick(m):
    m.run(0x8F020)
    m.run(0x6FC8A)
    m.run(0x7034A)
    m.run(0x6FF1A)
    m.run(0x6FF7C)


def plant(main=20.0, second=20.0):
    m = M()
    m.b(0x65A9, 1); m.b(0x8CAA, 1); m.pair(0x233C, 0); m.pair(0x212C, 1)
    m.f(0x20F4, 0.0); m.f(0x20FC, 0.0)
    sensors(m, main, second)
    for _ in range(20):
        tick(m)
    return m


limits = {}
for main in (1.0, 3.0, 6.0, 20.0, 50.0):
    m = plant(main, main)
    for k in range(40, 140):
        for a in (0xAB70, 0xAB72, 0xAB74):
            m.w(a, 0)
        sensors(m, main, main + k / 10)
        for _ in range(6):
            m.run(0x8F020)
        if m.g(0xAB78):
            limits[main] = k / 10
            break
m = plant()
clean = (m.g(0x973A), m.g(0x30B0))
sensors(m, 20.0, 35.0)
off = kept = None
for n in range(1, 80):
    tick(m)
    if off is None and m.g(0x973A):
        off = n
        early = codes(m)
    if kept is None and m.g(0x30B0):
        kept = n
        late = codes(m)
m = plant()
sensors(m, 20.0, 35.0)
for _ in range(40):
    tick(m)
on = m.g(0x973A)
sensors(m, 20.0, 20.0)
back = next((n for n in range(1, 40) if (tick(m), m.g(0x973A))[1] == 0), None)
for _ in range(60):
    tick(m)
short = (on, back, m.g(0x30B0), codes(m), m.g(0x2504))
report('D1', clean == (0, 0) and (off, kept) == (6, 53) and early == [] and late == [76] and short[:4] == (1, 6, 0, []),
       f'motor off at call {off}, kept fault at {kept}, codes {early} then {late}; 40 calls then good: (off, calls to come back, kept, codes, [2504]) = {short}; '
       f'least disagreement that counts: {limits}')

m = plant()
sensors(m, 20.0, 35.0)
for _ in range(10):
    tick(m)
m.run(0x70252); m.run(0x70242)
first = None
for r in range(500, 7100, 100):
    for a in range(0x7CF9, 0x7CFE):
        m.b(a, 0)
    m.f(0x6624, float(r)); m.f(0x64D8, 50.0); m.f(0x62DC, 20.0)
    for _ in range(4):
        m.run(0x3BE70)
    if sum(m.g(a) for a in range(0x7CF9, 0x7CFE)) == 5:
        first = r
        break
report('D2', m.g(0x9741) == 1 and first == 3000 and m.g(0x30B0) == 0, f'10 calls of disagreement, no code: [9741] = 1, all cylinders cut from {first} rpm')

m = M()
m.b(0x65A9, 1); m.b(0x8CAA, 1); m.pair(0x233C, 0)
m.w(0x8DB8, 60000); m.w(0x8DBC, 3000)
m.w(0x4024, 30000)
for _ in range(10):
    m.run(0x8F328)
z = m.g(0xAB8A), m.g(0x30B4)
m.w(0x4024, 65000)
seq = []
for n in range(1, 12):
    m.run(0x8F328)
    seq.append((m.g(0xAB8A), m.g(0x30B4)))
report('G1', z == (0, 0) and seq.index((1, 1)) == 5 and all(s == (0, 0) for s in seq[:5]), 'main sensor too high: provisional byte [AB8A] and kept byte [30B4] both at call 6')

m = M()
m.b(0x65A9, 1); m.b(0x8CA8, 1); m.f(0x6598, 13.0)
for _ in range(2000):
    m.run(0x70188)
z = m.g(0x9740)
m.f(0x6598, 5.9)
n1 = next(n for n in range(1, 3000) if (m.run(0x70188), m.g(0x9740))[1])
m.f(0x6598, 13.0)
for _ in range(2000):
    m.run(0x70188)
hold = m.g(0x9740)
q = codes(m)
report('V1', z == 0 and hold == 1 and q == [], f'supply 5.9 V, ignition and relay on: [9740] = 1 at call {n1}; stays 1 with 13 V back; 0x0707A8 reports {q} for it')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
