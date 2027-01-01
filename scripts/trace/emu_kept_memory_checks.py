#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/kept_memory_checks_trace.txt -- the key-on checks that decide whether everything the ECU has learned is
kept, and the test-connector road that sets IAM to 0 (Batch 13 row 49, corrections item 244).

    python3 scripts/trace/emu_kept_memory_checks.py          (under a minute)

  I1  code identical in 20.19c, stock and 20.19e
  L1  which kept words and float records each of the 25 checks of 0x04793C looks at (check helpers replaced by recorders)
  D1  0x02EDE4 and 0x03E868 with real helpers: all records good -> 0; every single damaged record -> 1
  C1  0x04793C with every check answering "good": byte [5B8D] = 0; with any one answering "bad": 1
  T1  0x02F560's flag [726E] = 1 -> 0x04438C sets IAM to 0 and the bits of [3244] to 0x0A, every pass; without it IAM is left alone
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
CHECKS = (0x4BEC, 0x983B4, 0x9845C, 0x11E4C, 0x128D8, 0x14274, 0x1429C, 0x18630, 0x1CA48, 0x2A7CC, 0x2EDE4, 0x3E2B0, 0x3E868, 0x4BF88, 0x4F194,
          0x58A9C, 0x593F0, 0x5AE9E, 0x5CE10, 0x5CF5C, 0x614F4, 0x1382C, 0x5F810, 0x60548, 0x2C034)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def new(fill):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
    for a in range(0x2000, 0x4000, 4): e.write(A(a), 4, fill)
    return e


def call(e, x, **k): e.steps = 0; e.call(x, **k); return e.R[0] & 0xFF


R = [T.STOCK, T.REAL, T.REV_E]
spans = ((0x4793C, 0x47B66), (0x2EDE4, 0x2EE58), (0x2EEAE, 0x2EF08), (0x3E868, 0x3E8C4), (0x4438C, 0x44830), (0x2F554, 0x2F590))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical')
seen = {}
for c in CHECKS:
    best = []
    for fill in (0, 0x00FF00FF, 0x0A0A0A0A, 0x01FE01FE, 0x3F800000):
        e = new(fill); L = []
        def rec(k):
            return lambda x: L.append((k, x.R[4] & 0xFFFF))
        e.stub(0xBE980, r0=0, fn=rec('word')); e.stub(0xBDCB6, r0=0, fn=rec('float')); e.stub(0xBE990, r0=0, fn=rec('pair'))
        try: call(e, c)
        except Exception: pass
        if len(L) > len(best): best = L
    seen[c] = list(dict.fromkeys(best))
allr = {x for v in seen.values() for x in v}
report('L1', len(allr) > 300 and all(0x2000 <= a < 0x4000 for _, a in allr), f'at least {len(allr)} different records ({sum(k == "float" for k, _ in allr)} floats); per check ' +
       ', '.join(f'{c:05X}:{len(v)}' for c, v in seen.items()))


def good(c):
    e = new(0x00FF00FF); e.write(A(0x3244), 4, 0x0A0A0A0A)
    for k, a in seen[c]:
        if k == 'float': e.steps = 0; e.call(0xBDBCC, regs={4: A(a)}, fregs={4: 0.0})
    for k, a in seen[c]:
        if k == 'word': e.write(A(a), 2, 0x00FF)
    for k, a in seen[c]:
        if k == 'pair': e.write(A(a), 2, 0); e.write(A(a + 2), 2, 0xFFFF)
    return e


out = {}
for c in (0x2EDE4, 0x3E868):
    base = call(good(c), c); miss = []
    for k, a in seen[c]:
        e = good(c)
        e.write(A(a), 4 if k == 'float' else 2, 0x40490FDB if k == 'float' else 0x1234)
        if call(e, c) != 1: miss.append(hex(a))
    out[hex(c)] = (base, len(seen[c]), miss)
report('D1', all(v[0] == 0 and not v[2] for v in out.values()), f'(answer with good records, records tried, damages not noticed) {out}')


def boot(bad=None):
    e = new(0x00FF00FF)
    for x in (0x5B5D8, 0x5B690, 0x951F8, 0x5B73C, 0x5CB1C, 0x87074, 0x5940A, 0x1CB1C, 0x4BCA): e.stub(x, r0=0)
    for c in CHECKS: e.stub(c, r0=int(c == bad))
    e.steps = 0; e.call(0xBDBCC, regs={4: A(0x3D08)}, fregs={4: 0.0}); e.write(A(0x3D18), 4, 0x00FF00FF)
    e.write(A(0x36B8), 1, 0); e.write(A(0x36BE), 2, 0xAA55); e.write(A(0x5B8D), 1, 9); call(e, 0x4793C); return e.read(A(0x5B8D), 1)


r = [boot(c) for c in CHECKS]
report('C1', boot() == 0 and set(r) == {1}, f'all good -> {boot()}; one bad, 25 cases -> {set(r)}')
res = {}
for flag in (1, 0):
    e = new(0); e.write(A(0x726E), 1, flag); e.write(A(0x3244), 1, 5)
    for x in (0x1CF22, 0x29858, 0x2997C, 0x456E0, 0x4578C, 0x4581A): e.stub(x, r0=0)
    for a in range(0x81B8, 0x82B0, 4): e.write(A(a), 4, 0)
    for a, v in ((0x7F10, 1.0), (0x653C, 1.0), (0x63F8, 1.0), (0x6624, 3000.0)): e.write(A(a), 4, T.f2b(v))
    e.write(A(0x7E76), 1, 0); e.write(A(0x824C), 1, 1); e.write(A(0x8235), 1, 1); e.write(A(0x7BE0), 4, 0); e.write(A(0x8277), 1, 0)
    e.steps = 0; e.call(0xBDBCC, regs={4: A(0x3234)}, fregs={4: 1.0}); call(e, 0x4438C); res[flag] = (T.b2f(e.read(A(0x3234), 4)), hex(e.read(A(0x3244), 1)), e.read(A(0x8233), 1))
report('T1', res[1][0] == 0.0 and res[1][1] == '0xa' and res[0][0] == 1.0 and res[0][1] == '0x5', f'[726E] -> (IAM, [3244], [8233]) {res}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
