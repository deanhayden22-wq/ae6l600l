#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/wake_timer_running_trace.txt -- what the wake-up timer code can command while the engine runs
(Batch 17 row 86, corrections item 281).

    python3 scripts/trace/emu_wake_timer_running.py          (about 15 seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x05BE18, 0x05C0C0, 0x05C538 with random inputs: which RAM cells change at all, and that [8EDC] is never one of them
  A2  the only routines outside this group that they call
  B1  what each asks of the timer (0 = start counting from zero)
  C1  the code its monitor 0x096B64 sets
"""
import os
import random
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
FUN = (0x5BE18, 0x5C0C0, 0x5C538)
INP = [0xAF3B, 0xACF7, 0x35E4, 0x35E8, 0x35EC, 0x35F0, 0x8E98, 0x8EF8, 0x3682, 0x3686] + list(range(0xAD34, 0xAD40))
OWN = list(range(0x8EC6, 0x8EEE))


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def trial(job):
    f, seed = job
    rnd = random.Random(seed); changed, asked = set(), set()
    for _ in range(400):
        e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
        for lo, hi in ((0x3500, 0x3700), (0x8E80, 0x8F20), (0xAC00, 0xB000), (0x5E00, 0x6A00)):
            for a in range(lo, hi, 4): e.write(A(a), 4, 0)
        for a in INP + OWN:
            if a != 0x8EDC: e.write(A(a), 1, rnd.choice((0, 0, 0, 1, 1, 1, 2, 3, 4, 5, 6)))
        for a in (0x3694, 0x369E, 0x36A2, 0x36A8, 0x36AC, 0x36B0, 0x367C, 0x367E): e.write(A(a), 2, rnd.choice((0x00FF, 0x01FE, 0x08F7)))
        e.write(A(0x8EE4), 2, rnd.choice((0, 59, 60))); e.write(A(0x8EE6), 2, rnd.choice((0, 59, 60)))
        for x in (0x317C, 0x3190): e.stub(x, r0=0)
        r = rnd.choice((0, 0, 1)); e.stub(0xC77C, r0=r); e.stub(0xC8E8, r0=0); e.stub(0x973B0, r0=0); e.stub(0x5CC48, fr0=1.0)
        e.stub(0x5CD04, fn=lambda m: asked.add(round(T.b2f(m.read(A(0x3674), 4)))))
        before = bytes(e.ram); e.steps = 0; e.call(f)
        if bytes(e.ram) != before: changed |= {a for a in range(0x0, 0xBC00) if e.ram[a] != before[a]}
    return f, changed, asked


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x5B82E, 0x5CD4A), (0xC47BC, 0xC47C4), (0xC5650, 0xC5670))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    with Pool(8) as p: res = p.map(trial, [(f, s) for f in FUN for s in range(5)])
    ch = {f: {a for g, c, q in res if g == f for a in c} for f in FUN}; ask = {f: sorted({x for g, c, q in res if g == f for x in q}) for f in FUN}
    ok = all(0x3674 <= a <= 0x36B2 or 0x8EA8 <= a <= 0x8EEF for c in ch.values() for a in c) and not any(0x8EDC in c for c in ch.values())
    report('A1', ok and all(ch.values()), f'2,000 random cases each; cells changed in all RAM up to 0xFFFFBBFF: only the timer block [8EA8..8EEF] and its kept words [3674..36B2]; [8EDC] never')
    import json
    J = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']; J = J if isinstance(J, list) else list(J.values())
    lib = {'0x00317C', '0x003190', '0x0BDBCC', '0x0BE53C', '0x0BE554', '0x0BE9A0'}
    out = sorted({c for x in J if int(x['entry'], 16) in FUN for c in x['callees']} - lib)
    report('A2', out == ['0x00C77C', '0x00C8E8', '0x05CC48', '0x05CD04', '0x0973B0'], f'outside calls {out}')
    report('B1', ask == {0x5BE18: [3600, 5400], 0x5C0C0: [0], 0x5C538: [0]}, f'seconds asked: { {hex(k): v for k, v in ask.items()} }')
    report('C1', all(x[0x9A834 + 143 * 20 + 4:0x9A834 + 143 * 20 + 6] == b'\x26\x10' and x[0x9A770 + 143] == 1 for x in R), 'code index 143 = P2610, switched on in the three bins')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
