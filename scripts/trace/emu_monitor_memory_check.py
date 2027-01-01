#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/monitor_memory_check_trace.txt -- the largest of the key-on memory checks, 0x02A7CC, which looks at what the
fault monitors keep (Batch 17 row 82, corrections item 277).

    python3 scripts/trace/emu_monitor_memory_check.py          (about 20 s)

  I1  code identical in 20.19c, stock and 20.19e
  L1  the kept values each of its 67 questions looks at; none is a fuel, knock or idle-balance value
  C1  0x02A7CC answers "bad" when any one of the 67 does, "good" when none does
  D1  real helpers: all good -> 0; damaged values (every value of the small groups, 24 of each large one) -> 1;
      the misfire monitor's 312 state bytes must each be 1 or 2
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
SUBS = [int.from_bytes(C[p:p + 4], 'big') for a, b in ((0x2AAB8, 0x2AB70), (0x2AC80, 0x2ACD4)) for p in range(a, b, 4)]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def new(fill):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
    for a in range(0x2000, 0x4000, 4): e.write(A(a), 4, fill)
    return e


def call(e, x): e.steps = 0; e.call(x); return e.R[0] & 0xFF


def records(c):
    best = []
    for fill in (0, 0x00FF00FF, 0x0A0A0A0A):
        e = new(fill); L = []
        rec = lambda k: (lambda x: L.append((k, x.R[4] & 0xFFFF)))
        e.stub(0xBE980, r0=0, fn=rec('word')); e.stub(0xBDCB6, r0=0, fn=rec('float')); e.stub(0xBE990, r0=0, fn=rec('pair'))
        call(e, c)
        if len(L) > len(best): best = L
    return list(dict.fromkeys(best))


def put(e, k, a):
    if k == 'float': e.steps = 0; e.call(0xBDBCC, regs={4: A(a)}, fregs={4: 0.0})
    elif k == 'word': e.write(A(a), 2, 0x00FF)
    else: e.write(A(a), 2, 0); e.write(A(a + 2), 2, 0xFFFF)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    report('I1', all(x[0x2A7CC:0x2ACD4] == C[0x2A7CC:0x2ACD4] for x in R) and len(SUBS) == len(set(SUBS)) == 67, f'{len(SUBS)} different questions, same list in the three bins')
    seen = {c: records(c) for c in SUBS}; allr = {a for v in seen.values() for _, a in v}
    tune = {a for c in (0x2EDE4, 0x3E868) for _, a in records(c)}
    big = {hex(c): len(v) for c, v in seen.items() if len(v) > 15}
    report('L1', len(allr) == 875 and not allr & tune and len(tune) > 90, f'{len(allr)} values, {min(allr):04X}..{max(allr):04X}; largest groups {big}; shared with the {len(tune)} fuel, knock and balance values: {len(allr & tune)}')
    e = new(0)
    for c in SUBS: e.stub(c, r0=0)
    r = [call(e, 0x2A7CC)]
    for c in SUBS: e.stub(c, r0=1); r.append(call(e, 0x2A7CC)); e.stub(c, r0=0)
    report('C1', r == [0] + [1] * 67, f'none bad -> {r[0]}; one bad, 67 cases -> {set(r[1:])}')
    base, tried, miss = [], 0, []
    for c, v in seen.items():
        e = new(0x00FF00FF)
        for a in range(0x2AB4, 0x2BEC, 4): e.write(A(a), 4, 0x01010101)          # 4 x 78 state bytes of the misfire monitor: must be 1 or 2
        for k, a in v: put(e, k, a)
        if call(e, c): base.append(hex(c))
        for k, a in v[::max(1, len(v) // 24)]:
            e.write(A(a), 4 if k == 'float' else 2, 0x40490FDB if k == 'float' else 0x1234); tried += 1
            if call(e, c) != 1: miss.append(hex(a))
            put(e, k, a)
    e = new(0x00FF00FF)
    for a in range(0x2AB4, 0x2BEC, 4): e.write(A(a), 4, 0x01010101)
    for k, a in seen[0x753C8]: put(e, k, a)
    st = []
    for q in (0, 1, 2, 3): e.write(A(0x2B00), 1, q); st.append(call(e, 0x753C8))
    report('D1', st == [1, 0, 0, 1] and not base and not miss, f'good memory refused by {base or "none"}; {tried} damaged values, not noticed: {miss or "none"}; one misfire state byte = 0, 1, 2, 3 -> {st}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
