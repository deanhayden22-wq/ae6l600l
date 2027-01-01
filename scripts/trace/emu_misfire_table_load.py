#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/misfire_table_load_trace.txt -- the way back from the memory chip to the misfire
monitor's tables (Batch 19 row 99, corrections item 294).

    python3 scripts/trace/emu_misfire_table_load.py          (under a minute)

  I1  code identical in 20.19c, stock and 20.19e
  A1  round trip: random tables saved by the ECU's own key-off code, tables wiped, loaded back: every cell and its state bit equal
  A2  the closing word 482 makes the sum of the 703 words 0xAA55
  B1  one chip word wrong: nothing is loaded, the tables stay as they are, every cell is marked for the next save
  B2  an empty (all 0xFFFF) chip: the same
  D1  the order the start-up clear uses: 0x074C7E (neutral 0x8000 everywhere), then 0x02C226: good copy -> learned values, bad copy -> neutral
  C1  a save cut half way: the next load refuses the copy
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
N = 4 * 78


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk(chip):
    e = T.machine(C); e.chip = chip; e.n = 0; e.limit = None
    for lo, hi in ((0x71E0, 0x7200), (0x6C48, 0x6C62), (0x25CC, 0x2AAC), (0x2AB4, 0x2BEC), (0x2C00, 0x2D38)):
        for a in range(lo, hi, 4): e.write(A(a & ~3), 4, 0)
    e.write(A(0x4130), 4, T.f2b(14.0))
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0x6884, 0x118AC, 0x67DC, 0xDCE4): e.stub(s, r0=0)
    e.stub(0x6B5A, fn=lambda m: (setattr(m, 'cmd', (m.R[5] & 0xFFFF, m.R[6] & 0xFFFF)), m.R.__setitem__(0, 0)))
    e.stub(0x67A6, fn=lambda m: m.R.__setitem__(0, m.chip.get(m.cmd[0], 0xFFFF)))

    def put(m):
        if m.limit is None or m.n < m.limit: m.chip[m.cmd[0]] = m.cmd[1]; m.n += 1
        m.R[0] = 0
    e.stub(0x6828, fn=put)
    return e


def call(e, fn): e.steps = 0; e.call(fn)


def fill(e, vals, st):
    for i in range(N):
        e.write(A(0x25CC + 4 * i), 4, (vals[i] << 16) | (vals[i] ^ 0xFFFF)); e.write(A(0x2AB4 + i), 1, st[i])


tab = lambda e: [e.read(A(0x25CC + 4 * i), 2) for i in range(N)]
state = lambda e: [e.read(A(0x2AB4 + i), 1) & 3 for i in range(N)]


def save(vals, st, chip, limit=None):
    """mark (0x02C47C), write (0x02C7C0), compare (0x02CDCA), close (0x02CFAC), each until it says finished"""
    e = mk(chip); fill(e, vals, st); e.limit = limit; n = 0
    for fn, done in ((0x2C47C, 0x6C59), (0x2C7C0, 0x6C5A), (0x2CDCA, 0x6C5B), (0x2CFAC, 0x6C5C)):
        for _ in range(3000):
            call(e, fn); n += 1
            if e.read(A(done), 1) == 1: break
    return e, n


def load(chip):
    e = mk(chip); fill(e, [0x1111] * N, [1] * N); call(e, 0x2C226); return e


def main():
    rng = [(0x2C1D4, 0x2C480), (0x2CDCA, 0x2D398), (0x7C604, 0x7C6A4), (0x7C994, 0x7CA40)]
    report('I1', all(C[x:y] == i[x:y] for x, y in rng for i in (T.STOCK, T.REV_E)), 'the same in three bins')
    random.seed(3); v = [random.randrange(0x10000) for _ in range(N)]; st = [random.choice((1, 2)) for _ in range(N)]
    chip = {}; e, n = save(v, st, chip); r = load(chip)
    report('A1', tab(r) == v and state(r) == st, f'{len(chip)} chip words written in {n} calls, addresses {min(chip)}..{max(chip)}; cells equal {sum(a == b for a, b in zip(tab(r), v))} of {N}, '
           f'states equal {sum(a == b for a, b in zip(state(r), st))}')
    s = sum(r.read(A(0x6C62 + 2 * i), 2) for i in range(703)) & 0xFFFF
    report('A2', s == 0xAA55 and 482 in chip, f'sum 0x{s:04X}, word 482 = 0x{chip.get(482, 0):04X}')
    bad = dict(chip); bad[200] ^= 1; r = load(bad); d = set(tab(r)); r2 = load({}); d2 = set(tab(r2))
    e = r; need = {e.read(A(0x2C00 + 2 * i), 1) for i in range(78)} | {e.read(A(0x2C9C + 2 * i), 1) for i in range(78)}
    report('B1', d == {0x1111} and need == {63}, f'tables left as they were, every cell marked for saving {need}; values {[hex(x) for x in d]}, states {set(state(r))}, [313C] {r.read(A(0x313C), 2):04X}')
    report('B2', d2 == d, f'values {[hex(x) for x in d2]}')
    def boot(ch):
        m = mk(ch); m.steps = 0; m.call(0x74C7E); call(m, 0x2C226); return m
    g, b = boot(chip), boot(bad)
    report('D1', tab(g) == v and state(g) == st and set(tab(b)) == {0x8000} and set(state(b)) == {2}, f'good copy: learned values back; bad copy: {set(map(hex, tab(b)))}, states {set(state(b))}')
    half = dict(chip); v2 = [random.randrange(0x10000) for _ in range(N)]; save(v2, st, half, limit=150); r = load(half); d3 = set(tab(r))
    report('C1', d3 == d, f'after 150 of the writes: values {[hex(x) for x in list(d3)[:3]]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
