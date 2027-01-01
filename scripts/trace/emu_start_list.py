#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/start_list_trace.txt -- the start-up list 0x047C40: which functions run at key-on, in
which order, and which of them read a value before another one of the list has set it (Batch 19 row 101, corrections item 296).

    python3 scripts/trace/emu_start_list.py            (checks; under a minute)
    python3 scripts/trace/emu_start_list.py --table    (prints the table that is in the trace)

  I1  code identical in 20.19c, stock and 20.19e
  A1  key-on: number of calls, equal to the call instructions in the bytes together with B1 and the power-loss branch
  A2  kept word [36BE] = 0x4055: one extra call, the learned-value reset 0x048732, before everything else
  A3  the power-loss branch: chip register 17 bit 1 still 0 after the wait
  B1  woken by the timer: the short lists
  C1  every function of the key-on list is run for real, in order: which RAM cells are read before the list has written them
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402
import emu_task_lists as L                # noqa: E402
from sh2e_emu import EmuError             # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
LO, HI = 0x47C40, 0x486EE


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def calls(gate=0, kept=0xFFFF, reg17=2):
    e = T.machine(C); e.log = []
    for a in range(0x8300, 0x8340, 4): e.write(A(a), 4, 0)
    e.write(A(0x8EDC), 1, gate); e.write(A(0x36BE), 2, kept)

    class Out(L.Outside):
        def __getitem__(self, pc): return (reg17 if pc == 0x6BC4 else 0), None, lambda m: self.log.append(pc)
    e.stubs = Out(LO, HI, e.log); e.call(LO)
    return list(e.log), [e.read(A(0x8323), 1), e.read(A(0x8324), 1)]


class Hw:
    """peripheral registers: every read gives the last value written, else 0"""
    def attach(self, e):
        r0, w0 = e.read, e.write; reg = {}
        hw = lambda a: (a & 0xFFFFFFFF) >= 0xFFFFC000 and not e._ram(a & 0xFFFFFFFF, 1)
        def read(a, n):
            if hw(a): return reg.get(a & 0xFFFFFFFF, 0)
            return r0(a, n)
        def write(a, n, v):
            if hw(a): reg[a & 0xFFFFFFFF] = v; return
            w0(a, n, v)
        e.read, e.write = read, write


VAL = {}


def first_values(i, f, e):
    for a, v in e.writes.items(): VAL.setdefault(a & 0xFFFF, v)


def real_run(lst):
    e = T.machine(C); Hw().attach(e)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0x6B5A, 0x67A6, 0x6828, 0x67DC, 0x6884, 0xBEAB8, 0x118AC, 0xDCE4, 0xE6E4, 0x1002A): e.stub(s, r0=0)
    e.stub(0x6BC4, r0=2); e.stub(0x6BF0, r0=0)
    reads = []; wrote = []; bad = {}
    for i, f in enumerate(lst):
        e.uninit_reads = set(); e.writes = {}; e.steps = 0
        try: e.call(f, max_steps=400_000)
        except EmuError as x: bad[f] = str(x)
        first_values(i, f, e)
        reads.append({a & 0xFFFF for a in e.uninit_reads}); wrote.append({a & 0xFFFF for a in e.writes})
    return reads, wrote, bad


def hazards(lst, reads, wrote):
    first = {}
    for j, w in enumerate(wrote):
        for a in w: first.setdefault(a, j)
    return [(a, i, first[a]) for i, r in enumerate(reads) for a in sorted(r) if first.get(a, -1) > i and 0x4000 <= a]


def static_jsr():
    n = 0
    for a in range(LO, HI, 2): n += ((C[a] << 8) | C[a + 1]) & 0xF0FF == 0x400B
    return n


def main():
    report('I1', all(C[LO:HI] == x[LO:HI] for x in (T.STOCK, T.REV_E)), 'the list is identical in the three bins')
    n, f = calls(); k, _ = calls(kept=0x4055); p, _ = calls(reg17=0); w, _ = calls(gate=255); s, _ = calls(gate=1)
    st = static_jsr(); extra = (len(w) - 3) + (len(s) - 3) + (len(p) - len(n))
    report('A1', len(n) + extra == st and len(set(n)) > 250, f'key-on: {len(n)} calls; with {len(w) - 3} + {len(s) - 3} of the wake-up lists and {len(p) - len(n)} of the power-loss branch = {st} jsr in the bytes')
    report('A2', [x for x in k if x not in n] == [0x48732] and k.index(0x48732) == 4 and k[5:] == n[4:], f'[36BE] = 0x4055: 0x048732 is call {k.index(0x48732) + 1}, the rest is unchanged')
    q = [hex(x) for x in p[4:4 + len(p) - len(n)]]
    report('A3', '0xfaca' in q, f'chip register 17 bit 1 = 0: extra calls {q}; the stubbed 0x00FACA returned here, on the car it does not')
    report('B1', len(w) < 20 and len(s) < 12, f'[8EDC] = 0xFF: {len(w)} calls {[hex(x) for x in w[3:]]}; other: {len(s)} calls {[hex(x) for x in s[3:]]}')
    r, wr, bad = real_run(n); hz = hazards(n, r, wr); odd = [(a, i, j) for a, i, j in hz if VAL[a]]
    report('C1', not bad and len(hz) < 25 and {a for a, _, _ in odd} <= {0x85D7, 0x5FC4}, f'all {len(n)} run for real; {len(hz)} cells are read before the list writes them, and only these then get something else than the 0 that was read: '
           + ', '.join(f'[{a:04X}] read by 0x{n[i]:06X}, set to {VAL[a]} by 0x{n[j]:06X}' for a, i, j in odd))
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    if '--table' in sys.argv:
        nm = L.names()
        for i, a in enumerate(calls()[0], 1): print(f'  {i:4d}  0x{a:06X}  {nm.get(a, "(no label)")}')
        sys.exit(0)
    sys.exit(main())
