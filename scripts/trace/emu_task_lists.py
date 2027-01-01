#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/task_lists_trace.txt -- every periodic and crank task runs with all its calls replaced
by recorders, so the list, order and rate of the calls come from the ROM itself (Batch 19 row 100, corrections item 295).

    python3 scripts/trace/emu_task_lists.py            (checks; under a minute)
    python3 scripts/trace/emu_task_lists.py --table    (prints the table that is in the trace)
    python3 scripts/trace/emu_task_lists.py --json F   (writes disassembly/maps/task_calls.json)

  I1  code identical in 20.19c, stock and 20.19e
  A1  normal running ([8EDC] = 0): number of calls per task; together with B1 it is every call instruction in the bytes
  A2  the calls that are not made on every pass, with their real rate
  B1  [8EDC] = 0xFF and [8EDC] = 1: the short lists
  C1  crank tasks: which calls depend on the crank step
"""
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402
import sh2e_disasm as D                   # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
#        entry   end      period in ms (item 218); 0 = crank
TASKS = [(0x48DB8, 0x48E16, 1), (0x48E16, 0x4907C, 4), (0x4907C, 0x49A7A, 8), (0x49A7A, 0x49BA4, 8), (0x49BA4, 0x49CF0, 16), (0x49CF0, 0x4A03E, 32),
         (0x4A03E, 0x4A420, 64), (0x4A420, 0x4A674, 128), (0x4A674, 0x4A6C6, 256), (0x4A6C6, 0x4A6FA, 512), (0x4A6FA, 0x4A94C, 1024),
         (0x4A94C, 0x4AA58, 0), (0x4AA58, 0x4AE6A, 0)]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class Outside(dict):
    """stands in for the emulator's stub table: every address outside the task body counts as a call that is recorded and returns 0"""
    def __init__(self, lo, hi, log): super().__init__(); self.lo, self.hi, self.log = lo, hi, log
    def __contains__(self, pc): return not self.lo <= pc < self.hi
    def __getitem__(self, pc): return 0, None, lambda m: self.log.append(pc)


def run(t, gate=0, passes=256, arg=lambda i: 0):
    lo, hi, _ = t
    e = T.machine(C); e.log = []
    for a in range(0x8300, 0x8340, 4): e.write(A(a), 4, 0)
    e.write(A(0x8EDC), 1, gate)
    e.stubs = Outside(lo, hi, e.log)
    res = []
    for i in range(passes):
        e.log.clear(); e.steps = 0; e.R[4] = arg(i); e.call(lo); res.append(list(e.log))
    return res


def merge(res):
    """rows (address, occurrence, number of passes it was called in, first pass), in call order"""
    order = []; n = collections.Counter(); first = {}
    for i, lst in enumerate(res):
        c = collections.Counter(); prev = -1
        for v in lst:
            c[v] += 1; k = (v, c[v]); n[k] += 1; first.setdefault(k, i)
            if k in order: prev = order.index(k)
            else: order.insert(prev + 1, k); prev += 1
    return [(k[0], k[1], n[k], first[k]) for k in order]


def static_calls(lo, hi):
    """addresses of every jsr / bsr / jmp in the body"""
    out = []; a = lo
    while a < hi:
        w = (C[a] << 8) | C[a + 1]
        if w & 0xF0FF in (0x400B, 0x402B): out.append(a)
        a += 2
    return out


def names():
    """primary label of an address: the settled one, else the last one in the Ghidra import script (a claim only: marked ?)"""
    import re
    out = {}
    for line in open(os.path.join(REPO, 'disassembly/ghidra/ImportAE5L600L.java'), encoding='utf-8', errors='replace'):
        m = re.search(r'0x0*([0-9A-Fa-f]+)L?\s*,\s*"([^"]+)"', line)
        if m and 'abel' in line: out[int(m[1], 16)] = m[2] + ' ?'
    for r in json.load(open(os.path.join(REPO, 'disassembly/maps/decoded_labels.json')))['records']:
        if r['kind'] == 'function': out[int(r['address'], 16)] = r['name']
    return out


def rows():
    out = []
    for t in TASKS:
        n = 256 if t[2] == 8 else 32
        for i, (a, occ, k, f) in enumerate(merge(run(t, passes=n, arg=lambda i: i % 4)), 1):
            r = 'crank' if not t[2] else f'{t[2] * n // k} ms'
            if not t[2] and k != n: r = f'crank, {k} of {n} steps'
            out.append(dict(task=f'0x{t[0]:06X}', order=i, rate=r, function=f'0x{a:06X}'))
    return out


def main():
    spans = [(t[0], t[1]) for t in TASKS]
    report('I1', all(C[a:b] == x[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), f'{len(spans)} spans identical in the three bins')
    got = {}
    for t in TASKS:
        n = 256 if t[2] == 8 else 32; got[t[0]] = (n, merge(run(t, passes=n, arg=lambda i: i % 4)))
    cnt = {hex(k): len(v[1]) for k, v in got.items()}
    n, m = got[0x4907C]; slow = {hex(a): 8 * n // k for a, o, k, f in m if k != n}
    report('A2', sorted(set(slow.values())) == [128, 256] and all(k == n for t in TASKS if t[0] != 0x4907C and t[2] for a, o, k, f in got[t[0]][1] for n in [got[t[0]][0]]),
           f'inside the 8 ms list, period in ms: {slow}; every other timed list makes all its calls on every pass')
    b = {g: {hex(t[0]): len(merge(run(t, gate=g, passes=32))) for t in TASKS} for g in (0xFF, 1)}
    report('B1', sum(b[1].values()) < sum(b[0xFF].values()) < 100, f'[8EDC] = 0xFF: {b[0xFF]}; [8EDC] = 1: {b[1]}')
    st = {hex(t[0]): len(static_calls(t[0], t[1])) for t in TASKS}; want = {k: cnt[k] + b[0xFF][k] + b[1][k] for k in cnt}; want['0x4aa58'] += 1
    report('A1', st == want, f'calls in normal running {cnt}, together {sum(cnt.values())}; with the two short lists of B1 this is every jsr in the bytes (0x06F0B8 stands twice in 0x04AA58)')
    by = {s: {a for l in run(TASKS[-1], passes=8, arg=lambda i, s=s: s) for a in l} for s in range(4)}
    odd = {hex(a): [s for s in by if a in by[s]] for a in set.union(*by.values()) if not all(a in by[s] for s in by)}
    report('C1', odd == {'0x6f0b8': [0, 2]}, f'0x04AA58: calls that depend on the crank step 0..3: {odd}; 0x03A8C8 and 0x0903EA run every 4th call by the counter [8322]')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    if '--table' in sys.argv:
        nm = names(); last = None
        for r in rows():
            if r['task'] != last: last = r['task']; print(f'\n  TASK {last}')
            print(f"  {r['order']:4d}  {r['rate']:22s} {r['function']}  {nm.get(int(r['function'], 16), '(no label)')}")
        for g in (0xFF, 1):
            print(f'\n  ONLY WITH [8EDC] = 0x{g:02X}')
            for t in TASKS:
                for a, o, k, f in merge(run(t, gate=g, passes=32)): print(f'        0x{t[0]:06X} -> 0x{a:06X}  {nm.get(a, "(no label)")}' + ('' if k == 32 else f'   (every {32 // k}th pass)'))
        sys.exit(0)
    if '--json' in sys.argv:
        json.dump(dict(doc='every call made by the periodic and crank tasks; written by scripts/trace/emu_task_lists.py --json (item 295)', calls=rows()),
                  open(sys.argv[sys.argv.index('--json') + 1], 'w'), indent=0)
        sys.exit(0)
    sys.exit(main())
