#!/usr/bin/env python3
"""Row 213: the millisecond clock and which task list falls on which millisecond; watchdog pulse; spare timers."""
import re, sys
from collections import Counter
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def lit(a): return [hex(m.start()) for m in re.finditer(re.escape(a.to_bytes(4, 'big')), C)]
def clock(n):
    """list of (ms, event) for n calls of the 1 ms routine; task 12 answered at once by the slow tick"""
    e = mk(C); out = []; now = [0]
    for a in (0x5BBC, 0x5BBE): e.write(A(a), 2, 0)
    def ev(m): out.append((now[0], m.R[4] & 0xFF, m.R[5] & 0xFF))
    e.stub(0xFDB4, fn=ev)
    for t in range(n):
        now[0] = t; k = len(out); e.steps = 0; e.call(0x10D10)
        if any(x[1] == 4 for x in out[k:]): e.steps = 0; e.call(0x10D58)
    return out
if __name__ == '__main__':
    sp = ((0x10D10, 0x10F16), (0x10F4C, 0x11044), (0x118AC, 0x118E6), (0x11E4C, 0x11E66), (0x11EFA, 0x11F16), (0x11CA8, 0x11CC8))
    report('T1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    N = 4096; o = clock(N); per = {}; ph = {}
    for ev in range(13):
        t = [x[0] for x in o if x[1] == ev]; per[ev] = {b - a for a, b in zip(t, t[1:])}
    want = {0: 1, 1: 4, 3: 8, 4: 8, 5: 8, 6: 16, 7: 32, 8: 64, 9: 128, 10: 256, 11: 512, 12: 1024}
    report('T2', all(per[k] == {v} for k, v in want.items()), f'time between two sends, ms: { {k: sorted(v) for k, v in per.items() if v} }')
    slow = {t: [x[1] for x in o if x[0] == t and x[1] >= 6 and x[1] <= 12] for t in range(N)}
    c4 = {x[0] % 4 for x in o if x[1] == 1}; c8 = {x[0] % 8 for x in o if x[1] == 4}
    report('T3', max(map(len, slow.values())) == 1 and c4 == {2} and c8 == {4}, f'never two slow lists in one pass; the 4 ms and 8 ms jobs fall on different milliseconds (4 ms on {c4} of 4, 8 ms on {c8} of 8); passes without any slow list: {sum(not slow[t] for t in range(N) if t % 8 == 4)} of {N // 8}')
    e = mk(C); pin = []; rd, wr = e.read, e.write; st = [0x1234]
    e.read = lambda a, n: st[0] if (a & 0xFFFFFFFF) == 0xFFFFF738 else rd(a, n)
    def w(a, n, v):
        if (a & 0xFFFFFFFF) == 0xFFFFF738: st[0] = v & 0xFFFF; pin.append(st[0])
        else: wr(a, n, v)
    e.write = w; e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); wait = []; e.stub(0xBEAB8, fn=lambda m: wait.append(m.R[4])); e.call(0x118AC)
    report('T4', pin == [0x9234, 0x1234] and wait == [300, 300], f'0x0118AC: watchdog pin high, wait {wait[0]}, low, wait {wait[1]} (values written {[hex(x) for x in pin]})')
    lits = {hex(a): lit(a) for a in (0x10DF4, 0x10E12, 0x10F4C)}
    report('T5', not any(lits.values()), f'places in the ROM that hold the address of the three spare-timer routines: {lits}')
    def good(v):
        e = mk(C); e.write(A(0x20AC), 4, v); e.call(0x11E4C); return e.R[0] & 0xFF
    r = {hex(v): good(v) for v in (0x0000FFFF, 0x0005FFFA, 0x00050005)}
    report('T6', r == {'0xffff': 0, '0x5fffa': 0, '0x50005': 1}, f'0x011E4C on the kept start counter [20AC]: {r} (1 = damaged)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
