#!/usr/bin/env python3
"""Row 181: the background loop 0x00E1B0, its ROM check, the 100 ms task limit, and the ECU's own fault log at 0xFFFF2060."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import BINS, C, A, mk, call
OK = []
def report(n, good, s):
    OK.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
def car(R=C):
    e = mk(R); e.halt = []; e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); e.stub(0x11880, r0=0)
    e.stub(0xFBA4, fn=lambda *a: e.halt.append(1)); call(e, 0x1076A); return e
def log(e):
    return [('%04X' % e.read(A(0x2064 + 12 * i), 2), e.read(A(0x2068 + 12 * i), 4), e.read(A(0x206C + 12 * i), 1)) for i in range(e.read(A(0x2060), 1))]
def refs(R, t):
    """literal words, bsr and bra that name t"""
    n = R.count(struct.pack('>I', t))
    for a in range(t - 4096 & ~1, t + 4096, 2):
        w = struct.unpack_from('>H', R, a)[0]
        if w >> 12 in (0xA, 0xB) and a + 4 + 2 * ((w & 0xFFF) - (0x1000 if w & 0x800 else 0)) == t: n += 1
    return n
def bad(i):
    b = bytearray(C); a = struct.unpack_from('>I', C, 0xFFB80 + 12 * i)[0]; b[a + 0x103] ^= 1; return bytes(b)
if __name__ == '__main__':
    e = car(bad(1)); r = []
    for _ in range(5): call(e, 0x101BA)
    r = {n: refs(R, 0x100AE) for n, R in BINS.items()}
    report('B1', log(e) == [] and not e.halt and not any(r.values()), f'background ROM check does nothing until [5B8C] = 2, even with a damaged ROM; references to 0x0100AE, the only writer of that 2: {r}')
    e = car(); r = []
    for i in range(1, 12): e.write(A(0x5B8A), 1, i); e.write(A(0x5B8C), 1, 2); call(e, 0x101BA); r.append(e.read(A(0x5B8C), 1))
    f = car(bad(3)); f.write(A(0x5B8A), 1, 3); f.write(A(0x5B8C), 1, 2); call(f, 0x101BA)
    report('B2', r == [0] * 11 and not log(e) and log(f) == [('7100', 3, 1)] and not f.halt, f'if it were asked: 11 regions good, a damaged one is logged {log(f)} and nothing stops')
    e = car(); e.write(A(0x5B9A), 1, 1); n = 0
    while not e.halt and n < 300: call(e, 0x109B8); n += 1
    q = car()
    for k in range(1000):
        q.write(A(0x5B9A), 1, 1)
        for _ in range(100): call(q, 0x109B8) if k < 3 else None
        q.call(0x10A46, regs={4: 10})
    report('B3', n == 101 and log(e) == [('2000', 10, 1)] and not q.halt, f'a task still waiting at the {n}st 1 ms pass: logged {log(e)}, then the endless loop; one that starts every 100 ms is fine')
    r = []
    for left in (200, 64, 63):
        e = car(); p = struct.unpack_from('>I', C, 0x11CD4)[0]
        for i in range(left): e.write(p + 4 * i, 4, 0xC33C3CC3)
        e.write(p + 4 * left, 4, 0); call(e, 0x10A78); r.append((left * 4, log(e), len(e.halt)))
    report('B4', [bool(x[1]) for x in r] == [False, False, True] and not any(x[2] for x in r), f'unused stack: (bytes left, log, stops) {r}')
    e = car()
    for c, v in ((0x7100, 3), (0x9000, 0), (0x9000, 0), (0x2000, 9), (0x4000, 4), (0x5000, 1), (0x8000, 1)): e.call(0x10800, regs={4: c, 5: v})
    report('B5', log(e) == [('7100', 3, 1), ('9000', 0, 2), ('2000', 9, 1), ('4000', 4, 1), ('5000', 1, 1)] and e.read(A(0x20A0), 2) == 0x8000, f'the log keeps five different codes with their first value and a count; the last code of all is at [20A0]: {log(e)}')
    r = {n: refs(R, 0x1076A) for n, R in BINS.items()}
    report('B6', set(r.values()) == {1} and C.count(struct.pack('>I', 0xFFFF2060)) == 3, f'one place clears it, 0x00E50E (event 18, posted when the mark 0x55AA at [2000] is gone): {r}; no other code reads it')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
