#!/usr/bin/env python3
"""Row 214: five small slow-task and start-up routines."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(b=()):
    e = mk(C)
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    for p, v in b: e.write(A(p), 1, v)
    return e
R1 = lambda e, p: e.read(A(p), 1)
if __name__ == '__main__':
    sp = ((0x14454, 0x14484), (0x16240, 0x1625A), (0x1672C, 0x1675C), (0x18630, 0x18656), (0x18672, 0x1868C), (0x18BC6, 0x18BD2), (0x16544, 0x1654E), (0x63690, 0x637C0))
    report('P1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    r = {}
    for lim in (0., 1800., 9000.):
        e = rig(((0x5DF0, 0xEE), (0x5DF1, 0xEE), (0x5D86, 0x55))); e.write(A(0x7C78), 4, T.f2b(lim)); e.stub(0x58524, r0=0); e.stub(0x2B220, r0=0); e.call(0x14454); r[lim] = (R1(e, 0x5DF0), R1(e, 0x5DF1), R1(e, 0x5D86))
    report('P2', all(v[2] == 0x55 for v in r.values()) and len({v for v in r.values()}) == 1, f'0x014454 with overrun limit [7C78] = {list(r)}: test results ([5DF0], [5DF1]) and live flag [5D86]: {r}')
    e = rig(); e.stub(0x615C, r0=0); got = []; e.stub(0x5C84, fn=lambda m: got.append((hex(m.R[5]), m.R[6]))); seq = []
    for key, bus in ((0, 1), (1, 0), (1, 1), (1, 1)):
        e.write(A(0x8E98), 1, key); e.stub(0x615C, r0=bus); e.steps = 0; e.call(0x1672C); seq.append((key, bus, len(got), R1(e, 0x5E4D)))
    report('P3', [s[2] for s in seq] == [0, 0, 1, 1], f'0x01672C (key-off state, bus-fault bit, restarts so far, [5E4D]): {seq}; restart = {got}')
    e = rig(((0x20BC, 7), (0x20BE, 9))); e.call(0x16240); k = (e.read(A(0x20BC), 2), e.read(A(0x20BE), 2))
    report('P4', k == (0xFF, 0xFF), f'0x016240 sets the kept counts [20BC], [20BE] to 0 with a good check byte: {[hex(x) for x in k]}')
    r = {}
    for a in (0, 1):
        for b in (0, 1): e = rig(); e.stub(0x1A18E, r0=a); e.stub(0x1C090, r0=b); e.call(0x18630); r[(a, b)] = e.R[0] & 0xFF
    report('P5', r == {(0, 0): 0, (0, 1): 1, (1, 0): 1, (1, 1): 1}, f'0x018630 = 1 when either kept cruise block is damaged: {r}')
    order = []; e = rig()
    for f in (0x1871E, 0x18BD2, 0x1895A, 0x18BC6, 0x18C5E, 0x18CB6): e.stub(f, fn=lambda m, f=f: order.append(hex(f)))
    e.call(0x18672); r = []
    for v in (0, 1, 2): e = rig(((0x5FD6, v), (0x5FCF, 9))); e.call(0x18BC6); r.append(R1(e, 0x5FCF))
    report('P6', len(order) == 6 and r == [0, 1, 0], f'0x018672 runs the cruise inputs in this order: {order}; [5FCF] = 1 when [5FD6] = 1: {r}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
