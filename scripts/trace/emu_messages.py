#!/usr/bin/env python3
"""Row 211: the message table of the operating system: which messages wait in a queue, what a full queue does, and the power-hold votes."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda a, n=4: int.from_bytes(C[a:a + n], 'big')
GROUP = {0: 9, 1: 15, 2: 2}
def rig():
    e = mk(C)
    for a in range(0x4500, 0x5C00, 4): e.write(A(a), 4, 0)
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
    return e
def send(e, grp, no, arg=0x5000):
    e.steps = 0; e.call(0xDCE4, regs={4: grp, 5: no, 6: A(arg)}); return e.R[0] & 0xFF
def keyoff(count, a, b, stopped=1, off=1000):
    e = mk(C); hit = []
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    e.stub(0x22F92, r0=stopped); e.stub(0x5CC9A, r0=0); e.stub(0x5CA42, r0=0); e.stub(0x5CA32, r0=0); e.stub(0x5AE60, r0=0); e.stub(0x4AE6A, r0=0)
    e.stub(0xFACA, fn=lambda m: hit.append(1))
    for p, n, v in ((0x65A9, 1, 0), (0x65BC, 1, 0), (0x8CAD, 1, 0), (0x6C4E, 1, 1), (0xB000, 1, 0), (0x8E98, 1, 1), (0x8E9A, 1, a), (0x8E9B, 1, b), (0x8E9C, 2, off), (0x8E9E, 2, count), (0x8EA0, 4, 0)): e.write(A(p), n, v)
    e.call(0x5AB44, regs={4: 0}, max_steps=20000); return bool(hit)
if __name__ == '__main__':
    sp = ((0x11B98, 0x11BA4), (0x11C10, 0x11C88), (0x11D1C, 0x11D64), (0x9A760, 0x9A770), (0xDCE4, 0xDD52), (0x5AB44, 0x5ADF2))
    report('M1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    direct, queued = [], {}
    for grp, n in GROUP.items():
        b = g(0x11B98 + 4 * grp)
        for no in range(n):
            h = g(b + 8 * no + 4); e = rig(); got = []; e.stub(h, fn=lambda m: got.append('called')); e.stub(0xF870, fn=lambda m: (got.append(m.R[4] & 0xFFFF), m.R.__setitem__(0, 0)))
            send(e, grp, no); (direct if got == ['called'] else queued.setdefault(got[0] + 1, [])).append((grp, no) if got == ['called'] else (grp, no, hex(h)))
    report('M2', len(direct) + sum(map(len, queued.values())) == 26, f'26 messages (group, number): done at once by the sender {direct}; put in the queue of task: {queued}')
    r = {}
    for grp, no, q in ((1, 8, 10), (2, 1, 10), (1, 9, 30), (0, 1, 230)):
        e = rig(); e.stub(0x2EDC, r0=0); e.stub(0x107B6, r0=0); a = [send(e, grp, no) for _ in range(q + 3)]; r[(grp, no)] = (a.count(0), a[q:])
    report('M3', all(v == (q, [1, 1, 1]) for v, q in zip(r.values(), (10, 10, 30, 230))), f'(taken, answers after that): {r}; the sender gets 1 = not taken')
    k = {'votes equal': keyoff(100, 14, 14), 'one job not done': keyoff(100, 14, 13), 'one job not done, 10 minutes': keyoff(18749, 14, 13), 'engine still turning, 10 minutes': keyoff(18749, 14, 14, stopped=0), 'votes equal, 5 passes': keyoff(4, 14, 14)}
    report('M4', list(k.values()) == [True, False, True, True, False], f'switches its own power off: {k}; limit 18750 passes x 32 ms = {18750 * .032:.0f} s; shortest key-off time {g(0xD97E8, 2)} passes = {g(0xD97E8, 2) * .032:.1f} s, off seen after {g(0xD97E4, 2)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
