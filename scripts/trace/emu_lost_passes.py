#!/usr/bin/env python3
"""Row 208: what the operating system does when a task is still busy or a message queue is full."""
import math, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g4 = lambda a: int.from_bytes(C[a:a + 4], 'big')
# the emulator cannot write SR: blank the interrupt-mask writes of the task request for the emulation only
P = bytearray(C)
for a, b in ((0x2EFE, 0x420E), (0x2F06, 0x4D0E), (0x2F54, 0x4D0E), (0x2F5A, 0x4D0E)):
    assert P[a:a + 2] == b.to_bytes(2, 'big'); P[a:a + 2] = b'\x00\x09'
P = bytes(P)
def rig():
    e = mk(P)
    for a in list(range(0x1100, 0x1300, 4)) + list(range(0x4500, 0x5C00, 4)): e.write(A(a), 4, 0)
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
    e.halt = []; e.stub(0xFBA4, fn=lambda m: m.halt.append('halt')); e.stub(0x10800, fn=lambda m: m.halt.append((hex(m.R[4]), m.R[5])))
    return e
def go(e, f, **r): e.steps = 0; e.call(f, regs={int(k[1:]): v for k, v in r.items()}, max_steps=10**6); return e.R[0] & 0xFF
POST = {7: 0xFE5C, 8: 0xFE8E, 11: 0xFEEC, 9: 0xFF1E, 12: 0xFF50, 5: 0xFF82, 6: 0xFFBE}
if __name__ == '__main__':
    sp = ((0x2EDC, 0x2F82), (0xF870, 0xFA20), (0xFE5C, 0x10012), (0x107B6, 0x10800), (0x109B8, 0x10A78), (0x3F84, 0x4054), (0x11BA4, 0x11BC4))
    report('O1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    lim = {i: C[0x3F84 + 16 * i + 12] for i in range(13)}
    report('O2', all(v == 2 for i, v in lim.items() if i not in (0, 10)), f'requests a task can hold at once (one running, one waiting): {lim}')
    r = {}
    for t, f in POST.items():
        rec = g4(0x3F84 + 16 * t + 4); v = []
        for outstanding, n in ((1, 1), (1, 300), (0, 1)):
            e = rig(); e.write(rec, 4, 0); e.write(A(0x5B90 + t), 1, outstanding)
            for k in range(n): go(e, f, r4=0)
            v.append((e.read(A(0x5BAE + t), 1), e.read(A(0x5B90 + t), 1), e.halt[:1]))
        r[t] = v
    report('O3', all(v[0] == (1, 1, []) and v[1] == (255, 1, []) and v[2][2] == [('0x2000', t)] for t, v in r.items()),
           f'task already holds two requests: (lost count at [5BAE + task], open requests, stop) after 1 and after 300 lost ones, and when no request was open: {r[7]}; the same for tasks {sorted(r)}')
    w = {}
    for t in (5, 7, 9):
        e = rig(); e.write(A(0x5B90 + t), 1, 1); k = 0
        while not e.halt and k < 300: go(e, 0x109B8); k += 1
        w[t] = (k, e.halt)
    report('O4', all(v == (101, [('0x2000', t), 'halt']) for t, v in w.items()), f'a request that is never started: (1 ms passes, log entry and stop) {w}')
    q = {}
    for i in range(4):
        e = rig(); e.stub(0x2EDC, r0=0); res = []
        for k in range(300):
            for j in range(5): e.write(A(0x4000 + 4 * j), 4, k * 16 + j)
            res.append(go(e, 0xF870, r4=i, r5=A(0x4000)))
        first = []
        while go(e, 0xF97C, r4=i, r5=A(0x4100)) == 0: first.append(e.read(A(0x4100), 4) >> 4)
        q[i + 1] = (res.count(0), set(res[res.count(0):]), first == list(range(res.count(0))))
    report('O5', {k: v[0] for k, v in q.items()} == {1: 10, 2: 10, 3: 30, 4: 230} and all(v[1] == {2} and v[2] for v in q.values()), f'message queues of tasks 1 to 4: (places, answer when full, read back oldest first) {q}')
    def rnd(x): e = rig(); e.steps = 0; e.call(0x3DAC, fregs={4: x}); return e.fr(0)
    z = {x: rnd(x) for x in (2.0, 2.4, 2.6, -2.4, -2.6, 1e9)}
    report('O6', all(z[x] == math.floor(x) for x in z), f'0x003DAC rounds down: {z}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
