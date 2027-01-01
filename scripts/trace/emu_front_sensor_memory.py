#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_sensor_memory_trace.txt -- what the kept block 0xFFFF238C..2473 holds and when it is cleared
(Batch 17 row 84, corrections item 279).

    python3 scripts/trace/emu_front_sensor_memory.py          (a few seconds)

  I1  code and the result table 0x09C18C identical in 20.19c, stock and 20.19e
  A1  0x06A61C leaves the measured value and its limit of the last front-sensor test in the block (healthy, slow, unfinished test)
  A2  test 0xdf is the shorter of the two average delays, in ms
  B1  0x067460: cleared at a restart; the three counters [238C] [2390] [2394] stay when byte [A59C] says "codes were cleared"
  C1  0x0678D6 copies every value to its twin, 0x0677B8 copies the twins back
  D1  one flipped bit in any value makes the check 0x067234 (values) or 0x067534 (twins) answer 1
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402
import emu_front_sensor_limits as L       # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
RECS = [struct.unpack('>6I', C[a:a + 24]) for a in range(0x9C18C, 0x9C290, 24)]
VALS = [0x238C, 0x2390, 0x2394] + [0x2398 + 8 * i for i in range(22)] + [0x2448 + 4 * i for i in range(11)]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mach():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
    return e


def run(e, *f):
    for x in f: e.steps = 0; e.call(x)
    return e.R[0]


def judge(done=1, **ch):
    e = mach()
    for a in range(0x9340, 0x9560, 4): e.write(A(a), 4, 0)
    e.write(A(0xA59C), 1, 0); run(e, 0x67460)
    f, w = dict(L.F), dict(L.W)
    for k, v in ch.items():
        a = int(k[1:], 16); (w if a in w else f)[a] = v
    for a, v in f.items(): e.write(A(a), 4, T.f2b(v))
    for a, v in w.items(): e.write(A(a), 2, v)
    e.write(A(0x94B9), 1, done); e.stub(0x582AC, r0=0); e.stub(0x9ED90, r0=0); e.stub(0x9EDEC, r0=0)
    run(e, 0x6A61C)
    out = {}
    for tid, flag, val, lo, hi, _ in RECS:
        g = lambda p: e.read(p, 2) if p > 0xFFFF0000 else struct.unpack('>H', C[p:p + 2])[0]
        out[tid >> 24] = (e.read(flag, 1), g(val), g(lo), g(hi))
    return out


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x67136, 0x6772A), (0x677B8, 0x679F4), (0x6B258, 0x6B402), (0x6AFD4, 0x6B228), (0x9C18C, 0x9C294), (0x976BC, 0x97740))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    h, sl, u = judge(), judge(x94A0=54, x9498=54), judge(done=0)
    show = {hex(k): v[1:] for k, v in h.items()}
    report('A1', h[0xDF][1:] == (200, 0, 424) and sl[0xDF][1] == 432 and all(v[0] == 0 for v in h.values()) and all(v[0] == 1 and v[1] == 0 for v in u.values()),
           f'test id: (value, low limit, high limit), healthy {show}; slow sensor 0xdf = {sl[0xDF][1]}; unfinished test: all still "not done"')
    d = [judge(x94A0=a, x9498=b)[0xDF][1] for a, b in ((25, 40), (40, 25), (30, 40), (54, 54))]
    report('A2', d == [200, 200, 240, 432], f'test 0xdf with delays 25/40, 40/25, 30/40, 54/54 passes: {d} = the shorter one x 8 ms')
    q = {}
    for cl in (0, 1):
        e = mach(); e.write(A(0xA59C), 1, cl)
        for i, v in enumerate(VALS[:25]): e.write(A(v), 4, (100 + i) << 16 | (0xFFFF ^ (100 + i)))
        run(e, 0x67460); q[cl] = [e.read(A(v), 2) for v in VALS[:25]]
        q[cl] = (q[cl][:3], set(q[cl][3:]))
    a4 = [e.read(A(v), 1) for v in VALS[25:]]
    report('B1', q[0] == ([0, 0, 0], {0}) and q[1] == ([100, 101, 102], {0}) and a4 == [1] * 11, f'[A59C] = 0: counters {q[0][0]}, results {q[0][1]}; = 1: counters {q[1][0]}, results {q[1][1]}')

    def full():
        e = mach(); e.write(A(0xA59C), 1, 0); run(e, 0x67460)
        for i in range(22): e.write(A(0x2398 + 8 * i), 4, (500 + i) << 16 | (0xFFFF ^ (500 + i)))
        run(e, 0x678D6); return e
    e = full(); tw = [e.read(A(0x239C + 8 * i), 2) for i in range(22)]; ok = run(e, 0x67234) & 0xFF, run(e, 0x67534) & 0xFF
    for i in range(22): e.write(A(0x2398 + 8 * i), 4, 0x0000FFFF)
    run(e, 0x677B8); back = [e.read(A(0x2398 + 8 * i), 2) for i in range(22)]
    report('C1', tw == back == [500 + i for i in range(22)] and ok == (0, 0), 'all 22 numbers went to the twins and came back; both checks clean')
    bad = []
    for v in VALS:
        e = full(); e.write(A(v), 1, e.read(A(v), 1) ^ 1); bad.append(run(e, 0x67234) & 0xFF)
    for v in VALS[3:]:
        t = v + (4 if v < 0x2448 else 2); e = full(); e.write(A(t), 1, e.read(A(t), 1) ^ 1); bad.append(run(e, 0x67534) & 0xFF)
    report('D1', bad == [1] * 69, f'{len(bad)} single-bit faults, {sum(bad)} found')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
