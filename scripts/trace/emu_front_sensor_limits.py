#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/front_sensor_limits_trace.txt -- how the front-sensor test ends and what stores its codes
(Batch 15 row 65, corrections item 260).

    python3 scripts/trace/emu_front_sensor_limits.py          (a few seconds)

  I1  code, constants, pointer tables and the four code enable bytes identical in 20.19c, stock and 20.19e
  A1  0x06A568: the test is done when both counts [94A6], [94A7] reach the limit
  B1  0x06A61C stores nothing before the test is done or before 90 s of driving data
  B2  a healthy sensor clears all four codes
  B3  each limit on its own: which code number it sets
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
NAME = {149: 'P015B', 150: 'P015A', 151: 'P014D', 152: 'P014C'}


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


F = {0x93C0: 60000., 0x93DC: 40000., 0x9398: 2.5, 0x93A0: 2., 0x93AC: 5., 0x93B0: 5., 0x93B4: 5., 0x93B8: 5., 0x93BC: 5., 0x93C4: .5, 0x9384: 0.}
W = {0x945E: 12000, 0x9460: 12000, 0x946E: 60, 0x9470: 60, 0x94A0: 25, 0x9498: 25}


def judge(done=1, **ch):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x9340, 0x9560, 4): e.write(A(a), 4, 0)
    f, w = dict(F), dict(W)
    for k, v in ch.items():
        a = int(k[1:], 16); (w if a in w else f)[a] = v
    for a, v in f.items(): e.write(A(a), 4, T.f2b(v))
    for a, v in w.items(): e.write(A(a), 2, v)
    e.write(A(0x94B9), 1, done)
    s, c = set(), set()
    e.stub(0x582AC, r0=0); e.stub(0x58318, r0=0); e.stub(0x58404, r0=0)
    e.stub(0x9ED90, fn=lambda m: s.add(m.R[4] & 0xFF)); e.stub(0x9EDEC, fn=lambda m: c.add(m.R[4] & 0xFF))
    e.steps = 0; e.call(0x6A61C)
    return sorted(NAME[x] for x in s), sorted(NAME[x] for x in c)


def done(n, m):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x9340, 0x9560, 4): e.write(A(a), 4, 0)
    e.write(A(0x94A6), 1, n); e.write(A(0x94A7), 1, m); e.steps = 0; e.call(0x6A568)
    return e.read(A(0x94B9), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x6A2E0, 0x6AFDC), (0x97590, 0x97860), (0xC4780, 0xC47A0), (0xC48E0, 0xC4940), (0xC51A0, 0xC52A0), (0x9A805, 0x9A809))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans) and C[0x9A805:0x9A809] == b'\1\1\1\1', f'{len(spans)} spans identical in the three bins; enable bytes {list(C[0x9A805:0x9A809])}')
    n = C[0xC4798]; q = [done(n, n), done(n - 1, n), done(n, n - 1)]
    report('A1', q == [1, 0, 0], f'limit {n} usable swings each way: {q}')
    b = [judge(done=0), judge(x945E=11249), judge(x9460=11249), judge(x946E=49), judge(x9470=49), judge(x93C0=0.)]
    report('B1', all(x == ([], []) for x in b), 'test not done, 89.99 s of data, 49 swings: nothing stored or cleared')
    ok = judge(); report('B2', ok == ([], sorted(NAME.values())), f'cleared {ok[1]}')
    cases = {'response [9398] below the minimum [93A0]': (dict(x9398=1.9), ['P014C', 'P014D']),
             'both delays 54 passes = 432 ms': (dict(x94A0=54, x9498=54), ['P015A', 'P015B']), 'one delay 432 ms': (dict(x94A0=54), []),
             '[93B0] > 10 with [93C4] < 0.39': (dict(x93B0=11., x93C4=.38), ['P014C']), '[93B4] > 10 with [93C4] > 0.63': (dict(x93B4=11., x93C4=.64), ['P014D']),
             '[93B0] > 150 and [93B8] > 200': (dict(x93B0=151., x93B8=201.), ['P015A']), '[93B4] > 100 and [93BC] > 150': (dict(x93B4=101., x93BC=151.), ['P015B']),
             '[9384] > 0.1': (dict(x9384=.11), ['P015A', 'P015B'])}
    got = {k: judge(**v)[0] for k, (v, _) in cases.items()}
    report('B3', all(got[k] == w for k, (_, w) in cases.items()), f'{got}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
