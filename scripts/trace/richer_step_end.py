#!/usr/bin/env python3
"""Plan row 1810, item 1732: what ends the richer aim (-0.06 lambda, cell [77D8]) that follows a lift of over 5 s.
The real tests 0x082B40.. and 0x033380 run on fed-in signals, as in lean_step_without_cut.py (item 932).  Times count from the end of the long lift."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_rear_sensor_response as RS, emu_requested_torque as T
from emu_torque_self_tests import A as AD, BINS, call
B, W, L = RS.B, RS.W, RS.L; OK = []; P = .032
LOAD, FRONT, REAR = L(0x63F8), L(0x6540), L(0x43FC)
# name: (changed signals at second s, (start, length) of a second lift in s or None, seconds to run)
CASES = {'steady': (lambda s: {}, None, 9), 'load 0.15 at 6 s for 0.07 s': (lambda s: {LOAD: .15 if 6 <= s < 6.07 else .6}, None, 9),
         'front 0.15 off at 6 s for 0.07 s': (lambda s: {FRONT: 1.15 if 6 <= s < 6.07 else 1.}, None, 9), 'load 0.15 until 4 s': (lambda s: {LOAD: .15 if s < 4 else .6}, None, 9),
         'rear sensor at 0.3 V at 8 s': (lambda s: {REAR: .05 if s < 8 else .3}, None, 9.5), 'load 0.15 at 6 s, rear 0.3 V at 8 s': (lambda s: {LOAD: .15 if 6 <= s < 7 else .6, REAR: .05 if s < 8 else .3}, None, 9.5),
         'lift of 2 s at 7 s': (lambda s: {LOAD: .15 if 7 <= s < 9 else .6}, (7, 2), 11), 'lift of 2 s at 7 s, load kept up': (lambda s: {}, (7, 2), 11),
         'lift of 2 s at 2 s': (lambda s: {LOAD: .15 if 2 <= s < 4 else .6}, (2, 2), 6), 'lift of 7 s at 7 s': (lambda s: {LOAD: .15 if 7 <= s < 14 else .6}, (7, 7), 16)}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def go(j):
    b, nm = j; x, again, tail = CASES[nm]; e = RS.new(BINS[b]); RS.put(e, {B(0x65F6): 0, B(0x7464): 0}); tr = []

    def run(n, sig):
        for k in range(n):
            RS.step(e, 1, lambda q: sig(k))
            if e.t % 2 == 0: RS.put(e, {B(0x7912): 1}); call(e, 0x33380)
            tr.append((e.read(AD(0xA4DD), 1), e.read(AD(0xA4D5), 1), e.read(AD(0x7824), 2), round(T.b2f(e.read(AD(0x77D8), 4)), 3)))
    run(150, lambda k: {REAR: .75})
    run(230, lambda k: {B(0x7C9D): 1, B(0x6554): int(k > 5), W(0x6550): max(0, (k - 5) // 2), REAR: max(.05, .75 - .7 * max(0, k - 8) / 20)})
    a, z = (round(v / P) for v in (again[0], sum(again))) if again else (10**9, 10**9)

    def after(k):
        cut = a <= k < z; lean = k < 8 or a + 5 < k < z + 8; n = (k - a - 5) // 2 if k > a + 5 else 116
        return {B(0x7C9D): int(cut), B(0x6554): int(lean), W(0x6550): min(n, (z - a) // 2) if k > a + 5 else 116, REAR: .05, **x(k * P)}
    i = len(tr); run(round(tail / P), after); q = tr[i:]
    first = lambda f: next((round(k * P, 1) for k, v in enumerate(q) if k > 12 and f(v)), None)
    top = max(range(len(q)), key=lambda k: q[k][2])
    jump = [(round(k * P, 1), q[k - 1][2], q[k][2]) for k in range(13, len(q)) if abs(q[k][2] - q[k - 1][2]) > 1]
    return j, dict(test_over=first(lambda v: v[0] == 0), step_over=first(lambda v: v[3] == 0), loaded=q[12][2], jumps=jump, left=q[-1][2])


if __name__ == '__main__':
    import glob
    import lean_step_without_cut as Z
    c = list(BINS)[-1]
    with Pool(6) as p:
        lg = p.map_async(Z.log, sorted(glob.glob(Z.LOGS + '*20.19*/log*.csv')), 1)
        X = {k[1]: v for k, v in p.imap(go, [(c, n) for n in CASES], 1)}; S = [x for z in lg.get() for x in z[0]]
    for n, v in X.items(): print(f'   {n}: {v}')
    N = list(CASES); g = lambda k, w: X[N[k]][w]
    say('G1', g(0, 'test_over') is None and all(6 <= g(k, 'test_over') <= 6.3 for k in (1, 2)) and g(3, 'test_over') is None, 'more than 5 s after the lift two or three passes of low load, or of a front lambda 0.1 off, end the sensor test; before that they do nothing')
    say('G2', all(g(k, 'step_over') is None and g(k, 'left') > 1900 for k in (0, 1, 2, 3)), 'the richer aim does not end with the test: its counter runs on')
    say('G3', all(8 <= g(k, 'step_over') <= 8.4 for k in (4, 5)), 'the rear sensor at 0.3 V (limit 0.25) ends it at once, test over or not')
    j = [X[N[k]]['jumps'][0][2] for k in (6, 7, 8, 9)]
    say('G4', j == [654, 2188, 2188, 2188], f'counter after a second lift: 2 s long {j[0]} (42 s left); the same with the load kept up, or within 5 s of the first, {j[1]}; 7 s long {j[3]} (140 s)')
    q = [x for x in S if x[0] < 4.8 and 5 < x[6] and x[2] >= 6 and 140 - x[6] > 60]; at = [x for x in q if x[2] == 42]
    say('L1', max(x[2] for x in q) == 42 and len(at) > 8, f'logs: {len(q)} short lifts with over 60 s of the 140 left; the step afterwards: {len(at)} times 42 s, {len(q) - len(at)} times less, never more')
    lo = [x for x in S if x[0] < 4.8 and 5 < x[6] < 135 and x[2] > 42]
    for x in lo: print(f'   over 42 s: {x[5]} t={x[4]:.0f}, lean for {x[0]:.1f} s, step {x[2]} s, {140 - x[6]:.0f} s of the 140 were left')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
