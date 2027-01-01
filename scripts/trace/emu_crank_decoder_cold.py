#!/usr/bin/env python3
"""Corrections item 303: the crank position decoder 0x0073F2 fed tooth by tooth from a modelled 36-2-2-2 crank wheel.

  I1  same code and limits in stock, 20.19c and 20.19e
  A1  even speed: teeth until the position is known, from all 30 start teeth; the position then stays right
  A2  the slowest even cranking speed that still gives a position
  B1  uneven cranking (two slow spots per turn): how uneven it may be before the first position is wrong
  C1  position known, then speed becomes uneven: wrong and lost positions with [4171] = 0 and = 1
  C2  position known, then one tooth is missed: the same comparison
  C3  [4171] does nothing before the position has been confirmed once
"""
import math, os, random, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import multiprocessing as mp
from emu_torque_self_tests import A, BINS, C, mk, call

CLOCK = 4e6          # counts per second: 1.2e8 / counts for 180 degrees = rpm (item 32)
WHEEL = list(range(0, 13)) + list(range(15, 31)) + [33]          # teeth on 36 positions: 13, gap, 16, gap, 1, gap
SLOT = {q: (q + 18) % 36 for q in WHEEL}          # slot number [4165] when the position is right
ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def crank(cold, rpm, ripple, phase=0, start=0, revs=5, calm=0, drop=None, noise=0., seed=0, cold_from=0):
    """list of (right, enabled) per tooth; ripple starts after `calm` turns, [4171] is written at tooth cold_from"""
    e = mk(C)
    for a in range(0x4000, 0x4300):
        e.write(A(a), 1, 0)
    for f in (0x773A, 0x718A, 0x76B0):
        e.stub(f, r0=0)
    call(e, 0x72A2)
    r = random.Random(seed)
    teeth = [k * 36 + p for k in range(revs) for p in WHEEL][start:]
    t, prev, out = 0., None, []
    for i, q in enumerate(teeth):
        if i == drop:
            continue
        if i == cold_from:
            e.write(A(0x4171), 1, cold)
        p = 10.
        if prev is not None:
            p = 0.
            for d in range(prev * 5, q * 5):
                rip = ripple if d >= calm * 180 else 0.
                p += 1 / (3 * rpm * (1 + rip * math.cos(math.radians(2 * (2 * d + phase)))))
            p *= 1 + noise * r.uniform(-1, 1)
        t += p
        prev = q
        e.mmio(0xFFFFF6D0, min(int(p * CLOCK), 0xFFFFFFFF))
        e.mmio(0xFFFFF434, int(t * CLOCK) & 0xFFFFFFFF)
        call(e, 0x7368)
        out.append((e.read(A(0x4165), 1) == SLOT[q % 36], e.read(A(0x418C), 1)))
    return out


def summary(o):
    """(teeth until enabled, enabled teeth with a wrong slot, times lost)"""
    first = next((i for i, x in enumerate(o) if x[1]), None)
    return first, sum(1 for g, en in o if en and not g), sum(1 for a, b in zip(o, o[1:]) if a[1] and not b[1])


def job(k):
    return summary(crank(**k))


def main():
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in ((0x7110, 0x7BB2), (0x11968, 0x119BA), (0xD8AF8, 0xD8B00), (0x22EB4, 0x22F1C))), 'decoder, slot table and gap limits are the same bytes in the three bins')
    J = {'A1': [dict(cold=0, rpm=200, ripple=0., start=s) for s in range(30)],
         'A2': [dict(cold=0, rpm=n, ripple=0., revs=3) for n in range(24, 44)],
         'B1': [dict(cold=0, rpm=150, ripple=v / 100, phase=p, start=(p // 15 * 7) % 30, revs=3) for v in (30, 35, 40, 45, 60) for p in range(0, 180, 15)]}
    un = [dict(rpm=120, ripple=v / 100, phase=p, revs=5, calm=2, noise=.05, seed=p, cold_from=50) for v in (30, 45, 60, 75) for p in range(0, 180, 15)]
    dr = [dict(rpm=150, ripple=.2, revs=6, drop=d, cold_from=50) for d in range(90, 120)]
    J['C1'] = [dict(k, cold=c) for k in un for c in (0, 1)]
    J['C2'] = [dict(k, cold=c) for k in dr for c in (0, 1)]
    J['C3'] = [dict(cold=c, rpm=120, ripple=.45, phase=p, start=p % 30, revs=2) for p in range(0, 180, 30) for c in (0, 1)]
    flat = [k for v in J.values() for k in v]
    with mp.get_context('fork').Pool(8) as p:
        res = iter(p.map(job, flat, chunksize=4))
    R = {n: [next(res) for _ in v] for n, v in J.items()}
    f = [x[0] for x in R['A1']]
    report('A1', None not in f and max(f) < 30 and all(x[1:] == (0, 0) for x in R['A1']), f'teeth until known: {min(f)} to {max(f)} of 30 per turn; wrong or lost afterwards: 0')
    low = [k['rpm'] for k, x in zip(J['A2'], R['A2']) if x[0] is not None]
    report('A2', low and low[0] > 24 and low == list(range(low[0], 44)), f'even speed: position found from {low[0]} rpm up, not at {low[0] - 1}')
    b = {}
    for k, x in zip(J['B1'], R['B1']):
        n = b.setdefault(k['ripple'], [0, 0])
        n[0] += 1
        n[1] += x[1] > 0 or x[0] is None
    report('B1', b[.3][1] == 0 and b[.6][1] > 0, 'starts with a wrong or no position, by unevenness: ' + ', '.join(f'+-{int(v * 100)} %: {n[1]} of {n[0]}' for v, n in b.items()))
    s = {}
    for k, x in zip(J['C1'], R['C1']):
        n = s.setdefault((k['ripple'], k['cold']), [0, 0])
        n[0] += x[1]
        n[1] += x[2]
    report('C1', all(s[v, 1][0] <= s[v, 0][0] and s[v, 1][1] <= s[v, 0][1] for v in (.3, .45, .6, .75)), 'wrong teeth, losses with [4171] = 0 -> 1: ' + ', '.join(f'+-{int(v * 100)} %: {s[v, 0]} -> {s[v, 1]}' for v in (.3, .45, .6, .75)))
    q = [[sum(x[i] for x in R['C2'][c::2]) for i in (1, 2)] for c in (0, 1)]
    worse = [d for d, (a, z) in enumerate(zip(R['C2'][0::2], R['C2'][1::2])) if z[1] > a[1] or z[2] > a[2]]
    report('C2', q[1][0] < q[0][0] and q[1][1] < q[0][1], f'one tooth missed, all 30 places: wrong teeth, losses {q[0]} -> {q[1]}; places where 1 is worse: {worse}')
    same = all(a == z for a, z in zip(R['C3'][0::2], R['C3'][1::2]))
    report('C3', same, f'first two turns with [4171] = 0 and 1: same results {same}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
