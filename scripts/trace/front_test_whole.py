#!/usr/bin/env python3
"""The front oxygen sensor test, run from start to verdict in the whole program (plan row 938, item 1137).

    python3 scripts/trace/front_test_whole.py            about 8 minutes on 6 cores

The sensor is modelled: lambda = 1 / (closed-loop factor [76D4]), a dead time, a lag of 30 ms and, when asked, a natural swing of +-2.5 % once a second.
Held: warm engine, catalyst estimate 600, warm sensor, "no stored code stands in the way" (0x0582D2 = 1; the model has no cam signals and would store P0340).
  S1  which cells the verdict 0x06A61C fills, with its real storing routines
  W1  when the test starts, how long it takes                      W2  what delay it reads for five true delays
  W3  the verdict in the same drive: swing all the time / only late / only early / never"""
import collections, math, multiprocessing as mp, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.join(HERE, '..'), HERE]
import whole_car as WC                                     # noqa: E402
LAM = (0x653C, 0x6540, 0x6544, 0x654C, 0x6548, 0x6550)
ST = dict(rpm=2800, pedal=1.15, map=600, maf=1.9, speed=90)


def run(a):
    dead, swing, T = a
    c = WC.Car('20.19c', ST, force={0x6354: 90., 0x6350: 90., 0x6552: 1, 0x63A4: 1, 0x43FC: .6, 0x6B30: 600., 0x7A14: 0., 0x40C8: 30., 0x67EC: 20000, 0x69F4: 0., **{x: 1. for x in LAM}})
    c.e.c.stub[0x582D2 >> 1] = 2; c.e.c.stubv[0x582D2 >> 1] = 1
    q = collections.deque([1.] * (dead + 1), maxlen=dead + 1); s = [1., 0]; log = []; on = off = None
    def each(cc, t):
        s[1] += 1; q.append(1 / max(.5, cc.f(0x76D4))); s[0] += (q[0] - s[0]) / 30
        w = .025 * math.sin(2 * math.pi * s[1] / 1000) if swing and swing[0] <= s[1] / 1000 < swing[1] else 0.
        if t % 8 == 0: cc.e.set({x: s[0] * (1 + w) for x in LAM})
    c.drive(100, each); c.e.put(0x94A2, 1, 140); c.e.put(0x94A3, 1, 140)
    for k in range(T * 2):
        c.drive(500, each)
        if c.b(0x94B1) and on is None: on = k / 2
        if c.b(0x94B9) and off is None: off = k / 2
        if k % 40 == 39: log.append((k // 2 + 1, c.u16(0x945E), c.u16(0x946E), c.u16(0x9470), c.u16(0x2438), c.u16(0x2470)))
    return a, on, off, c.u16(0x9498) * 8, c.u16(0x94A0) * 8, c.u16(0x2438), c.u16(0x2470), (c.f(0x9398), c.f(0x93A0)), log, [x for x in c.e.said if x[1] in ('P014C', 'P014D', 'P015A', 'P015B')]


ALL = (0, 999); CASES = [(d, ALL, 200) for d in (100, 250, 290, 320, 450)] + [(150, ALL, 200), (150, (130, 999), 200), (150, (0, 60), 200)]


def verdict():
    """0x06A61C called once with a good sensor's numbers and its own storing routines: which cells change"""
    import emu_front_sensor_limits as L; e = L.T.machine(L.C); e.init[:] = b'\x01' * len(e.init); A = L.A
    for a in range(0x9340, 0x9560, 4): e.write(A(a), 4, 0)
    for a in range(0x2380, 0x2480, 4): e.write(A(a), 4, 0xAAAAAAAA)
    for a, v in L.F.items(): e.write(A(a), 4, L.T.f2b(v))
    for a, v in L.W.items(): e.write(A(a), 2, v)
    e.write(A(0x94B9), 1, 1)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0x582AC, 0x9ED90, 0x9EDEC): e.stub(s, r0=0)
    e.steps = 0; e.call(0x6A61C); return [a for a in range(0x2380, 0x2480, 2) if e.read(A(a), 2) != 0xAAAA]


if __name__ == '__main__':
    ok = []
    def tell(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    c = verdict(); n = [a for a in c if a < 0x2448 and a % 8 == 0]; m = [a for a in c if a >= 0x2448 and a % 4 == 0]
    tell('S1', len(n) == 22 and len(m) == 11, f'one call of 0x06A61C fills {len(n)} numbers [{n[0]:04X}]..[{n[-1]:04X}] (11 results, 11 limits) and {len(m)} done marks [{m[0]:04X}]..[{m[-1]:04X}], each with its inverse')
    with mp.get_context('fork').Pool(6) as p: R = p.map(run, CASES, 1)
    D = {r[0][0]: r for r in R[:5]}
    tell('W1', all(160 < r[1] < 180 and 3 < r[2] - r[1] < 15 for r in R), f'test starts after {sorted({r[1] for r in R})} s of cruise and is over {sorted({r[2] - r[1] for r in R})} s later')
    tell('W2', all(80 < r[5] - d < 160 for d, r in D.items()), 'true delay -> stored reading [2438] in ms: ' + ', '.join(f'{d} -> {r[5]}' for d, r in D.items()))
    tell('W3', all(bool(r[9]) == (r[5] >= 432) for r in R[:6]), 'codes by true delay: ' + ', '.join(f'{d}: {sorted({x[1] for x in r[9]}) or "none"}' for d, r in D.items()))
    tell('W4', R[5][5] > 0 and R[6][5] == R[7][5] == 0, f'stored reading with a natural swing all the time {R[5][5]}, only after 130 s {R[6][5]}, only in the first 60 s {R[7][5]} (0 = no verdict)')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
