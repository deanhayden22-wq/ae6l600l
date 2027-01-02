#!/usr/bin/env python3
"""Row 576: a warm engine with LESS air than the plate should pass (dirt on the plate edge, a blocked path), the other direction of items 751 and 758.  Engine model of row 288, 20.19e, neutral.
  slow   the air goes away over 20 s, then 45 s of idle: speed, throttle, limits of the feedback, codes        quick   the same air gone at once: lowest speed
  start  a warm start (90 C) with that much less air from the first second on: highest, lowest and settled speed
idle_too_little_air.py [workers]"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import idle_high_code as Z
CODES = ('P0506', 'P0507', 'P0101', 'P0068', 'P0171', 'P0172', 'P2101', 'P0638')


def one(k):
    what, x = k
    if what == 'start':
        c = Z.Clean('20.19e', 900., start=90., leak=-x); R = []; c.run(25000, lambda cc, t: R.append(c.true)); n = c.now()
        return k, 'highest %d, lowest after it %d, after 5 s %d, after 10 s %d, after 25 s %d rpm | throttle %.1f %%' % (max(R), min(R[R.index(max(R)):]), R[5000], R[10000], n['rpm'], n['thr'])
    c = Z.Clean('20.19e', 900.); c.run(16000); t0 = c.t; low = [9999]; top = [0.]
    def each(cc, t):
        if what == 'slow': c.leak = -x * min(1., (t - t0) / 20000)
        low[0] = min(low[0], c.true); top[0] = max(top[0], c.f(0x8998))
    if what == 'quick': c.leak = -x; c.run(6000, each); return k, 'lowest %d rpm' % low[0]
    c.run(65000, each); n = c.now()
    return k, '%d rpm (lowest %d) | throttle %.1f %% | airflow %.1f | timing %.1f | feedback air %.2f, learned %.2f | upper limit %d, may judge %d | codes %s' % (n['rpm'], low[0], n['thr'], n['maf'], n['timing'], n['fb'], n['learned'], c.b(0x89ED), c.b(0xA354), sorted({(a, round((t - t0) / 1000)) for t, a in c.said(0) if t >= t0 and a in CODES}) or 'none')


if __name__ == '__main__':
    J = [('slow', x) for x in (12., 10., 8., 6., 4., 2., 0.)] + [('start', x) for x in (0., 1., 2., 3., 4.)] + [('quick', x) for x in (.5, 1., 1.5, 2., 2.5)]
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 4) as p:
        for k, t in sorted(p.imap_unordered(one, J, 1)): print('%s, %.1f g/s less: %s' % (*k, t), flush=True)
