#!/usr/bin/env python3
"""Plan row 1234, item 1234: how much does the knock threshold's margin shrink while load rises, and could false flags explain item 1224?

  The detector of 20.19e in the emulator (emu_baseline_in_a_cut.Det) with a signal without noise: steady at load 1.0, then load staying, or rising by 0.05, 0.1 or 0.2 in 0.3 s at 3000 rpm.  How the real signal goes with load is in no log, so three laws are tried: signal as load, load squared, load to the fourth.
  V1  margin (threshold less signal, counts) with load held and at its smallest in the rise      V2  a false flag is a rare outlier: with noise spread like a bell curve, wide enough for 0.3 flags a minute with load held, how many a minute in the 40 firings of the rise; seen: 1.9, 6.3 times as many (load rising over 0.1, item 1224)
"""
import math, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_baseline_in_a_cut as B
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    up, law = k; d = B.Det(1, 0, rpm=3000., load=1.); L = .05
    for _ in range(400): d.fire(L)
    m = []
    for i in range(1, 61): x = d.fire(L * (1 + up * min(i / 30, 1)) ** law); m.append(x[2] - x[3])
    return k, m


if __name__ == '__main__':
    with Pool(3) as p: R = p.map(run, [(u, n) for n in (1, 2, 4) for u in (0., .05, .1, .2)], 1)
    q = lambda z: .5 * math.erfc(z / math.sqrt(2)); H = R[0][1]; rate = lambda m, s: st.mean(q(x / s) for x in m) * 6000; lo, hi = 1., 40.      # 6000 firings a minute at 3000 rpm
    while hi - lo > 1e-4: s = (lo + hi) / 2; lo, hi = (lo, s) if rate(H, s) > .3 else (s, hi)
    say('V1', max(H) - min(H) < 15, f'load held: margin {min(H):.0f} to {max(H):.0f} counts, it swings by itself; 0.3 false flags a minute needs noise with a spread of {s:.1f} counts'); w = {}
    for (u, n), v in R[1:]:
        if u: w[u, n] = rate(v[:40], s); print(f'     signal as load to the power {n}, load up {u:.0%} in 0.3 s: smallest margin {min(v[:40]):.0f}; false flags {w[u, n]:.2f} a minute, x {w[u, n] / .3:.1f}')
    say('V2', w[.2, 4] > w[.05, 4], 'steeper rise and steeper law give more; seen x 6.3 at a rise of over 10 %'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
