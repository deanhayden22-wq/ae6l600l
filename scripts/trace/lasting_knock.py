#!/usr/bin/env python3
"""Plan row 1820: does the ECU take knock that lasts for the new normal?

  The detector of 20.19e, one call per firing, as in emu_baseline_in_a_cut.py (made-up signal, spread 11 counts).  Four seconds of normal running, then knock for 6 s: the signal of the knocking firings is N times normal.
  Who knocks: all four cylinders at every firing, one cylinder at every firing of its own, or some of the firings by chance.  Steady 3000 rpm, or a pull from 2500 rpm with 500 rpm more every second.
  K1  a weak lasting knock is flagged at the start and then no more      K2  with one firing in four it goes on being flagged      K3  no flags without knock (control)
  lasting_knock.py [workers] [seeds]
"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_baseline_in_a_cut as B
OK = []; WHO = ('all', 'one cylinder', 'one firing in 4', 'one firing in 2', 'one cyl, 1 in 2'); N = (1, 4, 8, 20)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    who, n, pull, seed = k; d = B.Det(seed, 11, 2500. if pull else 3000., 1.5); L = .02; r = d.r; out = []; t = 0.
    for _ in range(300): d.fire(L)
    b0 = sum(d.fire(L)[1] for _ in range(60)) / 60
    while t < 6:
        c = (d.c + 1) % 4; hit = who == 'all' or who == 'one cylinder' and c == 2 or who == 'one firing in 4' and r.random() < .25 or who == 'one firing in 2' and r.random() < .5 or who == 'one cyl, 1 in 2' and c == 2 and r.random() < .5
        x = d.fire(L * (n if hit else 1), 500 * 30 / d.rpm if pull else 0.); t += x[4] / 1000; out.append((t, hit, x[0], x[1] - b0, x[2] - b0))
    return k, out


if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 4; SS = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    J = [(w, n, p, s) for w in WHO for n in N for p in (0, 1) for s in range(SS) if (n > 1 or w == 'all') and (w in WHO[:3] or n in (4, 8))]
    with Pool(W) as p: R = p.map(run, J, 1)
    T = {}; w3 = ((0, .5), (.5, 2), (2, 4), (4, 6))
    print('share of the knocking firings that are flagged, in %, by seconds since the knock began: ' + ', '.join(f'{a} to {b}' for a, b in w3) + ' | last flag at s | level and threshold at the end, counts over normal (32 = double)')
    for w in WHO:
        for p in (0, 1):
            for n in N:
                q = [r[1] for r in R if r[0][:3] == (w, n, p)]
                if not q: continue
                v = []
                for a, b in w3: h = [x[2] for o in q for x in o if x[1] and a <= x[0] < b]; v.append(100 * sum(h) / max(1, len(h)))
                last = max([x[0] for o in q for x in o if x[2]] or [0]); e = [x for o in q for x in o[-80:]]; f = sum(x[2] for o in q for x in o) / len(q); T[w, n, p] = v + [last, f]
                print(f'     {w:15s} {"pull  " if p else "steady"} x{n:3d} | ' + ', '.join(f'{x:3.0f}' for x in v) + f' | {last:4.1f} | {sum(x[3] for x in e) / len(e):+4.0f}, {sum(x[4] for x in e) / len(e):+4.0f} | flags in 6 s {f:.0f}')
    say('K1', all(T['all', n, p][0] > 0 and T['all', n, p][3] == 0 for n in (4, 8) for p in (0, 1)), 'all cylinders, 4 and 8 times normal: flagged at first, no flag after 4 s')
    say('K2', all(T[WHO[2], n, 0][3] > 0 for n in (8, 20)), 'one firing in four, 8 and 20 times normal: still flagged after 4 s')
    say('K3', all(T['all', 1, p][5] <= 1 for p in (0, 1)), 'control without knock')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
