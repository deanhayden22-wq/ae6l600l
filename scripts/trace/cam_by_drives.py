#!/usr/bin/env python3
"""Plan row 781, item 981: how sure is "less cam ended the knock after gear changes" (item 968) when whole drives are counted, not rows?

  Rows as in item 968: 0 to 1.5 s after the pedal was closed for a gear change, 1800 to 3200 rpm, load 0.85 to 1.35, over 12 psi.  A knock = one FBKC step of -1 or more; steps of one gear change count once (the change is the unit), and drives are shuffled as a whole.
  V1  knocks by gear change, 20.18 against 20.18a      V2  by log: how many logs have any; is it one bad drive      V3  shuffle whole logs between the two tunes      V4  the same at equal load, rpm and intake air (the two tunes were driven in different weeks)      V5  before and after: do the tunes around them fit (by the cam the map asks for there)
  V6  how many gear changes does 20.19g need before "no more knock than 20.18a" can be said      Logs and bins are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import shift_cam_cells as S
L = S.L; OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; rev = os.path.basename(os.path.dirname(f)).split()[-1]; g = S.grid(S.M.ROMS[rev]); cur = None; shut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'avcs', 'MAF', 'IAT')])
        except Exception: pass
    for i in range(50, len(R)):
        x = R[i]
        if x[4] < .5:
            if R[i - 1][4] >= .5: cur = None
            shut = x[0]
        l = x[7] * 60 / max(x[1], 1)
        if 0 < x[0] - shut < 1.5 and x[5] > 12 and x[2] > 12 and S.BOX(x[1], l) and max(y[1] for y in R[i - 50:i]) - x[1] > 400:
            if cur is None: cur = [0, [], [], [], []]; o.append(cur)
            cur[0] |= x[3] - R[i - 1][3] < -.9; cur[1].append(S.look(g, l, x[1])); cur[2].append(l); cur[3].append(x[8]); cur[4].append(x[6])
    return rev, '/'.join(f.split('/')[-2:]), [(c[0], *(st.fmean(v) for v in c[1:]), len(c[1])) for c in o if len(c[1]) > 2]


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    A, B = ([(f, o) for r, f, o in Z if r == q and o] for q in ('20.18', '20.18a')); k = lambda V: (sum(c[0] for f, o in V for c in o), sum(len(o) for f, o in V)); a, b = k(A), k(B); say('V1', a[1] > 50 and b[1] > 50, f'gear changes that pass the cells: 20.18 {a[1]}, {a[0]} with a knock ({a[0] / a[1]:.1%}); 20.18a {b[1]}, {b[0]} ({b[0] / b[1]:.1%})')
    say('V2', sum(any(c[0] for c in o) for f, o in A) > 2, 'by log, knocking of all: ' + '; '.join(n + ' ' + ', '.join(f'{sum(c[0] for c in o)}/{len(o)}' for f, o in V) for n, V in (('20.18', A), ('20.18a', B)))); d = a[0] / a[1] - b[0] / b[1]; r = random.Random(3); P = A + B; hit = 0; N = 20000
    for _ in range(N): r.shuffle(P); x, y = k(P[:len(A)]), k(P[len(A):]); hit += x[1] and y[1] and x[0] / x[1] - y[0] / y[1] >= d - 1e-12
    say('V3', hit / N < .05, f'whole logs dealt out again at random: as big a difference in {hit / N:.2%} of {N} deals ({len(A)} and {len(B)} logs)'); cell = lambda c: (int(c[2] / .1), int(c[3] // 15)); G = collections.defaultdict(lambda: [[0, 0], [0, 0]])
    for j, V in enumerate((A, B)):
        for f, o in V:
            for c in o: G[cell(c)][j][0] += c[0]; G[cell(c)][j][1] += 1
    w = [(x, y) for x, y in G.values() if x[1] and y[1]]; e = sum(y[1] * x[0] / x[1] for x, y in w); got = sum(y[0] for x, y in w); say('V4', e > 3 * max(got, 1), f'at equal load and intake air 20.18a would have had {e:.1f} knocking changes at the rate of 20.18, it had {got} ({sum(y[1] for x, y in w)} changes in {len(w)} cells)')
    T = collections.defaultdict(list); [T[r].extend(o) for r, f, o in Z]; U = collections.defaultdict(lambda: [0, 0, set()])
    for r_, f, o in Z:
        for c in o: q = min(int(c[1] // 3) * 3, 18); U[q][0] += c[0]; U[q][1] += 1; U[q][2].add(f)
    say('V5', U[18][0] / U[18][1] > 4 * U[12][0] / U[12][1], 'by the cam the map asks for: ' + ', '.join(f'{q} to {q + 3} degrees {U[q][0]} of {U[q][1]} ({U[q][0] / U[q][1]:.1%}, {len(U[q][2])} logs)' for q in sorted(U))); print('     by tune: ' + ', '.join(f'{r} {sum(c[0] for c in o)}/{len(o)} at {st.fmean(c[1] for c in o):.0f}' for r, o in T.items() if len(o) > 9))
    n = T['20.19e'] + T['20.19f']; q = sum(c[0] for c in n); base = b[0] / b[1]; pb = sum(math.comb(len(n), i) * base ** i * (1 - base) ** (len(n) - i) for i in range(q, len(n) + 1)); need = next(i for i in range(1, 9999) if (1 - a[0] / a[1] / 4) ** i < .05); say('V6', pb > .05, f'20.19e and f: {q} of {len(n)} ({q / len(n):.1%}); at the rate of 20.18a so many or more by chance {pb:.0%}; to rule out a quarter of the rate of 20.18 takes {need} gear changes through these cells without a knock, {need / (len(n) / sum(1 for r_, f, o in Z if r_ in ("20.19e", "20.19f") and o)):.0f} logs'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
