#!/usr/bin/env python3
"""Plan row 1903: what the closed-loop trim (AFC) and the learned trim (AFL) do around the front oxygen sensor test, in the car's logs.

  A run = four or more AFC steps of 4 to 7.5 % in turn up and down, 0.35 to 0.65 s apart (the finder of item 1142).  Compared: 3 s before, the whole swings in the run, 1 s, 3 s and 10 s after.
  Control: the same spans at other moments of the same drives in which the test could run (40 km/h, 1000 to 4000 rpm, 10 to 40 g/s, closed loop) and no run is near.
  front_test_trims.py [workers]"""
import csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
LOGS = os.path.expanduser('~/personal/ae6l600l/logs'); K = ('time', 'AFC', 'AFL', 'AFR', 'RPM', 'MPH', 'MAF', 'CL/OL')


def mean(L, a, b, c):
    v = [r[c] for r in L if a <= r[0] < b]; return st.mean(v) if len(v) > 4 else None


def work(f):
    L = []
    for r in csv.DictReader(open(f, errors='replace')):
        try: v = [float(r[k]) for k in K]
        except Exception: continue
        if not L or v[0] > L[-1][0]: L.append(v)
    if len(L) < 500: return []
    runs = []; cur = []
    for a, b in zip(L, L[1:]):
        d = b[1] - a[1]
        if b[0] - a[0] < .2 and 4 <= abs(d) <= 7.5:
            if cur and (d > 0) != cur[-1][1] and .35 <= b[0] - cur[-1][0] <= .65: cur.append((b[0], d > 0))
            else:
                if len(cur) >= 4: runs.append(cur)
                cur = [(b[0], d > 0)]
    if len(cur) >= 4: runs.append(cur)
    out = []; r = random.Random(len(L)); spans = [(c[0][0], c[0][0] + (len(c) - 1) // 2 * 1.0, c[-1][0], 1) for c in runs]; times = [x[0] for x in L]
    for _ in range(len(runs) * 20):
        t = r.choice(times); n = r.choice(spans)
        if all(t + 14 < a or t - 14 > c for a, _, c, _ in spans[:len(runs)]): spans.append((t, t + n[1] - n[0], t + n[2] - n[0], 0))
    for a, m, c, kind in spans:
        # only spans that stay in the region of the test from 3 s before to 10 s after
        w = [x for x in L if a - 3 <= x[0] < c + 10.6]
        if not w or w[-1][0] - w[0][0] < c - a + 12 or not all(x[5] >= 25 and 1000 <= x[4] <= 4000 and 8 <= x[6] <= 45 and x[7] == 8 for x in w): continue
        q = {}
        for nm, col in (('AFC', 1), ('AFL', 2), ('AFR', 3)):
            q[nm] = [mean(L, a - 3, a - .1, col), mean(L, a, m, col), mean(L, c + .6, c + 1.6, col), mean(L, c + 1.6, c + 3.6, col), mean(L, c + 3.6, c + 10.6, col)]
        al = [x[2] for x in L if a <= x[0] <= c]; g = [x[6] for x in L if a - 3 <= x[0] <= c]; one = max(g) < 22.5 or min(g) > 23.5          # the learned cell changes at 23 g/s
        if all(v is not None for x in q.values() for v in x): out.append((kind, c - a, q, max(al) - min(al) if one else None, os.path.relpath(f, LOGS)))
    return out


def main():
    F = [f for f in sorted(glob.glob(LOGS + '/**/log0*.csv', recursive=True)) if '_stale_' not in f]
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 6) as p: R = [x for r in p.imap_unordered(work, F, 4) for x in r]
    T, C = ([r for r in R if r[0] == k] for k in (1, 0)); print(len(F), 'files;', len(T), 'runs of the test with steady driving round them, in', len({r[4] for r in T}), 'files;', len(C), 'control spans'); S = {}
    print('change against the 3 s before: middle [one in ten under, one in ten over] | in the run, 1 s after, 3 s after, 10 s after')
    for nm in ('AFC', 'AFL', 'AFR'):
        for kind, X in (('test', T), ('control', C)):
            v = []
            for i in (1, 2, 3, 4): d = sorted(r[2][nm][i] - r[2][nm][0] for r in X); v.append((st.median(d), d[len(d) // 10], d[len(d) * 9 // 10])); S[nm, kind, i] = d
            print(f'   {nm} {kind:8s}' + ' | '.join('%+.2f [%+.2f %+.2f]' % x for x in v))
    nT, nC = ([r[3] for r in X if r[3] is not None] for X in (T, C)); ok = []
    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    m = lambda n, k, i: st.median(S[n, k, i]); w = lambda n, k, i: S[n, k, i][len(S[n, k, i]) * 9 // 10] - S[n, k, i][len(S[n, k, i]) // 10]
    av = lambda k, i: (st.mean(S['AFC', k, i]), st.stdev(S['AFC', k, i]) / len(S['AFC', k, i]) ** .5); a, b = av('test', 1), av('control', 1); d, e = a[0] - b[0], (a[1] ** 2 + b[1] ** 2) ** .5
    say('T1', abs(d) < 1, f'over whole swings AFC averages to within 1 % of where it was: {d:+.2f} % against the control, error of that mean {e:.2f}')
    say('T2', abs(m('AFC', 'test', 4) - m('AFC', 'control', 4)) < .5 and w('AFC', 'test', 4) < 1.5 * w('AFC', 'control', 4), 'ten seconds later AFC is no further off than at any other moment')
    say('T3', sum(x > .01 for x in nT) <= .05 * len(nT), f'airflow on one side of 23 g/s: AFL moves while the test runs in {sum(x > .01 for x in nT)} of {len(nT)}; control {sum(x > .01 for x in nC)} of {len(nC)}')
    say('T4', abs(m('AFL', 'test', 4) - m('AFL', 'control', 4)) < .2, 'AFL has not moved because of the test ten seconds later')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return not all(ok)


if __name__ == '__main__': sys.exit(main())
