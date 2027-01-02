#!/usr/bin/env python3
"""Which cylinder knocks?  Reads the knock counters of a log made with logs/logcfg.txt (KnkCnt1 to 4).  Plan row 1221, item 1221.

    python3 scripts/which_cylinder.py "logs/<folder>" ["logs/<another>" ...]        --test  made-up counters on the logs of 20.17 and 20.18, four cases that must be told right

  For every step of FBKC (1.4) or FLKC (1.0) down: which counter went up in the same log row or one row beside it.  Counters also run on false flags at light load, so their totals say nothing (item 533); they are shown only for load 1.0 and more.
  Verdict: the chance that one of four equal cylinders gets so many of the steps.  Under 1 % = look at that cylinder (plug, coil, injector, compression).  Counter order is cylinder 1, 2, 3, 4 as on the engine (item 532).
"""
import csv, glob, math, os, random, sys
NEED = ('time', 'RPM', 'MAF', 'FBKC', 'FLKC') + tuple(f'KnkCnt{i}' for i in range(1, 5))


def rows(f):
    o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: o.append([float(q[k]) for k in NEED])
        except Exception: pass
    return o


def chance(k, n):
    """chance that the busiest of four equal cylinders has k or more of n (upper bound, four times one cylinder)"""
    return min(1., 4 * sum(math.comb(n, i) * .25 ** i * .75 ** (n - i) for i in range(k, n + 1)))


def judge(logs):
    step = [0.] * 4; load = [0] * 4; none = many = n = 0
    for R in logs:
        up = [[0] * 4] + [[int((y - x) % 255) if (y - x) % 255 < 40 else 0 for x, y in zip(a[5:], b[5:])] for a, b in zip(R, R[1:])]
        for i in range(1, len(R) - 1):
            a, b = R[i - 1], R[i]
            if b[2] * 60 / max(b[1], 1) >= 1: load = [x + y for x, y in zip(load, up[i])]
            if b[0] - a[0] > .5 or not (b[3] - a[3] < -.9 or -1.05 < b[4] - a[4] < -.9): continue
            n += 1; w = up[i] if sum(up[i]) else [x + y for x, y in zip(up[i - 1], up[i + 1])]; c = [j for j in range(4) if w[j]]
            if not c: none += 1
            elif len(c) > 1: many += 1
            else: step[c[0]] += 1
    m = int(sum(step)); T = [f'{n} steps of FBKC or FLKC; counter behind it: ' + ', '.join(f'cylinder {j + 1}: {int(step[j])}' for j in range(4)) + f'; two counters at once {many}, none {none}', 'counted at load 1.0 and more, false flags included: ' + ', '.join(str(x) for x in load)]
    if m < 5: return T, 'too few steps (5 at least; one cylinder alone needs 5, half of all steps about 30)'
    k = max(step); c = chance(int(k), m); w = step.index(k) + 1; return T, f'cylinder {w} knocks more than the others (chance {c:.2%})' if c < .01 else f'no cylinder stands out (the busiest is {w}, chance {c:.0%})'


def made(f, share, seed, miss=False):
    """the log with counters made up: one count at each step for a cylinder drawn by share, 1 a second of false ones at light load"""
    r = random.Random(seed); c = [r.randrange(255) for _ in range(4)]; o = []; p = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: a = [float(q[k]) for k in NEED[:5]]
        except Exception: continue
        if p and not miss and (a[3] - p[3] < -.9 or -1.05 < a[4] - p[4] < -.9): j = r.choices(range(4), share)[0]; c[j] = (c[j] + 1) % 255
        if a[2] * 60 / max(a[1], 1) < .9 and r.random() < .04: j = r.randrange(4); c[j] = (c[j] + 1) % 255
        p = a; o.append(a + c)
    return o


def main(a):
    if a == ['--test']:
        L = next(d for d in (os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs'), os.path.expanduser('~/personal/ae6l600l/logs')) if glob.glob(d + '/8-*/log*.csv')); fs = [f for f in sorted(glob.glob(L + '/*20.1[78]*/log[0-9]*.csv')) if '_stale' not in f]; bad = 0
        for n, s, want in (('all alike', (1, 1, 1, 1), 'no cylinder'), ('cylinder 3 alone', (0, 0, 1, 0), 'cylinder 3'), ('cylinder 4 half of all', (1, 1, 1, 3), 'cylinder 4')):
            T, v = judge([made(f, s, i) for i, f in enumerate(fs)]); ok = v.startswith(want); bad += not ok; print('PASS' if ok else 'FAIL', n, '->', v); [print('      ', x) for x in T]
        T, v = judge([made(f, (1, 1, 1, 1), 1, True) for f in fs[:3]]); ok = v.startswith('too few'); bad += not ok; print('PASS' if ok else 'FAIL', 'counters that do not move with the steps ->', v); print('ALL PASS 4' if not bad else 'FAIL'); return bad
    fs = [f for x in a for f in (sorted(glob.glob(os.path.join(x, 'log[0-9]*.csv'))) if os.path.isdir(x) else [x])]; ok = [f for f in fs if all(c in next(csv.reader(open(f, errors='replace')), []) for c in NEED)]
    print(f'{len(ok)} of {len(fs)} logs have the counters')
    if not ok: print('use logs/logcfg.txt as it is since 2027-01-01'); return 2
    T, v = judge([rows(f) for f in ok]); [print(x) for x in T]; print('VERDICT:', v); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else print(__doc__))
