#!/usr/bin/env python3
"""Plan row 1903: the front oxygen sensor test in real drives.  How often, how long, and what AFC and AFL do in it.

  A test = logged AFC jumps by 4 or more points up and down in turn, every 0.35 to 0.65 s, five jumps and more.  Its middle = mean of its first two levels; AFC just before = 0.55 to 0.75 s before the first full jump, because the test begins with a half step of 0.5 s; AFL is read just before, in it and 2 s after.
  D1  length of a test      D2  the middle is the AFC of just before (item 1706), not 0; how far it moves during the test      D3  AFL stands still in it      D4  tests in one log file
  front_test_fuel_in_logs.py [workers]      (how often it runs and how quick the sensor is: front_test_in_logs.py, item 1142)
"""
import collections, glob, os, statistics as S, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import drive_by_drive as DD
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/')


def job(f):
    try: R = [r for r in DD.rows(f, ('time', 'AFC', 'AFL', 'RPM', 'MPH', 'MAF', 'CL/OL')) if r]
    except Exception: return f, 0, []
    J = []; i = 2; n = len(R)
    while i < n - 2:                                                # a jump may take two rows
        a, b = R[i - 1], R[i + 1]; d = b[1] - a[1]
        if abs(d) >= 4 and 0 < b[0] - a[0] < .3 and abs(R[i - 2][1] - a[1]) < 2.5 and abs(R[i + 2][1] - b[1]) < 2.5: J.append((R[i][0], d, i)); i += 3
        else: i += 1
    out = []; run = []
    for j in J + [(1e9, 0, 0)]:
        if run and .35 <= j[0] - run[-1][0] <= .65 and j[1] * run[-1][1] < 0: run.append(j); continue
        if len(run) >= 5:
            p, q = run[0][2], run[-1][2]; v = [S.median(x[1] for x in R[a[2] + 1:b[2]]) for a, b in zip(run, run[1:])]; mid, late = (v[0] + v[1]) / 2, (v[-1] + v[-2]) / 2     # first and last two levels
            pre = [x[1] for x in R[max(0, p - 60):p] if .55 < R[p][0] - x[0] < .75]; L = [x[2] for x in R[p:q]]; aft = [x[2] for x in R[q:q + 400] if 2 < x[0] - R[q][0] < 3]
            out.append((run[-1][0] - run[0][0] + .5, S.mean(abs(x[1]) for x in run), S.median(pre) if pre else None, mid, R[p - 2][2], max(L) - min(L), aft[0] if aft else None, R[p][0] - R[0][0], R[p][3], R[p][4], len(run), late - mid))
        run = [j]
    return f, sum(b[0] - a[0] for a, b in zip(R, R[1:]) if 0 < b[0] - a[0] < 1), out


if __name__ == '__main__':
    F = [f for f in glob.glob(LOGS + '*/*.csv') + glob.glob(LOGS + 'Older/*/*.csv') if '_stale' not in f]
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 6) as p: R = [r for r in p.imap_unordered(job, F, 2) if r[1] > 60]
    A = [x for r in R for x in r[2]]; md = S.median; q = lambda v, a: sorted(v)[int(len(v) * a)]; ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    ln = [x[0] for x in A]; print(f'{len(R)} logs, {sum(r[1] for r in R) / 3600:.1f} h; {sum(bool(r[2]) for r in R)} hold a test, {len(A)} tests'); print('   tests per log file:', dict(sorted(collections.Counter(len(r[2]) for r in R).items())))
    print(f'   step {md(x[1] for x in A):.1f} points; rpm {q([x[8] for x in A], .1):.0f} to {q([x[8] for x in A], .9):.0f}, mph {q([x[9] for x in A], .1):.0f} to {q([x[9] for x in A], .9):.0f}; first in a file after {q([r[2][0][7] for r in R if r[2]], .1):.0f} to {q([r[2][0][7] for r in R if r[2]], .9):.0f} s')
    say('D1', 2 < md(ln) < 15, f'length: middle {md(ln):.1f} s, longest {max(ln):.1f}; all tests together {sum(ln) / sum(r[1] for r in R):.2%} of the time')
    w = [(x[2], x[3]) for x in A if x[2] is not None]; say('D2', md(abs(a - b) for a, b in w) < md(abs(b) for a, b in w), f'middle against AFC just before: {md(abs(a - b) for a, b in w):.1f} points apart (middle value), against 0: {md(abs(b) for a, b in w):.1f}; it then moves by {md(abs(x[11]) for x in A):.1f} until the end of the test, over 2 points in {sum(abs(x[11]) > 2 for x in A) / len(A):.0%}')
    say('D3', md(x[5] for x in A) < .5, f'AFL moves {md(x[5] for x in A):.2f} points in a test (nine of ten under {q([x[5] for x in A], .9):.2f}); 2 s after it against before: {md(x[6] - x[4] for x in A if x[6] is not None):+.2f}')
    say('D4', True, f'most tests in one file: {max(len(r[2]) for r in R)}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
