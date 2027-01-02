#!/usr/bin/env python3
"""Plan row 946, item 1142: how often the front sensor test ran and finished in the car logs, and how late the sensor answered.

    python3 scripts/trace/front_test_in_logs.py            (reads the raw log0*.csv files of ~/personal/ae6l600l/logs, about a minute)
    python3 scripts/trace/front_test_in_logs.py --list     one line per file

A test run = four or more AFC steps of 4 to 7.5 % in turn up and down, 0.35 to 0.65 s apart.
Delay = from the step to the highest (fuel up) or lowest (fuel down) AFR before the sensor turns; the log's row spacing is the error of one reading, medians of a drive are better."""
import csv, glob, os, statistics as st, sys
from multiprocessing import get_context
LOGS = os.path.expanduser('~/personal/ae6l600l/logs')


def read(f):
    o = []
    for r in csv.DictReader(open(f, errors='replace')):
        try: o.append(tuple(float(r[k]) for k in ('time', 'AFC', 'AFR', 'RPM', 'MPH', 'MAF', 'ECT')))
        except Exception: pass
    return o


def work(f):
    L = read(f); n = len(L)
    if n < 500: return None
    step = []
    for i in range(1, n):
        d = L[i][1] - L[i - 1][1]; dt = L[i][0] - L[i - 1][0]
        if dt < .2 and 4 <= abs(d) <= 7.5: step.append((i, 1 if d > 0 else -1))
    runs = []; cur = []
    for s in step:
        if cur and s[1] == -cur[-1][1] and .35 <= L[s[0]][0] - L[cur[-1][0]][0] <= .65: cur.append(s)
        else:
            if len(cur) >= 4: runs.append(cur)
            cur = [s]
    if len(cur) >= 4: runs.append(cur)
    on = next((r[0] for r in L if r[3] > 500), L[0][0]); ok = 0; best = 0; need = []
    # seconds of driving at 40 km/h or more in one piece
    t0 = None
    for a, b in zip(L, L[1:]):
        if b[4] >= 25 and 1000 <= b[3] <= 4000:
            t0 = a[0] if t0 is None else t0; best = max(best, b[0] - t0)
        else: t0 = None
    late = []
    for r in runs:
        for (i, s), (j, _) in zip(r[1:], r[2:] + [(None, 0)]):
            if j is None: continue
            k = i
            while k < n - 1 and L[k][0] - L[i][0] < .45: k += 1
            w = L[i:k + 1]; m = max(w, key=lambda x: x[2] * s) if w else None
            if m is None: continue
            v = [x[0] for x in w if x[2] == m[2]]; late.append(st.mean((v[0], v[-1])) - L[i - 1][0] - (L[i][0] - L[i - 1][0]) / 2)
    row = st.median(b[0] - a[0] for a, b in zip(L, L[1:]))
    return dict(f=os.path.relpath(f, LOGS), rev=os.path.relpath(f, LOGS).split('/')[0], dur=L[-1][0] - on, hot=L[0][6], best=best, runs=[(round(L[r[0][0]][0] - on), len(r)) for r in runs], late=late, row=row)


if __name__ == '__main__':
    F = sorted(glob.glob(LOGS + '/**/log0*.csv', recursive=True)); F = [f for f in F if '_stale_' not in f]      # a copy of 8-8
    with get_context('fork').Pool(10) as p: R = [r for r in p.map(work, F, 4) if r]
    if '--list' in sys.argv:
        for r in R: print(r['f'], round(r['dur']), 's best cruise', round(r['best']), r['runs'], 'delay', round(st.median(r['late']) * 1000) if r['late'] else '-', len(r['late']))
    print(len(F), 'files,', len(R), 'readable with 500 rows or more')
    for lo, hi in ((0, 180), (180, 300), (300, 600), (600, 1e9)):
        q = [r for r in R if lo <= r['dur'] < hi]; a = [r for r in q if r['runs']]; print(f'drives of {lo} to {hi:.0f} s: {len(q)}, test seen in {len(a)}')
    a = [r for r in R if r['runs']]; print('first run starts after (s since first running row): median', round(st.median(r['runs'][0][0] for r in a)), 'earliest', min(r['runs'][0][0] for r in a))
    print('steps in the longest run of a drive:', sorted(max(x[1] for x in r['runs']) for r in a)); print('runs per drive:', {k: sum(len(r['runs']) == k for r in a) for k in range(1, 9)})
    print('sensor delay (ms) by log folder: median of all steps, steps, drives, row spacing')
    for v in sorted({r['rev'] for r in a}):
        q = [r for r in a if r['rev'] == v]; l = [x for r in q for x in r['late']]
        if len(l) > 20: print(f'  {v:28s} {st.median(l) * 1000:4.0f}  {len(l):4d}  {len(q):3d}  {st.median(r["row"] for r in q) * 1000:3.0f}')
    l = [x for r in a for x in r['late']]; lo = [st.median(r['late']) for r in a if len(r['late']) >= 5]; q = [r for r in R if r['dur'] >= 600]; ok = []
    def tell(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s)
    tell('L1', sum(bool(r['runs']) for r in q) / len(q) > .9, f'of {len(q)} drives of ten minutes or more the test is seen in {sum(bool(r["runs"]) for r in q)}')
    tell('L2', max(lo) < .15, f'sensor delay: median {st.median(l) * 1000:.0f} ms over {len(l)} steps; by drive {min(lo) * 1000:.0f} to {max(lo) * 1000:.0f} ms ({len(lo)} drives with five steps or more)')
    b = max(R, key=lambda r: r['best']); tell('L3', len(b['runs']) == 1, f'the longest cruise in one piece ({b["f"]}, {b["best"]:.0f} s) has {len(b["runs"])} run of {b["runs"][0][1]} steps, at {b["runs"][0][0]} s: the test ends by itself')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
