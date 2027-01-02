#!/usr/bin/env python3
"""Plan row 1902: how fast does the logged cam rise, by coolant and engine speed, and has it become slower over the year?

  A rise = the avcs column leaves 3 degrees or less and passes 12 within 1.5 s, just after the pedal went from closed to over 12 %, 60 C and more.  Time from 3 to 12 degrees, straight lines between the rows.
  Many rises are slow because the map itself rises slowly.  The fastest quarter shows what the cam can do, so that is the number to compare.
  R1  the fastest quarter is over 35 degrees per second in every folder with 14 rises and more      R2  the last three folders are not slower than the first three      R3  barely warm oil (60 to 70 C coolant) is slower, by less than half
  cam_rise_in_logs.py [workers]
"""
import collections, glob, os, re, statistics as S, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import drive_by_drive as DD
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/')


def job(f):
    o = []; P = []; run = 0.; first = None
    try: it = DD.rows(f, ('time', 'RPM', 'ECT', 'avcs', 'Accelerator'))
    except Exception: return f, o
    for q in it:
        if q is None or (P and not 0 < q[0] - P[-1][0] < .3): P = []; continue
        first = first if first is not None else q[0]; P.append(q)
        if len(P) < 2 or q[2] < 140: continue
        a, b = P[-2][3], q[3]
        if a < 12 <= b:
            t1 = P[-2][0] + (12 - a) / (b - a) * (q[0] - P[-2][0])
            for i in range(len(P) - 2, 0, -1):
                if P[i - 1][3] <= 3 < P[i][3]:
                    t0 = P[i - 1][0] + (3 - P[i - 1][3]) / (P[i][3] - P[i - 1][3]) * (P[i][0] - P[i - 1][0])
                    fast = any(x[4] <= .3 and t0 - x[0] < .5 for x in P) and any(x[4] > 12 and abs(x[0] - t0) < .25 for x in P)        # pedal from closed to over 12 % just before: the map jumps, the cam alone sets the speed
                    if .02 < t1 - t0 < 1.5 and fast: o.append((9 / (t1 - t0), q[1], (q[2] - 32) / 1.8, t0 - first))
                    break
        if len(P) > 80: P = P[-60:]
    return f, o


if __name__ == '__main__':
    F = [f for f in glob.glob(LOGS + '*/log*.csv') if '_stale' not in f]
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 6) as p: R = [r for r in p.imap_unordered(job, F, 2) if r[1]]
    A = [(f, *x) for f, o in R for x in o]; print(len(F), 'logs,', len(R), 'with rises,', len(A), 'rises')
    md = lambda v: S.median(v) if v else 0
    print('by rpm:', {lo: (round(md([x[1] for x in A if lo <= x[2] < lo + 500])), sum(lo <= x[2] < lo + 500 for x in A)) for lo in range(1000, 5000, 500)})
    print('by coolant C:', {lo: (round(md([x[1] for x in A if lo <= x[3] < lo + 5])), sum(lo <= x[3] < lo + 5 for x in A)) for lo in range(60, 110, 5)})
    d = collections.defaultdict(list); [d[os.path.basename(os.path.dirname(x[0]))].append(x[1]) for x in A]
    key = lambda k: tuple(int(x) for x in re.match(r'(\d+)-(\d+)', k).groups()); q = lambda v, a: sorted(v)[int(len(v) * a)]; D = [k for k in sorted(d, key=key) if len(d[k]) > 13]
    for k in D: print(f'   {k:45s} {len(d[k]):4d} rises, middle {md(d[k]):4.0f}, fastest quarter over {sorted(d[k])[len(d[k]) * 3 // 4]:4.0f}, slowest tenth under {sorted(d[k])[len(d[k]) // 10]:4.0f}')
    for a in (60, 75, 80, 85, 90): print(f'   coolant {a} C and up, by rpm:', {lo: (round(md([x[1] for x in A if lo <= x[2] < lo + 500 and a <= x[3] < (a + 5 if a > 70 else 75)])), sum(lo <= x[2] < lo + 500 and a <= x[3] < (a + 5 if a > 70 else 75) for x in A)) for lo in range(1500, 4000, 500)})
    ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    Q = [q(d[k], .75) for k in D]; T = {a: q([x[1] for x in A if a <= x[3] < a + 10], .75) for a in (60, 70, 80, 90)}
    say('R1', min(Q) > 35, f'fastest quarter by folder: {min(Q):.0f} to {max(Q):.0f}')
    say('R2', S.mean(Q[-3:]) > .9 * S.mean(Q[:3]), f'first three folders {[round(x) for x in Q[:3]]}, last three {[round(x) for x in Q[-3:]]}')
    say('R3', T[60] == min(T.values()) and T[60] > .5 * T[90], 'fastest quarter by coolant, C: ' + ', '.join(f'{a} to {a + 10}: {v:.0f}' for a, v in T.items()))
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
