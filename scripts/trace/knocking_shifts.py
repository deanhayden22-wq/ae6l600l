#!/usr/bin/env python3
"""Plan row 764, item 964: what sets the gear changes that knock apart from those that do not?

  Moments 0.3 to 1.5 s after the pedal was closed for a gear change (rpm fell by 400 or more), over 12 psi absolute and 1200 rpm.  A knock row (FBKC falls by 1.4) is compared with all rows of other shifts of THE SAME TUNE at the same rpm (400) and pressure (2 psi).
  Cam and timing are read two rows BEFORE the knock, so the answer to the knock is not in them.
  S1  cam      S2  timing      S3  mixture (front sensor 0.2 s later, wideband 0.3 s later) and FFB      S4  the rest      S5  knocks per 1000 rows by cam against the middle of the cell      S6  control: a random row in place of the knock      S7  steady driving: is it the cam there too?
  Uncertainty: logs drawn anew 300 times.  Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median
K = ('time', 'RPM', 'MPH', 'FBKC', 'Accelerator', 'MAP', 'Timing', 'AFR', 'wbo2', 'avcs', 'IAT', 'MAF', 'FFB', 'Throttle')
NM = ('cam', 'timing', 'front AFR', 'wideband', 'FFB', 'load', 'intake air F', 'pedal', 'pressure rise in 0.4 s, psi', 'rpm change in 0.4 s', 'seconds since the pedal was closed')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; shut = -9; rev = os.path.basename(os.path.dirname(f)).split()[-1]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    for i in range(50, len(R) - 12):
        x = R[i]
        if x[4] < .5: shut = x[0]
        if x[5] < 12 or x[1] < 1200 or x[2] < 12: continue
        dt = x[0] - shut; w = R[i - 25:i]
        if .3 < dt < 1.5 and max(y[1] for y in R[i - 50:i]) - x[1] > 400: s = 1
        elif dt > 3 and max(y[4] for y in w) - min(y[4] for y in w) < 3 and abs(x[5] - w[0][5]) < 1.5: s = 0
        else: continue
        kn = x[3] - R[i - 1][3] < -.9
        if not kn and (x[3] < 0 or i % (3 if s else 10)): continue
        z = R[i - 10]; p = R[i - 2]; o.append((s, kn, f, (rev, int(x[1] // 400), int(x[5] // 2)), (p[9], p[6], R[i + 5][7], R[i + 8][8], x[12], x[11] * 60 / x[1], x[10], x[4], x[5] - z[5], x[1] - z[1], min(dt, 9))))
    return o


def pairs(A, s, fake=None):
    """each knock against the mean of its cell: {log: [differences]}"""
    C = collections.defaultdict(list); [C[a[3]].append(a) for a in A if a[0] == s and not a[1]]; o = collections.defaultdict(list)
    for e in A:
        if e[0] == s and e[1]:
            v = [a for a in C[e[3]] if a[2] != e[2]] if len({a[2] for a in C[e[3]]}) > 1 else C[e[3]]
            if len(v) < 20: continue
            g = e if fake is None else fake.choice(C[e[3]]); o[e[2]].append([g[4][k] - st.fmean(a[4][k] for a in v) for k in range(len(NM))])
    return o


def mean(D, k, n=300):
    v = [x[k] for d in D.values() for x in d]; ks = list(D); r = random.Random(5); B = []
    for _ in range(n): u = [x[k] for f in r.choices(ks, k=len(ks)) for x in D[f]]; B.append(st.fmean(u))
    return st.fmean(v), st.pstdev(B), len(v)


if __name__ == '__main__':
    with Pool(6) as p: A = [x for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for x in o]
    D = pairs(A, 1); M = [mean(D, k) for k in range(len(NM))]; print(f'   {M[0][2]} knocks after a gear change in {len(D)} logs, {sum(a[0] and not a[1] for a in A)} rows without.  knock less no knock, same tune, rpm and pressure (uncertainty)')
    for n, (m, e, c) in zip(NM, M): print(f'     {n:36} {m:+7.2f} ({e:.2f})  {m / e:+5.1f} times the uncertainty')
    t = lambda k: M[k][0] / M[k][1]; f = lambda k: f'{M[k][0]:+.1f} ({M[k][1]:.1f})'
    say('S1', t(0) > 4, f'cam {f(0)} degrees'); say('S2', M[1][0] < 1, f'timing {f(1)} degrees: not more timing'); say('S3', abs(M[2][0]) < .4 and abs(M[3][0]) < .4, f'mixture: front sensor {M[2][0]:+.2f} ({M[2][1]:.2f}), wideband {M[3][0]:+.2f} ({M[3][1]:.2f}) AFR'); say('S4', max(abs(t(k)) for k in range(5, len(NM))) < abs(t(0)), 'nothing else stands out as far as the cam')
    C = collections.defaultdict(list); [C[a[3]].append(a[4][0]) for a in A if a[0] and not a[1]]; N = collections.Counter(); T = collections.Counter(); B = (-99, -6, -3, 0, 3, 6, 99); b = lambda v: sum(v >= c for c in B[1:-1])
    for a in A:
        if a[0] and len(C[a[3]]) >= 20: k = b(a[4][0] - st.fmean(C[a[3]])); (N if a[1] else T)[k] += 1
    r = [1000 * N[k] / (3 * T[k]) if T[k] else 0 for k in range(6)]; say('S5', r[5] > 3 * r[1], 'knocks per 1000 rows by cam against the average of its cell: ' + ', '.join(f'{["under -6", "-6 to -3", "-3 to 0", "0 to +3", "+3 to +6", "over +6"][k]} {r[k]:.1f} ({N[k]})' for k in range(6)))
    Z = mean(pairs(A, 1, random.Random(3)), 0); say('S6', abs(Z[0]) < 2.5 * Z[1] + .3, f'control, a random row: cam {Z[0]:+.1f} ({Z[1]:.1f})'); E = pairs(A, 0); m = [mean(E, k) for k in (0, 1, 3)]; say('S7', m[0][2] > 20, f'steady driving, {m[0][2]} knocks in {len(E)} logs: cam {m[0][0]:+.1f} ({m[0][1]:.1f}), timing {m[1][0]:+.1f} ({m[1][1]:.1f}), wideband {m[2][0]:+.2f} ({m[2][1]:.2f})')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
