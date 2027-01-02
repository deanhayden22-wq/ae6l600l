#!/usr/bin/env python3
"""Plan row 760, item 960: is the mixture right after a hot restart (coolant over 160 F)?

  error = measured AFR against what the injectors were told: FFB / (1 + AFC + AFL).  Plus = leaner than told.
  The same drive from 5 minutes on, at the same airflow and load state, is the reference, so errors of the airflow curve drop out.  No fuel cut within 2 s, front sensor between 11.3 and 18.
  H1  error by time since the start      H2  what the closed loop has to take out or add, and what FFB is at that time      H3  does hot intake air make it lean?
  H4  time until the trims are worth keeping      H6  does the learned trim pick it up?      H5  control: the same sum with the clock shifted by 5 minutes shows nothing      Logs are only read.
"""
import collections, csv, glob, math, os, random, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; K = ('time', 'RPM', 'MPH', 'ECT', 'IAT', 'AFC', 'AFL', 'AFR', 'wbo2', 'FFB', 'MAF', 'IPW')
BINS = ((15, 20), (20, 25), (25, 30), (30, 45), (45, 60), (60, 90), (90, 120), (120, 180), (180, 300))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; d = f[len(L):]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except Exception: pass
    S = [i for i, x in enumerate(R[:-4]) if x[1] < 260 and (i == 0 or x[0] - R[i - 1][0] > 1 or x[0] < R[i - 1][0]) and R[i + 3][1] < 1200]
    for n, i in enumerate(S):
        e = S[n + 1] if n + 1 < len(S) else len(R); w = R[i:min(e, i + 45000)]
        if len(w) < 300 or not 160 <= w[250][3] < 230: continue
        cut = -9; T = []
        for x in w:
            if x[11] <= 0.1 or x[7] > 18.5: cut = x[0]
            if x[0] - cut < 2 or not 11.3 < x[7] < 18 or x[1] < 600: continue
            T.append((x[0] - w[0][0], 100 * (x[7] * (1 + (x[5] + x[6]) / 100) / x[9] - 1), x[5] + x[6], x[9], x[4], round(4 * math.log(max(x[10], 1))), x[2] < 1, x[7]))
        o.append((d, w[250][4], T, [(x[0] - w[0][0], x[6]) for x in w[::5]]))
    return o


def against(s, lo, hi, late=300):
    """error in a time window against the same drive from `late` seconds on at the same airflow"""
    ref = collections.defaultdict(list); [ref[x[5]].append(x[1]) for x in s[2] if x[0] >= late]; v = [x[1] - md(ref[x[5]]) for x in s[2] if lo <= x[0] < hi and len(ref[x[5]]) > 100]
    return st.fmean(v) if len(v) > 40 else None


def mean(v): v = [x for x in v if x is not None]; return (md(v), 1.25 * st.pstdev(v) / len(v) ** .5, len(v)) if len(v) > 5 else (float('nan'), 0, len(v))


if __name__ == '__main__':
    with Pool(7) as p: A = [x for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for x in o]
    print(f'   {len(A)} hot restarts.  seconds: error % against the same drive later (uncertainty, starts) | trims % | FFB | measured AFR'); E = {}
    for lo, hi in BINS:
        E[lo] = mean([against(s, lo, hi) for s in A]); c = [[st.fmean(x[k] for x in s[2] if lo <= x[0] < hi) for s in A if sum(lo <= x[0] < hi for x in s[2]) > 40] for k in (2, 3, 7)]
        print(f'     {lo:3}-{hi:<3}  {E[lo][0]:+5.1f} ({E[lo][1]:.1f}, {E[lo][2]}) | {md(c[0]):+5.1f} | {md(c[1]):.2f} | {md(c[2]):.2f}'); E[lo] += (md(c[0]), md(c[1]))
    say('H1', all(abs(E[k][0]) < 10 for k in E), 'error over time: ' + ', '.join(f'{k} s {E[k][0]:+.1f}' for k in E)); say('H2', E[20][3] < -5, f'trims at 20 to 25 s {E[20][3]:+.1f} %, FFB {E[20][4]:.2f}; from 180 s {E[180][3]:+.1f} %, {E[180][4]:.2f}')
    h = {t: {lo: mean([against(s, lo, hi) for s in A if f(s[1])]) for lo, hi in ((30, 60), (60, 120), (120, 300))} for t, f in (('under 95 F', lambda t: t < 95), ('95 to 110 F', lambda t: 95 <= t < 110), ('110 F and more', lambda t: t >= 110))}
    for t, v in h.items(): print(f'     intake air at the start {t}: ' + ', '.join(f'{k} s {x[0]:+.1f} ({x[1]:.1f}, {x[2]})' for k, x in v.items()))
    a, b = h['under 95 F'][60], h['110 F and more'][60]; say('H3', abs(b[0] - a[0]) < 6, f'60 to 120 s: {b[0]:+.1f} % with air from 110 F, {a[0]:+.1f} % under 95 F; difference {b[0] - a[0]:+.1f}, uncertainty {math.hypot(a[1], b[1]):.1f}')
    ok = [k for k in E if abs(E[k][0]) < 1.5]; fine = next((k for k in E if all(abs(E[j][0]) < 1.5 for j in E if j >= k)), None); say('H4', fine is not None, f'within 1.5 % from {fine} s on')
    z = [mean([against(s, lo + 300, hi + 300, 600) for s in A]) for lo, hi in ((30, 60), (60, 120), (120, 300))]; say('H5', all(abs(x[0]) < 1.5 for x in z if x[2] > 5), 'control, 5 minutes later: ' + ', '.join(f'{x[0]:+.1f} ({x[2]})' for x in z))
    near = lambda s, t: next((v for u, v in s[3] if u >= t), None); J = [(near(s, 5), near(s, 60), near(s, 300)) for s in A]; J = [j for j in J if None not in j]; say('H6', abs(md(b - a for a, b, _ in J)) < 1, f'learned trim AFL at 5, 60 and 300 s: {md(j[0] for j in J):+.1f}, {md(j[1] for j in J):+.1f}, {md(j[2] for j in J):+.1f} %; change in the first minute {md(b - a for a, b, _ in J):+.2f} in the middle, {min(b - a for a, b, _ in J):+.1f} to {max(b - a for a, b, _ in J):+.1f} ({len(J)} starts)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
