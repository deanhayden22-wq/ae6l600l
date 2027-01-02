#!/usr/bin/env python3
"""Plan row 787, item 985: how long after a flash are the learned values back?

  A flash wipes what was learned.  In the logs of one tune, in order, AFL shows the cell that airflow picks (limits 6 / 23 / 40 g/s, item 116).  A flash is seen as AFL 0 in every cell at the start of a log while the log before had values.
  L1  which logs start wiped      L2  minutes of closed loop in each airflow range until its AFL is within 1 % of where it stands at the end of that tune    L3  IAM and the first FLKC after it (by log in the list)      Logs are only read.
"""
import csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; B = (6, 23, 40); N = ('under 6', '6 to 23', '23 to 40', 'over 40')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    """Per log: for each range the AFL over its closed loop seconds; IAM and FLKC beginnings."""
    V = [[] for _ in range(4)]; tot = 0; first = [None] * 4; iam = []; fl = None; eng = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, m, a, c, i, k, v = (float(q[x]) for x in ('time', 'RPM', 'MAF', 'AFL', 'AFC', 'IAM', 'FLKC', 'MPH'))
        except Exception: continue
        if n < 400: continue
        eng += .04; b = sum(m >= x for x in B)
        if first[b] is None and eng > 2: first[b] = a
        if c: V[b].append((eng, a))
        if not iam or iam[-1][1] != i: iam.append((eng, i))
        if fl is None and k < 0: fl = eng
    return f, V, first, iam, fl, eng


if __name__ == '__main__':
    fs = [f for f in glob.glob(L + '*20.*/log[0-9]*.csv') if '_stale' not in f]; key = lambda f: (lambda d, n: (int(d[1]), int(d[2]), n))(re.match(r'(\d+)-(\d+)', os.path.basename(os.path.dirname(f))), os.path.basename(f)); fs.sort(key=key)
    with Pool(4) as p: Z = p.map(log, fs, 1)
    W = [i for i, z in enumerate(Z) if z[5] > 60 and all(a is None or abs(a) < .01 for a in z[2]) and sum(a is not None for a in z[2]) >= 2]; nm = lambda i: '/'.join(Z[i][0].split('/')[-2:]); say('L1', len(W) > 4, f'{len(W)} logs start with AFL 0 in every cell: ' + ', '.join(nm(i) for i in W)); R = [[] for _ in range(4)]; T = []
    for j, i in enumerate(W):
        e = W[j + 1] if j + 1 < len(W) else len(Z); g = Z[i:e]; o = []; base = [sum(z[5] for z in g[:k]) for k in range(len(g))]
        for b in range(4):
            s = [(z0 + t, a) for z0, z in zip(base, g) for t, a in z[1][b]]
            if len(s) < 3000: o.append(None); continue
            end = md(a for t, a in s[-len(s) // 3:]); k = next((k for k, (t, a) in enumerate(s) if abs(a - end) <= 1), None); o.append((end, k * .04 / 60, s[k][0] / 60)); R[b].append(o[-1]) if abs(end) > 1.5 else None
        im = [(z0 + t, a) for z0, z in zip(base, g) for t, a in z[3]]; one = next((t for t, a in im if a >= 1), None); fk = next((z0 + z[4] for z0, z in zip(base, g) if z[4] is not None), None); T.append((nm(i), len(g), sum(z[5] for z in g) / 60, o, im[0][1], one, fk)); print(f'     {nm(i)} ({len(g)} logs, {T[-1][2]:.0f} min): ' + ', '.join(f'{N[b]} {x[0]:+.1f} after {x[1]:.1f} min there ({x[2]:.0f} of driving)' if x else f'{N[b]} -' for b, x in enumerate(o)) + f'; IAM {im[0][1]} at first, 1 after {one / 60 if one else float("nan"):.1f} min; first FLKC after {fk / 60 if fk else float("nan"):.0f} min')
    say('L2', all(len(x) for x in R[:3]), 'middle, where the end value is over 1.5 %: ' + ', '.join(f'{N[b]} {md(x[1] for x in v):.1f} min in the range, {md(x[2] for x in v):.0f} min of driving (slowest {max(x[2] for x in v):.0f}; {len(v)})' for b, v in enumerate(R) if v)); say('L3', all(t[4] in (0., 1.) and t[5] is not None and t[5] < 60 for t in T), f'IAM 1 within a minute after every one; first FLKC after {min(t[6] for t in T if t[6]) / 60:.0f} to {max(t[6] for t in T if t[6]) / 60:.0f} min, never in {sum(t[6] is None for t in T)}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
