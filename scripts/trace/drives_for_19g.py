#!/usr/bin/env python3
"""Plan row 793, item 991: how many drives does it take to test 20.19g?

  Zones, each with what it needs: T added timing (3900 to 5300 rpm, load 1.4 to 2.1; 2.5 minutes, item 643)   P mid pedal (37 to 66 %, 2600 to 5000 rpm; item 987)   C cam cells after a shift (gear changes through 1800 to 3200 rpm, load 0.85 to 1.35; 98 changes, item 981)   M airflow curve (2.8 to 3.55 V in open loop; 1 minute)
  D1  minutes an hour of each zone over the year and since 11-20      D2  the logs with the most, by zone      D3  how many hours it takes at the usual driving      D4  what gear, pedal and speed give the added timing zone the longest stay      D5  how long it takes when driven on purpose: stays over 2 s, one after another
  D6  how many knock events must be seen in P to say "more than before"      Logs are only read.
"""
import collections, csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; G = {1: 187, 2: 101.4, 3: 82.9, 4: 61.75, 5: 39.55}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    Z = collections.Counter(); stay = []; cur = None; T = 0; shut = -9; ch = 0; last = 0; H = collections.deque(maxlen=50); inc = False
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, v, p, c, mph, mp = (float(q[k]) for k in ('time', 'RPM', 'MAF', 'MAF(V)', 'Accelerator', 'AFC', 'MPH', 'MAP'))
        except Exception: continue
        if n < 400: continue
        T += 1; l = a * 60 / n; H.append(n)
        if p < .5: inc = inc and last < .5; shut = t
        last = p
        if 0 < t - shut < 1.5 and 1800 <= n < 3200 and .85 <= l < 1.35 and mp > 12 and mph > 12 and max(H) - n > 400 and not inc: ch += 1; inc = True
        if 37 <= p < 66 and 2600 <= n < 5000 and mph > 8: Z['P'] += 1
        if 2.8 <= v < 3.55 and c == 0: Z['M'] += 1
        if 3900 <= n < 5300 and 1.4 <= l < 2.1 and mph > 8:
            Z['T'] += 1; g = next((g for g, k in G.items() if abs(n / mph / k - 1) < .05), 0)
            if cur is None: cur = [0, g, [], [], t]
            cur[0] += 1; cur[2].append(p); cur[3].append(mph)
        elif cur is not None: stay.append((cur[0] * .04, cur[1], md(cur[2]), md(cur[3]))); cur = None
    return '/'.join(f.split('/')[-2:]), T, Z, ch, stay


if __name__ == '__main__':
    with Pool(4) as p: R = [r for r in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2) if r[1] > 2000]
    N = [r for r in R if r[0].startswith(('11-', '12-'))]; rate = lambda V: {**{k: sum(r[2][k] for r in V) * .04 / (sum(r[1] for r in V) * .04 / 3600) for k in 'TPM'}, 'C': sum(r[3] for r in V) / (sum(r[1] for r in V) * .04 / 3600)}; a, b = rate(R), rate(N)
    say('D1', len(R) > 80, 'an hour of driving gives, over the year (since 11-20): ' + ', '.join(f'{n} {a[k]:.0f} ({b[k]:.0f}) {u}' for k, n, u in (('T', 'added timing', 's'), ('P', 'mid pedal', 's'), ('M', 'airflow curve', 's'), ('C', 'cam cells', 'gear changes'))))
    print('     most: ' + '; '.join(f'{n} ' + ', '.join(f'{r[0]} {x(r):.0f} in {r[1] * .04 / 60:.0f} min' for r in sorted(R, key=x, reverse=True)[:4]) for n, x in (('timing s', lambda r: r[2]['T'] * .04), ('mid pedal s', lambda r: r[2]['P'] * .04), ('cam cells', lambda r: r[3]))))
    say('D3', 150 / a['T'] > 5, 'hours at the usual driving: ' + ', '.join(f'{n} {need / a[k]:.0f} ({need / b[k]:.0f})' for k, n, need in (('T', 'added timing 150 s', 150), ('M', 'airflow curve 60 s', 60), ('C', 'cam cells 98 changes', 98)))); S = [s for r in R for s in r[4]]; g = collections.defaultdict(list); [g[s[1]].append(s) for s in S]
    say('D4', len(S) > 100, f'{len(S)} stays in the added timing zone, {md(s[0] for s in S):.2f} s in the middle; by gear: ' + ', '.join(f'{k}. {len(v)} stays, {sum(s[0] for s in v):.0f} s, longest {max(s[0] for s in v):.1f}' for k, v in sorted(g.items()) if k)); w = sorted(S, reverse=True)[:12]; print('     longest: ' + '; '.join(f'{s[0]:.1f} s {s[1]}. gear {s[2]:.0f} % pedal {s[3]:.0f} mph' for s in w))
    lam = 148 / 3600; pois = lambda m, k: 1 - sum(math.exp(-m) * m ** i / math.factorial(i) for i in range(k)); t = [(s, next(k for k in range(1, 99) if pois(lam * s, k) < .05)) for s in (60, 120, 240, 365)]; say('D6', t[1][1] > 5, 'events in the mid pedal zone that would mean more than before (1 in 20 by chance): ' + ', '.join(f'{k} in {s} s' for s, k in t) + f'; at {a["P"]:.0f} s an hour 120 s take {120 / a["P"]:.0f} hours ({120 / b["P"]:.0f} at the driving since 11-20)'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
