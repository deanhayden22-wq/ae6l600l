#!/usr/bin/env python3
"""Plan row 1248, item 1248: does knock come at the same places when a road is driven again?

  Legs of the repeat routes named in docs/drive-routes.md (read from origin/main, where the page is).  Place = miles since the start of the leg, scaled to the middle length of that route and direction.  Step = FBKC or FLKC down by 0.9 or more after 3 s without one.
  P1  steps within 0.15 miles of a step of ANOTHER leg of the same route and direction, against 2,000 draws in which each leg's steps are moved round the route by one random distance      P2  control: does load at equal places agree between legs (the places fit at all)?      Logs are only read.
"""
import collections, csv, glob, os, random, re, statistics as st, subprocess, sys
OK = []; random.seed(7); ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'); LOGS = os.path.expanduser('~/personal/ae6l600l/logs/')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def legs():
    t = subprocess.run(['git', 'show', 'origin/main:docs/drive-routes.md'], capture_output=True, text=True, cwd=ROOT).stdout
    for l in t.split('\n'):
        c = l.split('|')
        if len(c) < 4 or not re.match(r'\s*\*\*', c[1]): continue
        for way, x in (('out', c[2]), ('back', c[3])):
            for rev, body in re.findall(r'(1[89][a-f]?): (.*?)(?=\. 1[89][a-f]?: |$)', x):
                day = None
                for d, n in re.findall(r'(?:(\d+-\d+(?:#\d)?) )?(log\d{4})', body):
                    day = d or day; yield c[1].split('**')[1], way, '20.' + rev, day, n


def read(rev, day, n):
    day, k = (day.split('#') + ['1'])[:2]; D = sorted(d for d in glob.glob(LOGS + '*') if os.path.basename(d).split()[-1] == rev and re.match(re.escape(day) + r'(?!\d)', os.path.basename(d))); D = [d for d in D if os.path.exists(f'{d}/{n}.csv')]
    if not D: return None
    m = 0.; last = -9; o = []; L = []; p = None
    for q in csv.DictReader(open(f'{D[min(int(k) - 1, len(D) - 1)]}/{n}.csv', errors='replace')):
        try: x = [float(q[k]) for k in ('time', 'MPH', 'FBKC', 'FLKC', 'RPM', 'MAF')]
        except Exception: continue
        if p and 0 < x[0] - p[0] < 1:
            m += x[1] * (x[0] - p[0]) / 3600
            if x[2] - p[2] < -.9 or x[3] - p[3] < -.9:
                if x[0] - last > 3: o.append(m)
                last = x[0]
        if x[4] > 500: L.append((m, x[5] * 60 / x[4]))
        p = x
    return m, o, L


if __name__ == '__main__':
    G = collections.defaultdict(list); miss = []
    for r, w, rev, day, n in legs():
        z = read(rev, day, n); G[r, w].append(z) if z else miss.append((day, n))
    print(f'     legs found: {sum(map(len, G.values()))}, not found: {miss or "none"}'); W = {}
    for k, v in G.items():
        if len(v) > 1: m = st.median(z[0] for z in v); W[k] = (m, [[x * m / z[0] for x in z[1]] for z in v], [[(a * m / z[0], b) for a, b in z[2]] for z in v]); print(f'     {k[0]} {k[1]}: {len(v)} legs of {m:.1f} miles, steps ' + ' / '.join(', '.join(f'{x:.1f}' for x in s) or 'none' for s in W[k][1]))
    def hits(q): return sum(any(abs(x - y) < .15 for j, t in enumerate(S) if j != i for y in t) for m, S in q for i, s in enumerate(S) for x in s)
    base = [(m, S) for m, S, _ in W.values()]; h = hits(base); sim = []
    for _ in range(2000): sim.append(hits([(m, [[(x + o) % m for x in s] for s in S for o in [random.random() * m]]) for m, S in base]))
    n = sum(len(s) for _, S in base for s in S); say('P1', n > 10, f'{n} steps, {h} within 0.15 miles of one of another leg, {st.mean(sim):.1f} by chance; as many by chance {100 * sum(x >= h for x in sim) / 2000:.0f} %'); C = []
    for m, _, LL in W.values():
        B = [[st.mean(v) if (v := [b for a, b in L[::10] if k * .5 <= a < (k + 1) * .5]) else None for k in range(int(m / .5))] for L in LL]
        for i in range(len(B)):
            for j in range(i): P = [(a, b) for a, b in zip(B[i], B[j]) if a is not None and b is not None]; C.append(st.correlation(*zip(*P)) if len(P) > 5 else 0)
    say('P2', st.median(C) > .3, f'load by half mile agrees between legs: r {st.median(C):.2f} in the middle of {len(C)} pairs'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
