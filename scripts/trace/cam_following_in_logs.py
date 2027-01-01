#!/usr/bin/env python3
"""Row 289, second proof: does this car's cam reach its map?  Target from the 20.19c / 20.19e cam map at the logged rpm and load, against the logged cam angle (column avcs, whole degrees)."""
import csv, glob, os, re, sys
from bisect import bisect_right
from multiprocessing import Pool
from statistics import median
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import desc_types as DT, emu_editor_limits as M
LOGS = '/home/dean/personal/ae6l600l/logs'

def look(t, load, rpm):
    def at(ax, v):
        i = max(0, min(len(ax) - 2, bisect_right(ax, v) - 1)); return i, max(0., min(1., (v - ax[i]) / (ax[i + 1] - ax[i])))
    (j, u), (i, w) = at(t['axes']['y'], load), at(t['axes']['x'], rpm); V = t['values']
    return (V[i][j] * (1 - u) + V[i][j + 1] * u) * (1 - w) + (V[i + 1][j] * (1 - u) + V[i + 1][j + 1] * u) * w

def rows(f):
    for r in csv.DictReader(open(f, errors='replace')):
        try: yield [float(r[k]) for k in ('time', 'RPM', 'load', 'avcs', 'Accelerator', 'ECT', 'MPH')]
        except (ValueError, KeyError, TypeError): pass

def pull_away(X, T):
    """after more than 2 s of idle at a standstill: seconds from target over 10 (rpm over 1300) until the cam is within 3 deg of the target; (start time, seconds)"""
    o = []; idle = 0; st = None
    for i in range(1, len(X)):
        x = X[i]; d = x[0] - X[i - 1][0]; g = T[i]
        if d <= 0 or d > .5: idle = 0; st = None; continue
        if x[6] <= 1 and x[4] == 0 and x[1] < 1000: idle += d; st = None; continue
        if x[5] < 160: continue
        if st is None and idle > 2 and g > 10 and x[1] > 1300: st = x[0]
        if st is not None:
            if x[3] >= g - 3: o.append((round(st, 1), round(x[0] - st, 2))); st = None; idle = 0
            elif g < 8 or x[4] == 0: st = None; idle = 0
    return o

def one(f):
    name = re.search(r'20\.19[ce]', f).group(); t = DT.read_table(M.ROMS[name], 0xAF8D8); X = [x for x in rows(f)]
    out = dict(still=[], lag={}, drops=[], n=len(X)); T = [look(t, x[2], x[1]) for x in X]; low = 0; out['away'] = pull_away(X, T)
    for i in range(30, len(X)):
        x = X[i]
        if x[5] < 160 or x[4] < 3 or x[1] < 1300 or X[i][0] - X[i - 30][0] > 3 or X[i][0] <= X[i - 1][0]: low = 0; continue
        W = T[i - 30:i + 1]; A = [y[4] for y in X[i - 30:i + 1]]
        if max(W) - min(W) < 1.5 and min(A) >= 3: out['still'].append((x[1], x[2], T[i], T[i] - x[3]))
        if T[i] - T[i - 10] > 5 and min(A) >= 3:
            for k in range(0, 21, 2): out['lag'].setdefault(k, []).append(abs(T[i - k] - x[3]))
        low = low + 1 if T[i] > 12 and x[3] <= 1 and min(A) >= 3 else 0
        if low == 12: out['drops'].append((os.path.basename(f), round(x[0], 1), round(x[1]), round(x[2], 2), round(T[i], 1)))
    out['dt'] = median(b[0] - a[0] for a, b in zip(X, X[1:])) if len(X) > 9 else None; return name, f, out

if __name__ == '__main__':
    F = [f for f in glob.glob(LOGS + '/*20.19[ce]*/*.csv') if not re.match(r'log\d', os.path.basename(f)) and 'avcs' in open(f, errors='replace').readline()]
    with Pool(8) as p: R = p.map(one, F, 1)
    ok = []
    for name in ('20.19c', '20.19e'):
        Q = [o for n, f, o in R if n == name]; S = [s for o in Q for s in o['still']]
        print(name, len(Q), 'files,', sum(o['n'] for o in Q), 'samples, step', median(o['dt'] for o in Q if o['dt']), 's; steady with the pedal down:', len(S))
        for lo, hi in ((0, 8), (8, 14), (14, 20), (20, 26), (26, 40)):
            e = sorted(s[3] for s in S if lo <= s[2] < hi)
            if len(e) > 50: print(f'   target {lo:2}..{hi:2}: n {len(e):6}  shortfall 5 % {e[len(e)//20]:5.1f}  median {median(e):5.1f}  95 % {e[-len(e)//20]:5.1f}   over 4 deg {sum(v>4 for v in e)} samples, largest {e[-1]:.1f}')
            if len(e) > 50 and lo >= 8: ok.append(abs(median(e)) < 1.)
        L = {k: [v for o in Q for v in o['lag'].get(k, [])] for k in range(0, 21, 2)}
        print('   target rising: mean |difference| against the target k samples earlier', {k: round(sum(v) / len(v), 2) for k, v in L.items() if v}, 'n', len(L[0]))
        P = {(n, f.split('/')[-2], a[0]): a[1] for n, f, o in R if n == name for a in o['away']}; v = sorted(P.values())
        print('   pulling away, each start once:', len(v), 'starts, seconds to within 3 deg: median', median(v), ' 90 %', v[int(len(v) * .9)], ' largest', v[-1], ' over 1 s:', sum(a > 1 for a in v))
        D = [d for o in Q for d in o['drops']]; print('   cam at 0..1 deg for 12 samples with a target over 12:', len(D), D[:12])
    print('ALL PASS' if ok and all(ok) else 'NOT ALL', len(ok))
