#!/usr/bin/env python3
"""Plan row 791, item 989: how lean will the fuel after a cut be with 7 % in place of 15 %?

  After a cut of 0.5 s and more the ECU adds 15 % fuel until the rear sensor goes rich (item 220); 20.19g adds 7 %.  Moment = 0.6 to 1.5 s after the injectors come back, warm, pedal down or not, no second cut inside.
  Forecast for a row: wideband x (1.15 / 1.07) while the extra is in the command (FFB under 13.3 x and AFC 0), unchanged after.  The wideband is 0.16 s behind.  Air left in the exhaust makes the first 0.5 s useless (item 967).
  A1  how many cuts, how long the extra stays      A2  the wideband now, by time after the cut      A3  the forecast, and the share of moments with 0.2 s over 15.5      A4  under load (over 12 psi absolute): the ones that matter      A5  after long cuts against short ones      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; K = 1.15 / 1.07


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; s = None; t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'wbo2', 'FFB', 'AFC', 'IPW', 'MAP', 'Accelerator', 'ECT')])
        except Exception: pass
    for i in range(1, len(R) - 45):
        x = R[i]
        if x[1] < 260: t0 = x[0]
        if x[6] == 0: s = i if s is None else s; continue
        if s is None: continue
        c = x[0] - R[s][0]; s = None
        if c < .5 or x[9] < 165 or x[2] < 8 or (t0 is not None and x[0] - t0 < 90): continue
        w = R[i:i + 42]
        if any(y[6] == 0 for y in w) or w[-1][0] - x[0] > 2: continue
        ex = [y[4] < 13.45 and y[5] == 0 for y in w]; n = next((k for k, e in enumerate(ex) if k > 2 and not e), 42)
        o.append((c, n * .04, [y[3] for y in w], [w[j][3] * (K if j >= 4 and ex[j - 4] else 1) for j in range(42)], max(y[7] for y in w[10:38]), w[20][8], x[1], os.path.basename(os.path.dirname(f)), any(ex[:3])))
    return o


def lean(v, lim=15.5, a=15): return any(min(v[j:j + 5]) > lim for j in range(a, 33))


if __name__ == '__main__':
    with Pool(4) as p: E = [e for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f and not os.path.basename(os.path.dirname(f)).startswith(('4-', '5-'))], 2) for e in o]
    X = [e for e in E if e[8]]; say('A1', len(X) > 200, f'{len(E)} cuts of 0.5 s and more, {len(X)} with the extra in the command; it stays {md(e[1] for e in X):.2f} s (longest 1.68 = end of window in {sum(e[1] > 1.6 for e in X) / len(X):.0%})')
    h = lambda V, j, k: md(e[j][k] for e in V); T = (10, 15, 20, 25, 30, 37); say('A2', h(X, 2, 20) < 14.7, 'wideband now after ' + ', '.join(f'{k * .04:.1f} s {h(X, 2, k):.1f}' for k in T)); say('A3', h(X, 3, 20) < 14.7, 'forecast ' + ', '.join(f'{k * .04:.1f} s {h(X, 3, k):.1f}' for k in T) + f'; 0.2 s over 15.5 from 0.6 s on: now {sum(lean(e[2]) for e in X) / len(X):.0%}, forecast {sum(lean(e[3]) for e in X) / len(X):.0%}; from 1.0 s on: now {sum(lean(e[2], a=25) for e in X) / len(X):.0%}, forecast {sum(lean(e[3], a=25) for e in X) / len(X):.0%}')
    q = [e for e in X if e[4] > 12]; say('A4', len(q) > 20, f'with more than 12 psi in that time ({len(q)}): now {sum(lean(e[2]) for e in q) / len(q):.0%}, forecast {sum(lean(e[3]) for e in q) / len(q):.0%}; middle at 1 s {h(q, 2, 25):.1f} and {h(q, 3, 25):.1f}; over 14.7 for 0.2 s {sum(lean(e[2], 14.7) for e in q) / len(q):.0%} and {sum(lean(e[3], 14.7) for e in q) / len(q):.0%}')
    say('A5', len(a := [e for e in E if not e[8]]) > 10, 'by length of the cut: ' + ', '.join(f'{a} to {b} s {sum(lean(e[2]) for e in v) / len(v):.0%} now, {sum(lean(e[3]) for e in v) / len(v):.0%} forecast ({len(v)})' for a, b in ((.5, 1), (1, 2), (2, 5), (5, 999)) for v in [[e for e in X if a <= e[0] < b]] if len(v) > 15)); a, b = [e for e in E if not e[8]], X; print(f'     cuts with no extra in the command ({len(a)}): ' + ', '.join(f'{k * .04:.1f} s {h(a, 2, k):.1f}' for k in T)) if len(a) > 10 else None; print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
