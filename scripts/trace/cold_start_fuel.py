#!/usr/bin/env python3
"""Plan row 770, item 970: what does a cold start cost in fuel?

  Fuel = 222e-6 x (injector time - 0.81 ms) x rpm g/s (item 969).  Each row is set against the mean fuel of WARM rows with the same speed (5 mph) and pedal (4 points): extra = fuel - expected.
  Starts: rpm under 260 in the log, then running.  Cold = coolant under 120 F half a minute after the start, warm = over 165 F.  Logs with a coolant column only (from June on).
  V1  warm rows over 10 min after a start against their own table (must be 0)      V2  extra fuel of cold starts by minute      V3  the same for warm starts      V4  by coolant at the start      V5  how the extra splits: richer mixture, higher idle speed standing, the rest  (sums over the first 5 minutes: after that cold and warm starts differ by traffic only)      V6  share of all fuel      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; F = lambda ipw, n: 222e-6 * max(ipw - .81, 0) * n


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; s = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'IPW', 'wbo2', 'ECT')])
        except Exception: pass
    for i in range(len(R) - 6):
        x = R[i]; dt = R[i + 1][0] - x[0]
        if x[1] < 260: s = dict(t=x[0], ect=None, rows=[], f=f); o.append(s); continue
        if s is None or not 0 < dt < .5: continue
        t = x[0] - s['t']
        if s['ect'] is None and t > 30: s['ect'] = x[6]
        w = R[i + 5][5]; k = (int(x[2] // 5) if x[2] >= 1 else -1, int(x[3] // 4) if x[3] >= .5 else -1); s['rows'].append((t, dt, k, F(x[4], x[1]), min(max(14.7 / w, .9), 1.4) if w > 9 else 1, x[6], x[1]))
    return [s for s in o if s['ect'] is not None and len(s['rows']) > 500]


if __name__ == '__main__':
    with Pool(6) as p: S = [s for o in p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1) for s in o]
    E = collections.defaultdict(lambda: [0, 0, 0, 0])
    for s in S:
        for t, dt, k, q, r, e, n in s['rows']:
            if e > 176 and t > 600: z = E[k]; z[0] += q * dt; z[1] += dt; z[2] += q * dt / r; z[3] += n * dt
    E = {k: (a / b, c / b, d / b) for k, (a, b, c, d) in E.items() if b > 20}
    def extra(s, a, b):
        x = u = rich = idle = tt = 0
        for t, dt, k, q, r, e, n in s['rows']:
            if a <= t < b and k in E: d = (q - E[k][0]) * dt; x += d; u += q * dt; tt += dt; m = (q - q / r - (E[k][0] - E[k][1])) * dt; rich += m; idle += (d - m) if k[0] == -1 else 0
        return x, u, rich, idle, tt
    late = [extra(s, 600, 1e9) for s in S if s['ect'] > 60]; v = sum(x[0] for x in late) / sum(x[1] for x in late); say('V1', abs(v) < .03, f'{len(S)} starts; over 10 minutes after a start: {v:+.1%}'); cold = [s for s in S if s['ect'] < 120]; warm = [s for s in S if s['ect'] > 165]
    def mins(Q): return [st.fmean([x[0] / x[4] * 60 for x in (extra(s, 60 * m, 60 * m + 60) for s in Q) if x[4] > 30] or [0]) for m in range(12)]
    c, w = mins(cold), mins(warm); say('V2', sum(c) > 0, f'{len(cold)} cold starts, extra grams in minute 1 to 12: ' + ', '.join(f'{x:.0f}' for x in c) + f'; first five together {sum(c[:5]):.0f} g = {sum(c[:5]) / 2820:.3f} gallons'); say('V3', sum(w[:5]) < .5 * sum(c[:5]), f'{len(warm)} warm starts: ' + ', '.join(f'{x:.0f}' for x in w) + f'; first five together {sum(w[:5]):.0f} g')
    g = [(n, [s for s in S if a <= s['ect'] < b]) for n, a, b in (('under 50 F', -20, 50), ('50 to 80', 50, 80), ('80 to 120', 80, 120), ('120 to 165', 120, 165), ('over 165', 165, 300))]; g = [(n, q, sum(mins(q)[:5])) for n, q in g if len(q) > 2]; say('V4', len(g) > 2, 'by coolant 30 s after the start: ' + ', '.join(f'{n} {x:.0f} g ({len(q)})' for n, q, x in g))
    y = [extra(s, 0, 300) for s in cold]; T = sum(x[0] for x in y); say('V5', T > 0, f'of the extra: richer mixture {sum(x[2] for x in y) / T:.0%}, more air standing (fast idle) {sum(x[3] for x in y) / T:.0%}, more air driving {1 - sum(x[2] + x[3] for x in y) / T:.0%}'); A = sum(q * dt for s in S for t, dt, k, q, r, e, n in s['rows']); say('V6', T / A < .05, f'{T / A:.1%} of all fuel of these logs, {T / sum(x[1] for x in y):.0%} of the fuel of the first 5 minutes'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
