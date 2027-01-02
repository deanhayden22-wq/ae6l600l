#!/usr/bin/env python3
"""Plan row 794, item 992: how often are the injectors over 90 % open at part pedal?

  Duty = logged injector time x rpm / 1200 (%, two turns).  The logged injector is cylinder 1, which table A cuts by 5 % (item 902), so the other three stand at the logged time / 0.95.
  I1  rows over 80, 90, 100 % of the other three, by pedal      I2  the highest duty by rpm at part pedal and at 66 % and more      I3  by air temperature      I4  what 20.19g adds: duty at the mid pedal now, and with 5 % more load      I5  the wideband at over 90 %: does the mixture hold      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; n_ = 0; R = collections.deque(maxlen=5)
    for q in csv.DictReader(open(f, errors='replace')):
        try: x = [float(q[k]) for k in ('time', 'RPM', 'IPW', 'Accelerator', 'IAT', 'MAP', 'wbo2', 'FFB', 'MAF', 'wgdc')]
        except Exception: continue
        R.append(x); n_ += x[1] > 400
        if len(R) < 5: continue
        y = R[0]; d = y[2] * y[1] / 1200 / .95
        if d > 55: o.append((d, y[1], y[3], y[4], y[5], x[6], y[7], y[8] * 60 / y[1], os.path.basename(os.path.dirname(f)), y[0]))
    return o, n_


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 2)
    R = [r for o, n in Z for r in o]; P = ((0, 37), (37, 66), (66, 101)); c = lambda a, b, d: sum(a <= r[2] < b and r[0] > d for r in R) * .04
    say('I1', len(R) > 500, f'seconds in {sum(n for o, n in Z) * .04 / 3600:.0f} hours: ' + '; '.join(f'pedal {a} to {b}: over 80 % {c(a, b, 80):.1f}, over 90 % {c(a, b, 90):.1f}, over 100 % {c(a, b, 100):.1f}' for a, b in P))
    for n, a, b in (('under 37 %', 0, 37), ('37 to 66 %', 37, 66), ('66 % and more', 66, 101)): print(f'     highest duty, pedal {n}: ' + ', '.join(f'{k} {max(v):.0f}' for k in range(3000, 6600, 400) for v in [[r[0] for r in R if a <= r[2] < b and k <= r[1] < k + 400]] if len(v) > 4))
    h = [r for r in R if r[0] > 85 and r[2] < 66]; say('I3', len(h) > 100, f'part pedal over 85 %: {len(h) * .04:.1f} s' + (f', air {min(r[3] for r in h):.0f} to {max(r[3] for r in h):.0f} F, from {min(r[1] for r in h):.0f} rpm, {md(r[4] for r in h):.0f} psi; by day ' + ', '.join(f'{k} {v * .04:.1f}' for k, v in collections.Counter(r[8] for r in h).most_common(6)) if h else ''))
    m = [r for r in R if 37 <= r[2] < 66]; lat = .81; f5 = [((r[0] * .95 * 1200 / r[1] - lat) * 1.05 + lat) * r[1] / 1200 / .95 for r in m]; say('I4', len(m) > 100, f'mid pedal: over 90 % now {sum(r[0] > 90 for r in m) * .04:.1f} s, with 5 % more fuel {sum(x > 90 for x in f5) * .04:.1f}; over 100 % {sum(r[0] > 100 for r in m) * .04:.1f} and {sum(x > 100 for x in f5) * .04:.1f}; highest {max(r[0] for r in m):.0f} and {max(f5):.0f}')
    w = [(r[5] / r[6], r) for r in R if 9.5 < r[5] < 15 and r[7] > 2]; say('I5', abs(md(x for x, r in w if r[0] >= 85) - 1) < .03, 'wideband against FFB by duty at load 2 and more: ' + ', '.join(f'{a} to {b} % {100 * (md(x for x, r in w if a <= r[0] < b) - 1):+.1f} ({sum(a <= r[0] < b for x, r in w)})' for a, b in ((55, 65), (65, 75), (75, 85), (85, 95), (95, 120)) if sum(a <= r[0] < b for x, r in w) > 10)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
