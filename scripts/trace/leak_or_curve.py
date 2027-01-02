#!/usr/bin/env python3
"""Plan row 1302, item 1302: is the lower trim at idle with the air conditioning on a fixed air leak or the sensor curve?

  A leak past the sensor at closed throttle is the same mass of air whatever the airflow (pressure behind the plate under half of outside), so the trim it causes falls as 1 / airflow; an error of the sensor curve hangs on the volts alone.
  Trim = AFC + AFL + what the wideband lies over the command, percent.  Closed loop, coolant over 175 F, airflow steady within 10 % over 0.5 s, no cut in 1.5 s, pressure under 7 psi absolute, 20.18a to 20.19f.
  C1  trim by airflow, standing and moving      C2  the leak that fits the step at idle (off to on), and what it says for 6.5 to 9 g/s in the same log; measured against that      C3  the same before and after 11-20 (the plate passes 1.6 g/s more since, item 958)      Logs are only read.
"""
import collections, csv, os, random, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; random.seed(2); E = (3.3, 3.8, 4.35, 4.75, 5.5, 6.5, 7.5, 9, 11)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(f):
    R = []; o = collections.defaultdict(list); cut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('time', 'RPM', 'MAF', 'MPH', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL', 'MAP')])
        except (KeyError, TypeError, ValueError): pass
    for i in range(12, len(R)):
        x = R[i]; cut = x[0] if x[6] > 16.5 else cut
        if x[4] < 175 or x[1] < 700 or not 14.1 < x[5] < 15 or x[0] - cut < 1.5 or x[9] > 7: continue
        m = [y[2] for y in R[i - 12:i + 1]]; k = sum(x[2] >= e for e in E) - 1
        if 0 <= k < len(E) - 1 and max(m) - min(m) < .1 * x[2]: o[x[3] > 3, k].append((x[7] + x[8] + 100 * (x[6] / x[5] - 1), x[2]))
    return os.path.basename(os.path.dirname(f)), {k: (st.mean(y[0] for y in v), st.mean(y[1] for y in v)) for k, v in o.items() if len(v) > 50}


def ms(D): r = sorted(st.mean(random.choices(D, k=len(D))) for _ in range(2000)); return f'{st.mean(D):+.1f} ({r[50]:+.1f} to {r[1949]:+.1f}), {len(D)} logs', r[50], r[1949]


if __name__ == '__main__':
    with Pool(5) as p: Z = p.map(one, A.files([L + x for x in sorted(os.listdir(L)) if os.path.isdir(L + x) and x.split()[-1] in TU]), 1)
    for mv in (False, True): print(f'     {"moving" if mv else "standing"}: ' + ', '.join(f'{E[k]}-{E[k + 1]} g/s {st.median(v):+.1f} % ({len(v)})' for k in range(len(E) - 1) for v in [[z[1][mv, k][0] for z in Z if (mv, k) in z[1]]] if len(v) > 2))
    say('C1', len(Z) > 50, 'table above'); mean = lambda d, ks: [d[k] for k in ks if k in d]
    steps = [(a[0] - b[0], 1 / a[1] - 1 / b[1]) for _, d in Z for a in mean(d, ((False, 0), (False, 1)))[:1] for b in mean(d, ((False, 3), (False, 4)))[:1]]; q = sum(x * y for x, y in steps) / sum(y * y for _, y in steps) / 100; m = ms([x for x, _ in steps]); print(f'     standing, off less on in the same log: {m[0]}; as a leak {q:.2f} g/s')
    for n, pick in (('all', lambda d: True), ('to 8-22', lambda d: d.split('-')[0] in ('7', '8')), ('from 11-20', lambda d: d.split('-')[0] in ('11', '12'))):
        got = [(lo[0] - hi[0], 100 * q * (1 / lo[1] - 1 / hi[1])) for d, v in Z if pick(d) for lo in mean(v, ((True, 0), (True, 1)))[:1] for hi in mean(v, ((True, 6), (True, 5)))[:1]]
        if len(got) < 3: print(f'     C3 {n}: {len(got)} logs, too few'); continue
        g = ms([x for x, _ in got]); w = st.mean(y for _, y in got); print(f'     C{2 if n == "all" else 3} moving, under 4.35 less 6.5 to 9 g/s, {n}: measured {g[0]}; the leak would give {w:+.1f}')
        if n == 'all': ans = (g, w)
    say('C2', not ans[0][1] <= ans[1] <= ans[0][2], 'the leak does not fit the trim while moving' if not ans[0][1] <= ans[1] <= ans[0][2] else 'the leak fits'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
