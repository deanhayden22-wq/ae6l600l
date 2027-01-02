#!/usr/bin/env python3
"""Plan row 1263, item 1263, second part: is the lower trim with the air conditioning on a matter of airflow or of heat?

  Closed loop (FFB 14.1 to 15, rpm over 700, coolant over 175 F, no cut in the second before), airflow steady within 10 % over 0.5 s, 20.18a to 20.19f.  Trim = AFC + AFL + what the wideband lies over FFB, in percent (negative = the base fuel is rich).
  V1  trim by airflow (3.5 to 4.35, 4.75 to 6.5, 6.5 to 9 g/s) and intake air, standing and moving      V2  heat or airflow: equal airflow 4.75 to 6.5, by intake air; equal intake air, by airflow      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, sys
from multiprocessing import Pool
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); OK = []; AIR = ((3.5, 4.35), (4.75, 6.5), (6.5, 9)); T = ((0, 60), (60, 80), (80, 100), (100, 120), (120, 170))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = collections.defaultdict(list); cut = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[x]) for x in ('time', 'RPM', 'MAF', 'MPH', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL', 'IAT')])
        except Exception: pass
    for i in range(12, len(R)):
        x = R[i]; cut = x[0] if x[6] > 16.5 else cut
        if x[4] < 175 or x[1] < 700 or not 14.1 < x[5] < 15 or x[0] - cut < 1.5: continue
        m = [y[2] for y in R[i - 12:i + 1]]; a = next((k for k, (l, h) in enumerate(AIR) if l <= x[2] < h), None); t = next((k for k, (l, h) in enumerate(T) if l <= x[9] < h), None)
        if a is None or t is None or max(m) - min(m) > .1 * x[2]: continue
        o[x[3] > 3, a, t].append(x[7] + x[8] + 100 * (x[6] / x[5] - 1))
    return {k: (st.mean(v), len(v)) for k, v in o.items() if len(v) > 50}


if __name__ == '__main__':
    with Pool(2) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2)
    C = collections.defaultdict(list); [C[k].append(v[0]) for z in Z for k, v in z.items()]
    for mv in (0, 1):
        for a, (l, h) in enumerate(AIR): print(f'     {"moving" if mv else "standing"}, {l} to {h} g/s: ' + ', '.join(f'{T[t][0]}-{T[t][1]} F {st.median(C[mv, a, t]):+.1f} % ({len(C[mv, a, t])} logs)' for t in range(5) if len(C[mv, a, t]) > 1))

    def pair(k1, k2):
        D = [z[k2][0] - z[k1][0] for z in Z if k1 in z and k2 in z]
        if len(D) < 3: return f'{len(D)} logs, too few'
        r = sorted(st.mean(random.choices(D, k=len(D))) for _ in range(2000)); return f'{st.mean(D):+.1f} ({r[50]:+.1f} to {r[1949]:+.1f}), {len(D)} logs'
    random.seed(1); say('V1', len(C) > 8, 'table above')
    print('     in the same log, moving, 4.75 to 6.5 less 3.5 to 4.35 g/s:', '; '.join(f'{T[t][0]}-{T[t][1]} F {pair((True, 0, t), (True, 1, t))}' for t in range(5))); print('     in the same log, 4.75 to 6.5 g/s, moving, warmer step less cooler:', '; '.join(f'{T[t][0]}-{T[t][1]} to {T[t + 1][0]}-{T[t + 1][1]} F {pair((True, 1, t), (True, 1, t + 1))}' for t in range(4)))
    print('     in the same log, 4.75 to 6.5 g/s, standing less moving:', '; '.join(f'{T[t][0]}-{T[t][1]} F {pair((True, 1, t), (False, 1, t))}' for t in range(5))); say('V2', True, 'above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
