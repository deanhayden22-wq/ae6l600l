#!/usr/bin/env python3
"""Plan row 736, item 936: where the fuel goes, from logged airflow and mixture.

  fuel g/s = MAF / mixture (front sensor; the wideband where the front sensor is at its floor), 0 while the injectors are off.   1 US gallon = 2820 g (0.745 kg/l).   extra = fuel over what 14.7 would take for the same air
  L1  check: the same fuel worked out from injector time x rpm stands in a fixed ratio to it      L2  share of fuel and of time by state      L3  miles per gallon by steady speed      L4  by tune, all driving and steady at 65 to 75 mph
  states in this order: cut, warm-up (coolant under 165 F), standing, full load (open loop, load over 1.2), other open loop, first second after a cut, richer aim of items 928 and 932, rest of closed loop
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
from lean_step_on_car import A, C, G
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; GAL = 2820.
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'wbo2', 'MPH')
ST = ('injectors off', 'warm-up', 'standing', 'open loop, load over 1.2', 'open loop, lower load', 'first second after a cut', 'richer aim', 'rest of closed loop')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) if k != 'ECT' else float(q.get(k) or 180) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    T = collections.defaultdict(lambda: [0.] * 4); D = []; cut = -99; rat = []; S = collections.defaultdict(lambda: [0.] * 3); tot = [0.] * 3
    for x in R:
        ld = 60 * x[6] / max(x[1], 1) * G(x[7] / .01933677, x[1]); D.append((ld, x[4] - 14.7 - A(ld, x[1]) - C(x[3], ld) if x[2] > 0 and x[5] == 8 and x[1] > 500 else None))
    for i in range(1, len(R)):
        x = R[i]; dt = x[0] - R[i - 1][0]
        if not 0 < dt < .5 or x[1] < 300: continue
        ld, d = D[i]; mix = x[8] if x[4] < 11.3 and 9 < x[8] < 12.5 else min(x[4], 16.5); fu = x[6] / mix if x[2] > 0 else 0.; ex = fu - x[6] / 14.7 if x[2] > 0 else 0.
        if x[2] <= 0: cut = x[0]; s = 0
        elif x[3] < 165: s = 1
        elif x[9] < 1: s = 2
        elif x[5] != 8: s = 3 if ld > 1.2 else 4
        elif x[0] - cut < 1: s = 5
        else:
            w = [z[1] for z in D[max(0, i - 10):i + 11:3] if z[1] is not None]; s = 6 if w and -1.15 <= md(w) < -.55 else 7
        mi = x[9] * dt / 3600; t = T[s]; t[0] += dt; t[1] += fu * dt; t[2] += ex * dt; t[3] += mi; tot[0] += dt; tot[1] += fu * dt; tot[2] += mi
        if i % 50 == 0 and s in (6, 7) and x[2] > 1.2: rat.append(x[6] / x[4] / ((x[2] - .81) * x[1]))
    W = 125
    for i in range(0, len(R) - W, W):
        w = R[i:i + W]; v = [x[9] for x in w]
        if w[-1][0] - w[0][0] > 5.6 or max(v) - min(v) > 1.9 or min(v) < 20 or w[0][3] < 165: continue
        mix = lambda x: x[8] if x[4] < 11.3 and 9 < x[8] < 12.5 else min(x[4], 16.5); t = S[int(st.fmean(v) // 5) * 5]; n = w[-1][0] - w[0][0]; t[0] += n; t[1] += st.fmean(x[6] / mix(x) if x[2] > 0 else 0 for x in w) * n; t[2] += st.fmean(v) * n / 3600
    return f[len(LOGS):], re.search(r'20\.\d+[a-g]?', f).group(), dict(T), dict(S), rat, tot


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(LOGS + '*20.*/log*.csv'))]
    with Pool(8) as p: Z = p.map(log, fs, 1)
    c = {k: md([v for z in Z if z[1].startswith(k) for v in z[4]]) for k in ('20.15', '20.18a', '20.19c', '20.19e')}; b = md(c.values()); say('L1', max(abs(v / b - 1) for v in c.values()) < .06, 'fuel from airflow over fuel from injector time, by tune against the middle: ' + ', '.join(f'{k} {v / b - 1:+.1%}' for k, v in c.items()))
    T = [[sum(z[2].get(s, [0] * 4)[j] for z in Z) for j in range(4)] for s in range(8)]; tt, tf, tm = sum(t[0] for t in T), sum(t[1] for t in T), sum(t[3] for t in T); print(f'   {tt / 3600:.0f} h, {tm:.0f} miles, {tf / GAL:.0f} gallons = {tm / tf * GAL:.1f} mpg')
    for n, t in zip(ST, T): print(f'     {n:28} {t[0] / tt:4.0%} of time, {t[1] / tf:5.1%} of fuel, extra over 14.7 {t[2] / tf:+5.2%} of all fuel')
    say('L2', T[7][1] > .25 * tf, f'richer aim costs {T[6][2] / tf:.1%} of all fuel, open loop {(T[3][2] + T[4][2]) / tf:.1%}, warm-up {T[1][2] / tf:.1%}, the second after cuts {T[5][2] / tf:.1%}')
    print('   steady speed, mph: mpg (hours)'); Q = {}
    for v in range(20, 95, 5):
        q = [sum(z[3].get(v, [0] * 3)[j] for z in Z) for j in range(3)]
        if q[0] > 500: Q[v] = q[2] / q[1] * GAL; print(f'     {v} to {v + 5}: {Q[v]:.1f} ({q[0] / 3600:.2f})')
    say('L3', Q[75] < max(Q.values()), f'best {max(Q.values()):.1f} at {max(Q, key=Q.get)} to {max(Q, key=Q.get) + 5} mph, {Q[75]:.1f} at 75 to 80')
    for nm, g in (('20.10 to 20.15', r'20\.1[0-5]$'), ('20.16 to 20.18a', r'20\.1[678]a?$'), ('20.19, 20.19b', r'20\.19b?$'), ('20.19c', r'20\.19c$'), ('20.19e', r'20\.19e$'), ('20.19f', r'20\.19f$')):
        z = [x for x in Z if re.match(g, x[1])]; a = [sum(x[5][j] for x in z) for j in range(3)]; q = [sum(x[3].get(v, [0] * 3)[j] for x in z for v in (65, 70)) for j in range(3)]; r = sum(x[2].get(6, [0] * 4)[2] for x in z); print(f'     {nm:16} {a[2]:5.0f} miles, {a[2] / a[1] * GAL:.1f} mpg' + (f'; steady 65 to 75 mph {q[2] / q[1] * GAL:.1f} ({q[0] / 60:.0f} min)' if q[0] > 300 else '') + f'; richer aim {r / a[1]:.1%} of fuel')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
