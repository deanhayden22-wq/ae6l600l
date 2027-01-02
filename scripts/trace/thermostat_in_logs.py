#!/usr/bin/env python3
"""Plan row 746, item 946: does the thermostat hold, and how close is P0128?

  T1  coolant on the highway (over 60 mph for 30 s, 15 min after the log began), by month      T2  highest coolant standing and driving      T3  minutes from a start under 104 F to 160 F
  T4  the ROM's own thermostat test (0x08E4F4, item 352) run on the logged coolant, rpm, speed and load of those starts that began under 72 F: verdict, and the closest the coolant came to the limit
  T5  four of the same starts with the coolant held at 70 C at most, as with a stuck-open thermostat: does the test see it      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import emu_warm_up_codes as E
from lean_step_on_car import G as GRID
CAPPED = ('12-31 20.19f/log0001', '12-9 20.19e/log0008', '7-16 20.18a/log0001', '8-4 20.19c/log0006')
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; C = lambda f: (f - 32) / 1.8


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def read(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'ECT', 'MPH', 'IAT', 'MAF', 'RPM', 'MAP')])
        except Exception: pass
    return R


def stay(f):
    R = read(f); o = []
    for i in range(0, len(R) - 750, 250):
        w = R[i:i + 750]
        if w[-1][0] - w[0][0] < 32: o.append((md(x[1] for x in w), st.fmean(x[2] for x in w), min(x[2] for x in w), w[0][0] - R[0][0], min(x[3] for x in w), max(x[1] for x in w)))
    return f[len(LOGS):], o


def replay(k):
    f, cap = k; R = read(f)
    if len(R) < 3000 or R[0][5] >= 350: return None
    t0 = R[0][0]; s = next(x for x in R if x[0] - t0 >= 1); warm = next((x[0] - t0 for x in R if x[0] - t0 > 1 and x[1] >= 160), None)
    if s[1] >= 104: return None
    if cap > 900 and s[1] >= 72 or cap < 900 and not any(n in f for n in CAPPED): return f[len(LOGS):], s[1], R[0][3], warm, 'not run', 0, -99, cap      # enough cases; each costs up to a minute
    a = C(s[1]); amb = min(a, C(min(x[3] for x in R[:3000]))); e, got = E.car(E.BINS['20.19e' if '20.19e' in f or '20.19f' in f else '20.19c'], 'P0128')
    for c, v in ((0x6354, a), (0x682C, amb), (0x2234, amb), (0x8EAC, 1e6), (0x21A4, 85.), (0x4144, a), (0x6624, 0.), (0x65FC, 0.), (0x63F8, 0.)): E.F(e, c, v)
    e.write(E.A(0xA59C), 1, 1); [e.write(E.A(c), 1, 0) for c in range(0xA89C, 0xAB64)]; e.call(0x8E408); e.write(E.A(0x65C2), 1, 1); e.write(E.A(0x6254), 1, 0); E.F(e, 0x30A0, min(a, 20.))
    for _ in range(3): e.call(0x8E4F4)
    e.write(E.A(0x65C2), 1, 0); i = n = 0; gap = -99; t = 0
    while not got and i < len(R) - 1 and t < 1200:
        n += 1; t = n * .064
        while i < len(R) - 1 and R[i][0] - t0 < t: i += 1
        x = R[i]; c = min(C(x[1]) if t > 1 else a, cap)
        if x[5] < 300 and t > 5 or R[i][0] - R[i - 1][0] > 5: break
        for q, v in ((0x4144, c), (0x6624, x[5]), (0x65FC, x[2] * 1.609), (0x63F8, 60 * x[4] / max(x[5], 1) * GRID(x[6] / .01933677, x[5]))): E.F(e, q, v)
        e.write(E.A(0x67EC), 2, min(n * 8, 65535)); e.write(E.A(0x67EE), 2, min(n // 16, 65535)); e.call(0x8E4F4, max_steps=10**9); gap = max(gap, E.G(e, 0xA8AC) - c)
    return f[len(LOGS):], s[1], R[0][3], warm, (got or ['not judged'])[0], t, gap, cap


if __name__ == '__main__':
    fs = sorted(glob.glob(LOGS + '*20.*/log*.csv'))
    with Pool(12) as p: Z = p.map(stay, fs, 1); Q = [x for x in p.map(replay, [(f, c) for f in fs for c in (999., 70.)], 1) if x]
    D = collections.defaultdict(list); [D[int(f.split('-')[0])].append(r) for f, o in Z for r in o if r[3] > 900]; M = []
    print('   month: coolant F on the highway, 5 %, middle, 95 %; coldest intake air; highest coolant in any 30 s')
    for m, q in sorted(D.items()):
        h = sorted(r[0] for r in q if r[2] > 60)
        if len(h) > 10: M.append(md(h)); print(f'     {m:2}: {h[len(h) // 20]:.0f} {md(h):.0f} {h[-len(h) // 20]:.0f}   {min(r[4] for r in q if r[2] > 60):.0f}   {max(r[5] for r in q):.0f}   ({len(h)})')
    say('T1', len(M) > 3 and max(M) - min(M) < 9 and min(M) > 175, f'middle {min(M):.0f} to {max(M):.0f} F in all months'); T = [r for q in D.values() for r in q]; say('T2', max(r[5] for r in T) < 212, f'highest {max(r[5] for r in T):.0f} F, standing {max([r[5] for r in T if r[1] < 1]):.0f} F')
    N = [x for x in Q if x[7] > 900]; w = [x[3] / 60 for x in N if x[3]]; print('   starts: log, coolant F, intake air F, min to 160 F, verdict, after s, closest: model over coolant C'); [print(f'     {x[0]:34} {x[1]:4.0f} {x[2]:4.0f}  {x[3] / 60 if x[3] else 0:5.1f}  {x[4]:10} {x[5]:5.0f} {x[6]:5.1f}') for x in sorted(N, key=lambda x: x[1])]
    say('T3', len(w) > 8, f'{len(w)} starts: {min(w):.1f} to {max(w):.1f} min to 160 F, middle {md(w):.1f}'); j = [x for x in N if x[4] in ('ok', 'SET')]; say('T4', len(j) > 5 and all(x[4] == 'ok' for x in j), f'{len(j)} of {len(N)} starts judged: {collections.Counter(x[4] for x in N)}')
    V = [x for x in Q if x[7] < 900 and x[4] != 'not run']; say('T5', any(x[4] == 'SET' for x in V), f'coolant held at 158 F: {collections.Counter(x[4] for x in V)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
