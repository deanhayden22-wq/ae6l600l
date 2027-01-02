#!/usr/bin/env python3
"""Plan row 731, item 931: knock steps per hour by tune, like for like in load, rpm and intake air temperature.

  knock step = FBKC falls by 0.5 or more in one row (one knock = -1.4, item 903), or FLKC falls by 0.9 to 1.1 with FBKC unchanged and rpm and load nearly still (one knock = -1.01).  Timing is never used, so the pulls that are
  not knock (items 915, 922) cannot count.      an event = the first step after 1 s without one
  cells = load 0.2 wide from 0.4, rpm 500 wide from 1500, intake air 20 F wide; time counts only with the pedal down and the engine fuelled
  L1  steps and events by tune, per hour over load 0.6    L2  the same after setting every tune to the same mix of cells (events against what all other tunes together had in those cells)    L3  where the knock is, by load, rpm, air
Logs are only read.
"""
import collections, csv, glob, math, os, random, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; G = grid(M.ROMS['20.19c'], 0xAB004)
K = ('time', 'RPM', 'MAF', 'MAP', 'FBKC', 'FLKC', 'IAT', 'Accelerator', 'IPW', 'Timing')
GROUP = (('20.8', '20.9'), ('20.10', '20.11'), ('20.12', '20.13', '20.14', '20.15'), ('20.16', '20.17', '20.17a'), ('20.18',), ('20.18a',), ('20.19', '20.19a', '20.19b'), ('20.19c',), ('20.19e', '20.19f', '20.19g'))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    n = re.search(r'20\.\d+[a-g]?', f).group(); T = collections.Counter(); E = []; p = None; last = -9
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if p is None or v[0] <= p[0]: p = v; continue
        dt = v[0] - p[0]
        if v != p and dt < .5 and v[7] > .3 and v[8] > 0 and v[1] > 1500 and v[2] > 0:
            ld = 60 * v[2] / v[1] * G(v[3] / .01933677, v[1]); c = (int(min(ld, 2.99) / .2), int(v[1] / 500), int(v[6] // 20), int(min(v[3], 39.9) / 2.)); T[c] += dt; a, b = v[4] - p[4], v[5] - p[5]
            if (a < -.5 and abs(a) < 6) or (-1.1 < b < -.9 and a == 0 and abs(v[1] - p[1]) < 60 and abs(v[2] - p[2]) < 4): E.append((c, v[0] - last > 1, a < -.5, v[0], ld, v[1], v[6], v[9], a if a < -.5 else b)); last = v[0]
        if v != p: p = v
    return f[len(LOGS):], n, T, E


if __name__ == '__main__':
    fs = [f for f in sorted(glob.glob(LOGS + '*20.*/log*.csv')) if re.search(r'20\.\d', f)]
    with Pool(8) as p: Z = p.map(log, fs, 1)
    gi = {n: k for k, g in enumerate(GROUP) for n in g}; KEY = {'load': lambda c: c[:3] if c[0] >= 4 else None, 'pressure': lambda c: (c[3],) + c[1:3] if c[3] >= 6 else None}; random.seed(1)
    Z = [(f, gi[n], t, e) for f, n, t, e in Z if n in gi]; S = {k: sum(v for z in Z if z[1] == k for c, v in z[2].items() if KEY['load'](c)) for k in range(len(GROUP))}; BIG = [k for k in S if S[k] > 1200]
    def rate(Z, k, key):
        mt, me, ot, oe = (collections.Counter() for _ in range(4))
        for f, g, t, e in Z:
            for c, v in t.items():
                if key(c): (mt if g == k else ot)[key(c)] += v
            for x in e:
                if x[1] and key(x[0]): (me if g == k else oe)[key(x[0])] += 1
        w = [c for c in mt if ot[c] > 60]; ex = sum(oe[c] / ot[c] * mt[c] for c in w); return sum(me[c] for c in w), ex
    R = {}
    for k, g in enumerate(GROUP):
        mine = [z for z in Z if z[1] == k]; rest = [z for z in Z if z[1] != k]
        if k not in BIG: print(f'   {g[0]} to {g[-1]}: {S[k] / 60:.0f} minutes over load 0.8 in {len(mine)} logs: too few'); continue
        out = []
        for nm, key in KEY.items():
            o, e = rate(Z, k, key); bs = sorted((lambda q: q[0] / max(q[1], .1))(rate([random.choice(mine) for _ in mine] + [random.choice(rest) for _ in rest], k, key)) for _ in range(120)); R[k, nm] = o / e, bs[6], bs[113]; out.append(f'by {nm} {o} events, {e:.1f} expected = {o / e:.2f} ({bs[6]:.2f} to {bs[113]:.2f})')
        ev = [x for z in mine for x in z[3] if x[1] and x[0][0] >= 4]; st_ = [x for z in mine for x in z[3] if x[0][0] >= 4]; top = max(sum(x[1] and x[0][0] >= 4 for x in z[3]) for z in mine)
        print(f'   {g[0]} to {g[-1]:7} {len(mine):2} logs, {S[k] / 3600:4.1f} h: {len(ev) / S[k] * 3600:5.1f} events an hour; ' + '; '.join(out) + f'; {len(st_) / max(1, len(ev)):.1f} steps an event, most in one log {top}')
    allT = collections.Counter(); [allT.update(z[2]) for z in Z]; A = [x for z in Z for x in z[3] if x[1]]
    for nm, j, lab in (('load', 0, .2), ('rpm', 1, 500), ('intake air F', 2, 20)):
        print(f'   by {nm}: ' + ', '.join(f'{b * lab:.4g}+ {sum(x[0][j] == b for x in A)} in {h:.1f} h ({sum(x[0][j] == b for x in A) / h:.1f})' for b in sorted({c[j] for c in allT}) for h in [sum(v for c, v in allT.items() if c[j] == b) / 3600] if h > .03))
    tm = {}
    for n in ('20.14', '20.17a', '20.18', '20.18a', '20.19', '20.19c', '20.19e'):
        r = M.ROMS[n]; b, k = grid(r, 0xAE31C), grid(r, 0xAE680); tm[n] = [b(l, q) + k(l, q) for l in (1., 1.2, 1.4) for q in (2400, 3200)]; print(f'   timing of the maps with IAM 1, {n:7} load 1.0 / 1.2 / 1.4 at 2400 and 3200 rpm: ' + ' '.join(f'{v:.1f}' for v in tm[n]))
    w = [x for z in Z for x in z[3] if x[0][0] >= 14 and x[1]]; fw = collections.Counter(z[0] for z in Z for x in z[3] if x[0][0] >= 14 and x[1]); print('   events over load 2.8 by log:', dict(fw))
    say('L1', all(R[4, m][1] > 1 for m in KEY), '20.18 knocks more than the rest, like for like: ' + ', '.join(f'{R[4, m][0]:.1f} times by {m}' for m in KEY))
    say('L2', all(R[7, m][2] < 1 for m in KEY), '20.19c knocks less: ' + ', '.join(f'{R[7, m][0]:.2f} times by {m}' for m in KEY))
    say('L3', all(R[k, 'load'][1] < 1 < R[k, 'load'][2] for k in BIG if k not in (4, 7)), 'the other groups cannot be told from the average')
    say('L4', all(abs(R[k, 'load'][0] - R[k, 'pressure'][0]) < .45 for k in BIG), 'matching by pressure gives the same order as by load')
    m = [x for x in A if 1. <= x[4] < 1.6]; say('L5', len(m) > .6 * len([x for x in A if x[0][0] >= 4]), f'{len(m)} of {len([x for x in A if x[0][0] >= 4])} events sit at load 1.0 to 1.6, where the engine spends {sum(v for c, v in allT.items() if 5 <= c[0] < 8) / sum(allT.values()):.0%} of its driven time')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
