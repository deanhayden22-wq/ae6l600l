#!/usr/bin/env python3
"""Item 1602 (plan row 1601): which fixed limits of the code sit close to what the car does in driving?

Limits: every comparison of a single calibration number with a RAM cell that is also a logged channel (constant_uses.py reads them from the bytes).
Logs: the single logs of 20.19c, 20.19e and 20.19f, engine running (over 400 rpm).  Logs are only read.
Per limit: share of rows on the rarer side, how many times the reading goes across it, and if it never does, how far the nearest reading stays away.

    python3 scripts/trace/limits_near_driving.py [--logs FOLDER] [--all | --check | --pressure]
"""
import bisect, collections, csv, glob, os, re, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.join(R, 'scripts'), os.path.join(R, 'scripts', 'mapping')]
REVS = ('20.19c', '20.19e', '20.19f')
F = float
# RAM cell -> (name, unit, span used for "close", step of the logged channel in that unit, value from a log row)
CH = {0x6624: ('rpm', 'rpm', 8000, 1, lambda q: F(q['RPM'])),
      0x65FC: ('speed', 'km/h', 200, 1, lambda q: F(q['MPH']) / .621371192),
      0x6350: ('coolant', 'C', 120, 1, lambda q: (F(q['ECT']) - 32) / 1.8),
      0x6364: ('intake air', 'C', 100, 1, lambda q: (F(q['IAT']) - 32) / 1.8),
      0x63F8: ('load', 'g/rev', 3.5, .02, lambda q: F(q['MAF']) * 60 / F(q['RPM'])),
      0x63C4: ('airflow', 'g/s', 350, .01, lambda q: F(q['MAF'])),
      0x6898: ('outside pressure', 'mmHg', 200, 7.5, lambda q: F(q['ATM(psi)']) / .01933677),
      0x620C: ('manifold pressure', 'mmHg', 1900, 7.5, lambda q: F(q['MAP']) / .01933677),
      0x64D8: ('pedal', '%', 100, .4, lambda q: F(q['Accelerator'])),
      0x62DC: ('throttle plate', 'plate units', 80, .32, lambda q: F(q['Throttle']) / 1.25),      # logged % = 1.25 x plate (item 139)
      0x3234: ('IAM', '', 1, .0625, lambda q: F(q['IAM'])),
      0x653C: ('front lambda', '', 1, .008, lambda q: F(q['AFR']) / 14.7)}


def logs(top):
    return sorted(f for r in REVS for f in glob.glob(os.path.join(glob.escape(top), f'*{r}', 'log[0-9]*.csv')))


def one(f):
    """per cell: {value: rows}, {value step: crossings as +1/-1 at the two ends}; and the seconds of the log"""
    N = {c: collections.Counter() for c in CH}; X = {c: collections.Counter() for c in CH}; last = None; sec = 0
    with open(f, errors='replace') as h:
        for q in csv.DictReader(h):
            try:
                if F(q['RPM']) < 400: last = None; continue
                t = F(q['time']); v = {c: round(g[4](q), 4) for c, g in CH.items()}
            except (KeyError, TypeError, ValueError): last = None; continue
            go = last and 0 <= t - last[0] < .5
            if go: sec += t - last[0]
            for c, a in v.items():
                N[c][a] += 1
                if go and last[1][c] != a: b = last[1][c]; X[c][min(a, b)] += 1; X[c][max(a, b)] -= 1
            last = t, v
    return N, X, sec


def readings(top, procs=6):
    N = {c: collections.Counter() for c in CH}; X = {c: collections.Counter() for c in CH}; sec = 0; L = logs(top)
    with Pool(procs) as p:
        for n, x, s in p.imap_unordered(one, L, chunksize=1):
            sec += s
            for c in CH: N[c].update(n[c]); X[c].update(x[c])        # Counter.update adds, also below 0
    return N, X, sec, len(L)


TWIN = {0xA198: 0x6624, 0x63E0: 0x63F8}       # copies of a logged reading under another address (misfire monitor's rpm; load before its cap)


def values(x):
    """the limits in a comparison text that has exactly one RAM cell: [(cell, limit, [number addresses], form)]; [] when the form is not a plain limit"""
    import constant_uses as CU
    c = re.findall(r'\[(\w{4})\]', x); k = [int(a, 16) for a in re.findall(r'<(\w{6})f>', x)]
    if len(c) != 1 or not k or re.search(r'<\w{6}[124]>', x): return []
    C, K = r'\[\w{4}\]', r'<\w{6}f>'; alt = rf'(?:0|{K})(?: or (?:0|{K}))*'; c = int(c[0], 16); f = CU.F32
    if re.fullmatch(rf'{alt} (?:>=|>) {C}|{C} (?:>=|>) {alt}', x): return [(c, f(a), [a], 'plain') for a in k]
    if re.fullmatch(rf'hysteresis\({C}, {K}, \({K} - {K}\)\) = 1', x) and k[0] == k[1]: return [(c, f(k[0]), [k[0]], 'on/off helper'), (c, f(k[2]), [k[2]], 'on/off helper')]
    m = re.fullmatch(rf'\({K} ([-+]) {K}\) (?:>=|>) {C}|{C} (?:>=|>) \({K} ([-+]) {K}\)', x)
    if m: return [(c, f(k[0]) + (1 if '+' in (m[1], m[2]) else -1) * f(k[1]), k, 'sum')]
    return []


def limits():
    """[(cell, number addresses, value, routine, compare pc, text)] and how many comparison texts with a logged cell were left out"""
    import constant_uses as CU
    o = CU.collect(0x1000, 0xA9000); out, seen, left = [], set(), set()
    for a, us in o.items():
        for (fn, pc, k), x in us.items():
            if k != 'compare': continue
            got = values(x); cells = {TWIN.get(int(c, 16), int(c, 16)) for c in re.findall(r'\[(\w{4})\]', x)}
            if not got and cells & set(CH): left.add((fn, pc, x))
            for c, v, ks, form in got:
                c = TWIN.get(c, c); key = c, tuple(ks), fn, pc
                if c in CH and key not in seen: seen.add(key); out.append((c, tuple(ks), v, fn, pc, x))
    return sorted(out), left


class Side:
    """counts of one channel, asked at any limit"""
    def __init__(s, n, x):
        s.v = sorted(n); s.c = [0]; s.x = [0]
        for a in s.v: s.c.append(s.c[-1] + n[a]); s.x.append(s.x[-1] + x[a])
        s.n = s.c[-1]
    def at(s, lim):
        i = bisect.bisect_right(s.v, lim); under = s.c[i]; gap = s.v[0] - lim if i == 0 else lim - s.v[-1] if i == len(s.v) else 0
        return under / s.n, s.x[i], gap


def table(top):
    N, X, sec, nl = readings(top); S = {c: Side(N[c], X[c]) for c in CH}; out = []; LIM, left = limits()
    for c, a, v, fn, pc, x in LIM:
        u, cr, gap = S[c].at(v); span = CH[c][2]; rare = min(u, 1 - u)
        kind = 'far' if gap > .05 * span else 'never, close' if gap or cr == 0 and rare == 0 else 'rare' if rare < .002 else 'some' if rare < .05 else 'often'
        out.append((kind, c, a, v, fn, pc, x, u, cr, gap))
    return out, S, sec, nl, left


def high_pressure(f, low=35.0, limit=1887 * .01933677):
    """stretches over `low` psi absolute: (file, time, seconds, peak, rpm, rows at the P0108 limit)"""
    o = []; on = None
    with open(f, errors='replace') as h:
        for q in csv.DictReader(h):
            try: t, p, r = F(q['time']), F(q['MAP']), F(q['RPM'])
            except (KeyError, TypeError, ValueError): continue
            if p < low: continue
            if not (on and 0 <= t - on[2] < .3): on = [f, t, t, p, r, 0]; o.append(on)
            on[2] = t; on[3] = max(on[3], p); on[5] += p >= limit
    return [(os.path.join(*x[0].split(os.sep)[-2:]), x[1], x[2] - x[1], *x[3:]) for x in o]


def check(top):
    """every comparison text in the "never, close" and "rare" groups run in the emulator: the registers must hold the number and the cell"""
    import emu_constants as EC, constant_uses as CU
    T = table(top)[0]; near = {t[5] for t in T if t[0] in ('never, close', 'rare')}; by = {}
    for pc, (fn, *r) in EC.plan(0x1000, 0xA9000).items():
        if pc in near: by.setdefault(fn, {})[pc] = tuple(r)
    good, bad = {}, {}
    with Pool(6) as q:
        for fn, g, b in q.imap_unordered(EC.job, [(f, v, 90, {r: x.n if x.n is not None else x.t for r, x in CU.SEED.get(f, {}).items()}) for f, v in by.items()], chunksize=1): good.update(g); bad.update(b)
    bad = {pc: v for pc, v in bad.items() if pc not in good}; n = sum(map(len, by.values()))
    print('PASS' if not bad and len(good) > .6 * n else 'FAIL', f'C1 {len(near)} near comparisons, {n} of a form the emulator check knows: {len(good)} seen with the right number and cell, {len(bad)} wrong, {n - len(good) - len(bad)} not reached')
    for pc, v in bad.items(): print('   ', hex(pc), v)
    # by hand: the two ends of the counting
    s = Side(collections.Counter({1.: 2, 3.: 1}), collections.Counter({1.: 2, 3.: -2})); ok = s.at(2) == (2 / 3, 2, 0) and s.at(5)[2] == 2 and s.at(0)[2] == 1 and s.at(2)[1] == 2
    print('PASS' if ok else 'FAIL', 'C2 counting on a made-up reading 1, 3, 1: two rows under 2, two crossings'); return not bad and ok


def main():
    top = sys.argv[sys.argv.index('--logs') + 1] if '--logs' in sys.argv else os.path.expanduser('~/personal/ae6l600l/logs')
    if '--check' in sys.argv: sys.exit(not check(top))
    if '--pressure' in sys.argv:
        with Pool(6) as p: [print('%s t %.1f s, %.2f s over 35 psi absolute, peak %.2f at %.0f rpm, %d rows at the P0108 limit' % x) for o in p.map(high_pressure, logs(top), chunksize=1) for x in o]
        return
    import json
    J = {int(r['address'], 16): r['name'] for r in json.load(open(os.path.join(R, 'disassembly/maps/decoded_labels.json')))['records']}
    T, S, sec, nl, left = table(top); print(f'{nl} logs, {sec / 3600:.1f} h, {S[0x6624].n} rows; {len(T)} comparisons, {len({a for t in T for a in t[2]})} numbers; {len(left)} comparisons of a logged reading with something else than a fixed limit left out')
    for c in CH: print(f'  {CH[c][0]:18} {S[c].v[0]:.4g} .. {S[c].v[-1]:.4g} {CH[c][1]}')
    print(collections.Counter(t[0] for t in T))
    for kind in ('never, close', 'rare') + (('some', 'often', 'far') if '--all' in sys.argv else ()):
        print('\n' + kind)
        for k, c, a, v, fn, pc, x, u, cr, gap in T:
            if k == kind: print(f'  {CH[c][0]:17} {v:<9.5g} {'-'.join(f'0x{i:06X}' for i in a)} {J.get(a[0], "?")[:56]:56} 0x{fn:06X} {J.get(fn, "?")[:40]:40} ' + (f'{gap:.3g} away' if gap else f'{min(u, 1 - u) * 100:.3f} % {"under" if u < .5 else "over"}, {cr} crossings'))


if __name__ == '__main__': main()
