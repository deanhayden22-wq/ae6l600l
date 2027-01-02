#!/usr/bin/env python3
"""Is the car in order?  Looks a new log over against the logs of 2026 (item 963).

    python3 scripts/check_car.py "logs/1-5 20.19g"          a log folder, or single .csv files
    python3 scripts/check_car.py --build                    make the reference again from logs/ (about half a minute)
    python3 scripts/check_car.py --test                     each past day against the others, and planted faults

Each part gets one figure for the whole drive, compared cell by cell (same rpm, pressure, airflow ...) with the days of 2026.
  ok     inside what the days of 2026 did      LOOK   outside it      -   too few rows in this log
One LOOK on one short drive means little; the same LOOK on two drives is worth a check.  Only reads logs.  Airflow goes through one curve (20.19c), so a new curve in the tune does not count.
"""
import bisect, collections, csv, glob, json, math, os, statistics as st, sys
from multiprocessing import Pool
HERE = os.path.dirname(os.path.abspath(__file__)); LOGS = os.environ.get('ROM_LOGS') or next((d for d in (os.path.join(HERE, '..', 'logs'), os.path.expanduser('~/personal/ae6l600l/logs')) if glob.glob(os.path.join(d, '*20.*', 'log[0-9]*.csv'))), os.path.join(HERE, '..', 'logs')); REF = os.path.join(HERE, 'trace', 'car_reference_2026.json'); md = st.median
#        name, unit, smallest margin, days from (month of 2026), what a LOOK means (low / high), item
PARTS = [
    ('fuel', 'Fuel per injector time', '%', 1.5, 0, 'low: pump, filter or an injector falls behind', 'high: injectors or dead time changed', 943),
    ('breath', 'Airflow at equal rpm and pressure', '%', 2, 0, 'low: air gets in after the airflow sensor, or a dirty sensor', 'high: airflow sensor or cam', 951),
    ('boost', 'The same in boost', '%', 3, 0, 'low: as above', 'high: boost leak: air is measured and lost', 956),
    ('plate', 'Air past the throttle plate', 'g/s', .4, 11, 'low: dirt on the plate', 'high: a vacuum path opened, crankcase valve', 958),
    ('idle', 'Jump of warm idle from row to row', 'rpm', 2, 0, '', 'high: a miss, a leak or the idle plate', 953),
    ('coolant', 'Coolant on the highway', 'F', 4, 0, 'low: thermostat stays open', 'high: cooling', 946),
    ('clutch', 'Rpm per mph under boost', '%', .6, 0, '', 'high: the clutch slips', 950),
    ('sensor', 'Manifold less outside pressure at the first turns', 'psi', .3, 0, 'low: pressure sensor', 'high: pressure sensor', 957),
    ('trim', 'Fuel the same air needs, closed loop', '%', 3, 0, 'low: rich: fuel pressure, leaking injector', 'high: lean: air leak, fuel pressure', 959)]
GEAR = (39.55, 61.75, 82.9, 101.4)


def curve(rom=os.path.join(HERE, '..', 'rom', 'AE5L600L 20g rev 20.19c.bin')):
    import struct
    b = open(rom, 'rb').read(); return struct.unpack('>54f', b[887748:887964]), struct.unpack('>54f', b[887964:888180])


VX, GY = curve()


def air(v): i = min(max(bisect.bisect(VX, v), 1), 53); return GY[i - 1] + (GY[i] - GY[i - 1]) * (v - VX[i - 1]) / (VX[i] - VX[i - 1])


COL = ('time', 'RPM', 'MPH', 'Accelerator', 'Throttle', 'MAF(V)', 'MAP', 'IAT', 'ATM(psi)', 'AFR', 'AFC', 'AFL', 'IPW', 'wbo2', 'avcs', 'FBKC', 'MAF', 'ECT')


def rows(a):
    """one pass over a file: {part: [(cell, value)]}"""
    f, fault = a; R = []; O = collections.defaultdict(list)
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in COL[:-1]] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    if len(R) < 60: return O
    if fault: fault(R)
    start = R[0][0]; idle = 0; t8 = None; cut = R[0][0]
    for i in range(25, len(R) - 5):
        t, n, mph, ped, thr, v, p, iat, atm, afr, afc, afl, ipw, wb, cam, fb, maf, ect = x = R[i]; z = R[i - 25]; y = R[i - 12]
        if n < 260 and (R[i - 1][1] >= 260 or t - R[i - 1][0] > 1): start = t
        warm = (ect > 165 if ect == ect else t - R[0][0] > 600) and t - start > 60
        t8 = None if ipw <= 6 else t if t8 is None and ipw >= 8 else t8; idle = idle + 1 if mph < .5 and ped == 0 and warm and (ect > 176 or ect != ect) else 0
        if idle and idle % 500 == 0 and idle >= 1000:
            w = [r[1] for r in R[i - 499:i + 1]]
            if 600 < md(w) < 1000 and min(w) > 500 and max(w) < 1300: O['idle'].append(('all', st.pstdev(b - a for a, b in zip(w, w[1:]))))
        if ped > 3 and mph > 60 and ect == ect and t - start > 900 and i % 24 == 0: O['coolant'].append(('all', ect))
        if i % 3 or not warm or t - z[0] > 1.3 or t < z[0] or n < 600: continue
        sl = R[i - 24:i + 1:6]; rng = lambda k: max(r[k] for r in sl) - min(r[k] for r in sl)
        if afc == 0 and maf > 50 and t8 is not None and t - t8 > .6 and ipw > 8 and rng(12) < .06 * ipw and 9.5 < R[i + 4][13] < 14: O['fuel'].append((str(round(v / .06)), 100 * air(v) / R[i + 4][13] / ((ipw - .81) * n) * 1e3))
        if n > 1400 and rng(1) < .03 * n and rng(6) < .4: O['breath' if p < 14 else 'boost'].append((f'{n // 400:.0f} {p // 2:.0f} {cam // 5:.0f}', 1e6 * air(v) / (n * p) * ((iat + 459.7) / 540) ** .19))
        if p < .5 * atm and rng(4) < .5 and rng(6) < .4 and rng(5) < .06: O['plate'].append((str(round(thr / .392)), air(st.fmean(r[5] for r in sl)) / atm * ((iat + 459.7) / 530) ** .5 * 14.5))
        if mph > 25 and p > 22 and rng(3) < 15 and abs(n - z[1]) < 300:
            g = min(GEAR, key=lambda c: abs(n / mph / c - 1))
            if abs(n / mph / g - 1) < .06: O['clutch'].append((str(g), 100 * (n - (n - z[1]) / (t - z[0]) * .05) / mph / g))
        if mph > 10 and afc and 14.2 <= afr < 15.5 and 5 < maf < 45 and max(r[16] for r in R[i - 12:i + 1]) < 1.08 * min(r[16] for r in R[i - 12:i + 1]): O['trim'].append((str(round(v / .04)), 100 * (1 + (afc + afl) / 100) * maf / air(v) * afr / 14.7))
    for i, x in enumerate(R[:-4]):
        if x[1] < 260 and (i == 0 or x[0] - R[i - 1][0] > 1) and R[i + 3][1] < 1200: O['sensor'].append(('all', x[6] - x[8]))
    return O


LEAST = {'fuel': 40, 'breath': 200, 'boost': 60, 'plate': 200, 'idle': 4, 'coolant': 100, 'clutch': 60, 'sensor': 2, 'trim': 200}; PCT = {'fuel', 'breath', 'boost', 'trim', 'clutch'}


def figure(part, O, ref):
    """middle over the cells of (this drive against the reference)"""
    C = collections.defaultdict(list); [C[c].append(v) for c, v in O.get(part, ()) if c in ref]
    if sum(map(len, C.values())) < LEAST[part]: return None
    X = [((100 * (md(v) / ref[c] - 1) if part in PCT else md(v) - ref[c]), len(v)) for c, v in C.items() if len(v) >= min(5, LEAST[part])]
    if not X: return None
    X.sort(); h = sum(n for _, n in X) / 2; s = 0
    for x, n in X:
        s += n
        if s >= h: return x


def key(d): a, b = d.split('-')[:2]; return int(a) + int(b) / 31


def reference(D):
    out = {}
    for part, _, _, margin, since, *_ in PARTS:
        C = collections.defaultdict(lambda: collections.defaultdict(list)); days = [d for d in D if key(d) >= since]
        for d in days: [C[c][d].append(v) for c, v in D[d].get(part, ())]
        ref = {}
        for c, v in C.items():
            m = [md(x) for x in v.values() if len(x) >= min(5, LEAST[part])]
            if len(m) >= min(3, len(days)): ref[c] = round(md(m), 4)
        F = sorted(f for f in (figure(part, D[d], ref) for d in days) if f is not None); out[part] = dict(cells=ref, lo=round(min(F) - margin / 2, 2), hi=round(max(F) + margin / 2, 2), days=len(F)) if F and ref else dict(cells={}, lo=0, hi=0, days=0)
    return out


def verdict(O, ref):
    o = []
    for p in PARTS:
        r = ref[p[0]]; f = figure(p[0], O, r['cells']); o.append((p, f, r, '-' if f is None else 'ok' if r['lo'] <= f <= r['hi'] else 'LOOK'))
    return o


def show(V):
    for p, f, r, s in V: print(f'  {s:5} {p[1]:50} ' + (f'{f:+.1f} {p[2]}' if f is not None else 'too few rows') + f'   (2026: {r["lo"]:+.1f} to {r["hi"]:+.1f}, {r["days"]} days)' + (f'   {p[5] if f < r["lo"] else p[6]} (item {p[7]})' if s == 'LOOK' else ''))


def merge(L): O = collections.defaultdict(list); [O[k].extend(v) for o in L for k, v in o.items()]; return O


def past(pool):
    fs = [f for f in sorted(glob.glob(os.path.join(LOGS, '*20.*', 'log[0-9]*.csv'))) if '_stale' not in f]; D = collections.defaultdict(list)
    for f, o in zip(fs, pool.map(rows, [(f, None) for f in fs], 1)): D[os.path.basename(os.path.dirname(f)).split()[0]].append(o)
    return {d: merge(v) for d, v in D.items()}


def scale(k, by, when=lambda x: True):
    def go(R):
        for x in R:
            if when(x): x[k] *= by
    return go


class Fault:
    """planted faults, as functions of the rows (a class so that it can be sent to the workers)"""
    def __init__(s, n): s.n = n
    def __call__(s, R):
        for i, x in enumerate(R):
            if s.n == 'fuel': x[13] *= 1.06
            if s.n == 'breath': x[6] *= 1.06
            if s.n == 'boost' and x[6] > 15: x[6] *= .93
            if s.n == 'plate' and x[6] < 7: x[4] += 2
            if s.n == 'idle' and i % 25 < 2 and x[2] < .5: x[1] -= 60
            if s.n == 'coolant': x[17] -= 20
            if s.n == 'clutch' and x[6] > 22: x[1] *= 1.02
            if s.n == 'sensor': x[6] += .7
            if s.n == 'trim' and x[10]: x[10] += 8


def main(a):
    if not a: print(__doc__); return 2
    with Pool(6) as pool:
        if a[0] == '--build':
            r = reference(past(pool)); json.dump(r, open(REF, 'w'), indent=0, sort_keys=True); print('wrote', os.path.relpath(REF)); [print(f'  {p[1]:50} {len(r[p[0]]["cells"]):4} cells, {r[p[0]]["days"]:2} days, {r[p[0]]["lo"]:+.1f} to {r[p[0]]["hi"]:+.1f} {p[2]}') for p in PARTS]; return 0
        if a[0] == '--test':
            D = past(pool); n = bad = 0; seen = collections.Counter(); print('  each day against the other days:')
            for d in sorted(D, key=key):
                V = verdict(D[d], reference({k: v for k, v in D.items() if k != d})); w = [(p[0], round(f, 1)) for p, f, r, s in V if s == 'LOOK' and key(d) >= p[4]]; n += sum(f is not None and key(d) >= p[4] for p, f, r, s in V); bad += len(w); [seen.update([p[0]]) for p, f, r, s in V if f is not None]
                if w: print(f'    {d}: LOOK at ' + ', '.join(f'{k} {v:+}' for k, v in w))
            day = os.path.join(LOGS, '12-9 20.19e'); fs = sorted(glob.glob(os.path.join(day, 'log[0-9]*.csv'))); ref = json.load(open(REF)); base = {p[0]: s for p, f, r, s in verdict(D['12-9'], ref)}; hit = []
            for p in PARTS: V = {q[0]: (f, s) for q, f, r, s in verdict(merge(pool.map(rows, [(f, Fault(p[0])) for f in fs], 1)), ref)}; hit.append(V[p[0]][1] == 'LOOK'); print(f'    planted on 12-9, {p[0]}: {V[p[0]][0] or 0:+.1f} {p[2]} {V[p[0]][1]}' + (', also ' + ', '.join(k for k, v in V.items() if v[1] == 'LOOK' and k != p[0]) if sum(v[1] == 'LOOK' for v in V.values()) > 1 else ''))
            c = [n > 150 and bad / n < .08, all(hit), all(v != 'LOOK' for v in base.values())]
            print('C1', 'PASS' if c[0] else 'FAIL', f'false alarms: {bad} of {n} figures of past days'); print('C2', 'PASS' if c[1] else 'FAIL', f'{sum(hit)} of {len(hit)} planted faults found'); print('C3', 'PASS' if c[2] else 'FAIL', '12-9 as it is: no LOOK'); print('ALL PASS' if all(c) else 'FAIL', 3); return not all(c)
        fs = [f for x in a for f in (sorted(glob.glob(os.path.join(x, 'log[0-9]*.csv'))) or sorted(glob.glob(os.path.join(x, '*.csv'))) if os.path.isdir(x) else [x])]
        if not fs: print('no .csv found in', ' '.join(a)); return 2
        for f in fs:
            gone = [c for c in COL if c not in (next(csv.reader(open(f, errors='replace')), []))]
            if gone: print(f'{os.path.basename(f)}: column missing: {", ".join(gone)}' + ('' if gone == ['ECT'] else '; this file is not used'))
        V = verdict(merge(pool.map(rows, [(f, None) for f in fs], 1)), json.load(open(REF))); print(f'{len(fs)} log file(s)'); show(V); k = sum(s == 'LOOK' for *_, s in V); print(f'{sum(s == "ok" for *_, s in V)} ok, {k} to look at, {sum(s == "-" for *_, s in V)} without enough rows'); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]))
