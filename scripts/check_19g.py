#!/usr/bin/env python3
"""Hold the first logs of 20.19g against what was forecast for it: does each of its eight edits show in the log, and does the car answer as expected?  Plan row 780, item 980.

    python3 scripts/check_19g.py "logs/<folder>" ["logs/<another>" ...]        --test  runs it on the logs of 20.19f (must say "as before") and on the same logs with the edits written into the rows (must say "as forecast")

  The edits are those of the fourth and last file named 20.19g (docs/tune-state.md on main, "20.19f -> 20.19g", "Requested Torque" at 3600 rpm x 44 % = 316.5); cam, timing and airflow are the same in all four.  "before" = the numbers of 20.19e / 20.19f logs, measured by this script; "forecast" = item or page named.
  Every line ends with: as forecast / as before / between / too few.  A line "as before" in all of 1, 3 and 4 means: the file in the car is not 20.19g.  Lines 1 and 3 as forecast but 10 as before: one of the three older files of that name.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
md = st.median; ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); LOGS = [p for p in (os.path.join(ROOT, 'logs'), os.path.expanduser('~/personal/ae6l600l/logs')) if glob.glob(p + '/12-31*')]; COL = ('time', 'RPM', 'MPH', 'MAF', 'MAF(V)', 'AFC', 'AFL', 'wbo2', 'FFB', 'IPW', 'Accelerator', 'Throttle', 'Timing', 'FBKC', 'FLKC', 'avcs', 'MAP', 'ECT', 'IAT', 'AFR', 'RQTQ')
t, rpm, mph, maf, vlt, afc, afl, wb, ffb, ipw, ped, plate, tim, fb, fl, cam, mp, ect, iat, afr, rqt = range(len(COL))
CURVE = {2.827: (71.11, 69.40), 3.151: (106.72, 104.60), 3.260: (122.41, 120.20), 3.520: (163.45, 158.50)}
PED, RQ_OLD, RQ_NEW = (31.0, 37.0, 44.0, 52.0, 58.0, 64.3, 71.4), ((279.5, 291.0, 301.0, 305.5, 305.5, 308.0, 314.0), (287.8, 298.0, 308.0, 312.5, 315.0, 317.7, 325.0), (287.6, 297.0, 307.0, 311.5, 316.0, 319.0, 325.0), (287.0, 296.0, 306.5, 310.6, 315.0, 319.0, 325.0), (286.0, 295.0, 306.0, 309.8, 314.0, 319.0, 325.0), (275.3, 290.7, 304.6, 308.4, 313.5, 318.7, 325.0), (263.4, 287.0, 303.0, 306.7, 312.0, 318.0, 325.0), (248.4, 282.0, 301.1, 304.8, 310.5, 317.0, 325.0)), ((279.5, 291.0, 301.0, 305.5, 305.5, 308.0, 314.0), (287.8, 301.8, 313.0, 317.2, 318.8, 320.4, 325.0), (287.6, 302.9, 316.4, 319.2, 321.7, 323.4, 325.0), (287.0, 303.4, 316.5, 320.7, 323.5, 324.8, 325.7), (286.0, 302.5, 315.5, 319.3, 321.9, 323.9, 325.0), (275.3, 299.3, 314.6, 318.6, 321.0, 323.3, 325.0), (263.4, 291.6, 308.2, 311.9, 316.3, 319.8, 325.0), (248.4, 282.0, 301.1, 304.8, 310.5, 317.0, 325.0))      # requested torque by pedal, rows 2400 to 5200 rpm every 400, 20.19f and the fourth 20.19g
CAM = {(1900, 1.1): (14.0, 10.0), (1900, 1.2): (14.7, 10.75), (2200, 1.1): (14.0, 10.0), (2200, 1.2): (14.7, 10.75)}


def torque(M, n, p):
    i = min(int((n - 2400) // 400), 6); y = (n - 2400) / 400 - i; j = max(k for k in range(6) if PED[k] <= p); x = (p - PED[j]) / (PED[j + 1] - PED[j]); return (M[i][j] * (1 - x) + M[i][j + 1] * x) * (1 - y) + (M[i + 1][j] * (1 - x) + M[i + 1][j + 1] * x) * y


def near(v, x, w): return abs(v - x) <= w


def read(f, plant=False):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in COL])
        except Exception: pass
    if plant:
        cut = shut = -99
        for i, x in enumerate(R):
            l = x[maf] * 60 / max(x[rpm], 1)
            for v, (a, b) in CURVE.items():
                if near(x[vlt], v, .021): x[maf] *= b / a
            if 1700 <= x[rpm] < 2300 and 1.02 <= l < 1.28: x[cam] -= 4
            if 4200 <= x[rpm] < 5000 and 1.5 <= l < 1.9: x[tim] += 1.05
            if 40 <= x[ped] <= 72 and 2300 <= x[rpm] < 3300: x[plate] += 3
            if x[ped] > .5 and x[t] - shut < .8 and i + 38 < len(R): x[tim] += max(0, max(y[tim] for y in R[i + 1:i + 30]) - x[tim]) / 2
            if x[ped] < .5: shut = x[t]
            if 38 <= x[ped] < 66 and 2900 <= x[rpm] < 4700: x[rqt] += torque(RQ_NEW, x[rpm], x[ped]) - torque(RQ_OLD, x[rpm], x[ped])
            if x[ipw] == 0: cut = x[t]
            elif 0 < x[t] - cut < 1.2 and x[ffb] < 13.2: x[ffb] += .94; x[wb] += .9
    return R


def one(a):
    """One log: lists of raw readings for every line of the report."""
    f, plant = a; R = read(f, plant); o = {k: [] for k in ('curve', 'mix', 'cam', 'zone', 'press', 'plate', 'after', 'hot', 'shift', 'rq', 'mid', 'edit')}; o['zone'] = []; cut = None; shut = -99
    for i in range(20, len(R) - 45):
        x = R[i]; l = x[maf] * 60 / max(x[rpm], 1); w = R[i - 12:i + 1]
        if x[ped] < .5: shut = x[t]
        calm = max(y[maf] for y in w) < 1.08 * min(y[maf] for y in w)
        for v in CURVE:
            if near(x[vlt], v, .015): o['curve'].append((v, round(x[vlt], 2), x[maf], '19f' in f))
        if calm and not x[afc] and x[ffb] < 14.5 and 2.8 <= x[vlt] < 3.55 and 9.5 < R[i + 4][wb] < 17: o['mix'].append((x[vlt] >= 3.05, R[i + 4][wb] / x[ffb]))
        for (r, d), _ in CAM.items():
            if near(x[rpm], r, 120) and near(l, d, .05) and max(y[cam] for y in w) - min(y[cam] for y in w) < 2.5: o['cam'].append(((r, d), x[cam]))
        if 3900 <= x[rpm] < 5300 and 1.4 <= l < 2.1: o['zone'].append((x[tim] - x[fb] - x[fl], x[rpm], l, x[iat], x[fb] - R[i - 1][fb] < -.9 or x[fl] - R[i - 1][fl] < -.9))
        if R[i - 1][ped] < .5 <= x[ped] and x[rpm] > 1800 and x[mph] > 8 and max(y[ped] for y in R[i:i + 15]) > 30 and min(y[ped] for y in R[i + 2:i + 30]) > 12: z = [y[tim] for y in R[i:i + 38]]; k = z.index(min(z[:20])); o['press'].append((max(z[k:]) - z[k] if k else 0, sum(R[j][fb] - R[j - 1][fb] < -.9 for j in range(i, i + 25))))
        if 42 <= x[ped] < 72 and 2400 <= x[rpm] < 3300 and max(y[ped] for y in w) - min(y[ped] for y in w) < 5: o['plate'].append(((int(x[ped] // 6), int(x[rpm] // 300)), x[plate]))
        if 38 <= x[ped] < 66 and 2900 <= x[rpm] < 4700 and max(y[ped] for y in w) - min(y[ped] for y in w) < 3: a, b = torque(RQ_OLD, x[rpm], x[ped]), torque(RQ_NEW, x[rpm], x[ped]); o['rq'].append((x[rqt] - a, b - a))
        if 37 <= x[ped] < 66 and 2600 <= x[rpm] < 5000 and x[mph] > 8: o['edit'].append(x[fb] - R[i - 1][fb] < -.9)
        if 3000 <= x[rpm] < 3800 and 2 <= l < 3.3: o['mid'].append(x[fb] - R[i - 1][fb] < -.9 or x[fl] - R[i - 1][fl] < -.9)
        if x[ipw] == 0: cut = x[t] if cut is None else cut
        elif cut is not None:
            if x[t] - cut > .3 and x[ect] > 165 and x[mph] > 8: o['after'].append((min(y[ffb] for y in R[i:i + 12]), md(y[wb] for y in R[i + 12:i + 18])))
            cut = None
        if x[mph] < 1 and x[ect] > 170: o['hot'].append(x[ect])
        if 0 < x[t] - shut < 1.5 and 1800 <= x[rpm] < 3200 and .85 <= l < 1.35: o['shift'].append(x[fb] - R[i - 1][fb] < -.9)
    return o


def gather(fs, plant=False):
    with Pool(min(6, max(1, len(fs)))) as p: Z = p.map(one, [(f, plant) for f in fs], 1)
    return {k: [x for z in Z for x in z[k]] for k in Z[0]}


def call(v, a, b): q = (v - a) / (b - a); return 'AS FORECAST' if q > .65 else 'as before' if q < .35 else 'between'


def report(D, B, out=print):
    r = {}
    def line(n, name, ok, text, verdict): r[n] = verdict if ok else 'too few'; out(f'{n}  {name}: {text if ok else "too few rows"}  ->  {r[n]}')
    q = []
    for v, (a, b) in CURVE.items():
        for u in {u for vv, u, m, g in D['curve'] if vv == v}: n, o = ([m for vv, uu, m, g in z['curve'] if vv == v and uu == u and (z is not B or g)] for z in (D, B)); q += [(st.fmean(n) / st.fmean(o) - 1, b / a - 1, min(len(n), len(o)), v)] if min(len(n), len(o)) >= 8 else []
    k = sum(w for *_, w, v in q); x = sum(x * w for x, y, w, v in q) / max(k, 1); y = sum(y * w for x, y, w, v in q) / max(k, 1); line(1, 'airflow curve, is it 20.19g', k > 40, f'airflow at the same sensor voltage {100 * x:+.1f} % against 20.19f ({k} rows), forecast {100 * y:+.1f} %', call(x, 0, y) if k else '')
    for n, hi, name, lo, up in ((2, True, 'mixture at 3.05 to 3.55 V', -4.5, .7), (2.5, False, 'mixture at 2.8 to 3.05 V', -4.5, .7)): v = [x for h, x in D['mix'] if h == hi]; m = 100 * (md(v) - 1) if v else 0; line(n, name, len(v) > 60, f'wideband {m:+.1f} % against FFB ({len(v)} rows); forecast 0.8 to 3.9 % rich (items 623, 975)', 'AS FORECAST' if lo < m < up else 'LEANER than forecast, the curve went too far' if m >= up else 'richer than forecast')
    c = [(md(x for k, x in D['cam'] if k == c), *CAM[c]) for c in CAM if sum(k == c for k, x in D['cam']) >= 15]; line(3, 'cam at 1600 to 2200 rpm, load 1.1 to 1.2', len(c) > 1, 'logged ' + ', '.join(f'{x:.1f} (was {a:.1f}, now {b:.1f})' for x, a, b in c), call(st.fmean((x - a) / (b - a) for x, a, b in c), 0, 1) if c else '')
    def zone(d): k = [x for x in d['zone'] if 4200 <= x[1] < 5000 and 1.5 <= x[2] < 1.9 and x[3] < 100]; return [x[0] for x in k]
    a, b = zone(B), zone(D); line(4, 'timing at 4200 to 5000 rpm, load 1.5 to 1.9', len(b) > 150, f'{md(b) if b else 0:.1f} degrees, {md(a):.1f} before, forecast +1', call(md(b), md(a), md(a) + 1) if b else ''); s = sum(x[4] for x in D['zone']); out(f'     knock steps in the whole added zone: {s} in {len(D["zone"]) * .04 / 60:.1f} minutes; 2.5 minutes without two FLKC steps = good (item 643)')
    p = [x for x, k in D['press']]; q = [x for x, k in B['press']]; line(5, 'timing pull after a press that is held', len(p) > 19, f'{md(p) if p else 0:.1f} degrees ({len(p)} presses), {md(q):.1f} before, forecast about half; knock within 1 s of it: {sum(k for x, k in D["press"])} (before {sum(k for x, k in B["press"])} in {len(q)})', call(md(p), md(q), md(q) / 2) if p else '')
    R = {k: md(x for kk, x in B['plate'] if kk == k) for k in {k for k, x in B['plate']} if sum(kk == k for kk, x in B['plate']) >= 15}; d = [x - R[k] for k, x in D['plate'] if k in R]; line(6, 'throttle plate at 42 to 72 % pedal, 2400 to 3300 rpm', len(d) > 40, f'{md(d) if d else 0:+.1f} points against before ({len(d)} rows), forecast +2 to +6', call(md(d), 0, 3) if d else '')
    a, b = ([x for x, w in z['after']] for z in (B, D)); w = [w for x, w in D['after'] if 10 < w < 19]; line(7, 'fuel after a fuel cut', len(b) > 7, f'richest FFB in the first 0.5 s {md(b) if b else 0:.2f}, {md(a):.2f} before, forecast 13.6; wideband after 0.5 s {md(w) if w else 0:.1f} (forecast 14.2 to 14.7), over 15.5: {sum(x > 15.5 for x in w)} of {len(w)}', call(md(b), md(a), 13.62) if b else '')
    h = D['hot']; line(8, 'radiator fans, standing warm', len(h) > 3000, f'coolant {md(h) if h else 0:.0f} F in the middle, {100 * sum(x >= 203 for x in h) / max(len(h), 1):.0f} % of the time at 203 or more (8 % before), highest {max(h or [0]):.0f}; forecast: hardly ever over 202', ('AS FORECAST' if sum(x >= 203 for x in h) < .01 * len(h) else 'as before') if h else '')
    q = D['rq']; line(10, 'torque request at 38 to 66 % pedal, 2900 to 4700 rpm, is it the FOURTH file', len(q) > 40, f'logged RQTQ {md(u for u, v in q) if q else 0:+.1f} against the map of 20.19f ({len(q)} rows), forecast {md(v for u, v in q) if q else 0:+.1f}', call(sum(u for u, v in q), 0, sum(v for u, v in q)) if q else '')
    out(f'     knock steps at 3000 to 3800 rpm, load 2.0 to 3.3: {sum(D["mid"])} in {len(D["mid"]) * .04:.0f} s; 20.19c to f 4 in 43 s. If it knocks there, put the 31 pedal cells back first (docs/tune-state.md)')
    e = D['edit']; out(f'     knock steps at 37 to 66 % pedal, 2600 to 5000 rpm, where the new pedal acts: {sum(e)} in {len(e) * .04:.0f} s, {3600 * sum(e) / max(len(e) * .04, 1):.0f} an hour; 20.18a to 20.19f 148 an hour (item 987)')
    out(f'9  knock after gear changes in the cam cells of item 968: {sum(D["shift"])} in {len(D["shift"])} rows; 20.18a to 20.19c 0.5, 20.19e and f 1.8, 20.18 15 per 1000 rows'); return r


def main(a):
    ref = [f for d in ('12-31 20.19f', '12-9 20.19e', '11-28 20.19e', '11-24 20.19e') for L in LOGS[:1] for f in sorted(glob.glob(f'{L}/{d}/log[0-9]*.csv'))]
    if not ref: print('no logs of 20.19e and 20.19f on this machine: nothing to compare with'); return 1
    B = gather(ref)
    if a == ['--test']:
        mute = lambda *a: None; f = [f for f in ref if '19f' in f]; print('A. the real logs of 20.19f'); x = report(gather(f), B); x6 = report(B, B, mute)
        print('B. the same rows with the edits written in'); y = report(gather(f, True), B); y6 = report(gather(ref, True), B, mute); print('C. all reference logs, lines 3 to 7 and 10: real', [x6[n] for n in (3, 4, 5, 6, 7, 10)], 'with the edits', [y6[n] for n in (3, 4, 5, 6, 7, 10)])
        bad = [n for n in (1, 3, 4, 5, 6, 7, 10) if x[n] not in ('as before', 'too few') or y[n] not in ('AS FORECAST', 'too few')] + [n for n in (3, 4, 5, 6, 7, 10) if (x6[n], y6[n]) != ('as before', 'AS FORECAST')]; print('ALL PASS 2' if not bad else f'FAIL in lines {bad}'); return bool(bad)
    fs = [f for p in a for q in (p, *(os.path.join(os.path.dirname(L), p) for L in LOGS)) for f in (sorted(glob.glob(q + '/log[0-9]*.csv')) if os.path.isdir(q) else [q] if os.path.isfile(q) else [])]; fs = sorted({os.path.realpath(f) for f in fs})
    if not fs: print('no log found in', a); return 1
    print(f'{len(fs)} logs against {len(ref)} logs of 20.19e and 20.19f'); r = report(gather(fs), B); print('lines too thin to judge:', [n for n, v in r.items() if v == 'too few'] or 'none'); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else print(__doc__))
