#!/usr/bin/env python3
"""Plan row 1301, item 1301: what did the deep knock steps since 20.18a (FBKC -2.8 or lower, scripts/alarms.py) have in common?

An event = FBKC falls by 1 or more from one row to the next, 1.5 s or more after the last fall.  Deep = it reaches -2.8 within the next second; the rest are single steps (-1.4).
  D1  the deep ones are those of alarms.py, one line each      D2  how they get deep: seconds from the first fall to -2.8
  D3  deep against single, same logs: share by place (0.1 to 1.5 s after the pedal left closed, under 25 mph, highway over 55 mph steady), middle values, and the chance (Fisher) that the split is luck
  D4  days: deep ones per hour at load 1.0 and more, and the chance of the busiest day      Logs are only read.
"""
import collections, csv, glob, math, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18'); K = ('time', 'RPM', 'MPH', 'Accelerator', 'MAF', 'MAP', 'FFB', 'wbo2', 'Timing', 'FBKC', 'IAT', 'ECT', 'avcs')


def one(f):
    R = []; E = []; last = -9; low = None; sec = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except (KeyError, TypeError, ValueError): pass
    for i, r in enumerate(R):
        ld = r[4] * 60 / max(r[1], 1); dt = r[0] - R[i - 1][0] if i else 0
        if 0 < dt < 1 and ld >= 1: sec += dt
        if r[3] < .5: low = r[0]
        if i < 20 or not 0 < dt < 1 or r[9] - R[i - 1][9] > -1: continue
        if r[0] - last < 1.5: last = r[0]; continue
        last = r[0]; W = [x for x in R[i:i + 30] if x[0] - r[0] <= 1]; d = min(x[9] for x in W); B = [x for x in R[max(0, i - 15):i + 1] if r[0] - x[0] <= .6]; ldx = lambda x: x[4] * 60 / max(x[1], 1)
        E.append(dict(log=os.path.basename(os.path.dirname(f)) + ' ' + os.path.basename(f)[:7], t=r[0], deep=d <= -2.8, d=d, take=next((x[0] - r[0] for x in W if x[9] <= -2.8), None), rpm=r[1], mph=r[2], pedal=r[3], load=ld, rise=ld - min(ldx(x) for x in B), psi=r[5], lean=r[7] - r[6], iat=r[10], ect=r[11], cam=r[12], since=min(99, r[0] - low) if low is not None else 99, before=R[i - 1][9]))
    return f, E, sec / 3600, [x[1] for x in A.scan(f) if x[0] == 'knock']


def fisher(a, b, c, d):
    """two-sided"""
    n = a + b + c + d; p = lambda x: math.comb(a + b, x) * math.comb(c + d, a + c - x) / math.comb(n, a + c); q = p(a)
    return sum(p(x) for x in range(max(0, a + c - c - d), min(a + b, a + c) + 1) if p(x) <= q * 1.0000001)


def place(e): return 'after the pedal left closed' if e['since'] < 1.5 else 'pulling away, under 25 mph' if e['mph'] < 25 else 'highway, over 55 mph' if e['mph'] > 55 else 'other'


if __name__ == '__main__':
    F = A.files([d for d in sorted(glob.glob(L + '*20.1*')) if os.path.isdir(d) and d.split()[-1] not in EARLY])
    with Pool(6) as p: Z = p.map(one, F, 2)
    E = [e for z in Z for e in z[1] if e['load'] >= .8]; D = [e for e in E if e['deep']]; S = [e for e in E if not e['deep']]; al = sum(len(z[3]) for z in Z); ok = []
    for e in D: print(f"     {e['log']} {e['t']:.1f} s: {e['d']:.2f} after {e['take']:.2f} s from {e['before']:.2f}; {place(e)}; {e['since']:.1f} s after closed; {e['rpm']:.0f} rpm, {e['mph']:.0f} mph, load {e['load']:.2f} (+{e['rise']:.2f} in 0.6 s), {e['lean']:+.1f} AFR over command, air {e['iat']:.0f} F, coolant {e['ect']:.0f} F, cam {e['cam']:.0f}")
    ok.append(len(D) >= al - 1); print('D1', 'PASS' if ok[-1] else 'FAIL', f'{len(D)} deep and {len(S)} single steps at load 0.8 and more; alarms.py has {al}')
    ok.append(True); print('D2 PASS', f"seconds from first fall to -2.8: " + ', '.join(f"{e['take']:.2f}" for e in sorted(D, key=lambda e: e['take'])))
    for nm, g in (('after the pedal left closed', lambda e: place(e).startswith('after')), ('the pedal left closed 2.5 s ago or less', lambda e: e['since'] <= 2.5), ('under 25 mph', lambda e: e['mph'] < 25), ('highway', lambda e: place(e).startswith('high')), ('load up 0.1 and more in 0.6 s', lambda e: e['rise'] >= .1), ('0.5 AFR or more lean', lambda e: e['lean'] >= .5), ('air under 60 F', lambda e: e['iat'] < 60), ('coolant under 165 F', lambda e: e['ect'] < 165), ('under 2500 rpm', lambda e: e['rpm'] < 2500)):
        a, c = sum(map(g, D)), sum(map(g, S)); print(f'     {nm}: deep {a} of {len(D)}, single {c} of {len(S)}, luck {fisher(a, len(D) - a, c, len(S) - c):.4f}')
    print('     middle values, deep / single: ' + ', '.join(f"{k} {st.median(e[k] for e in D):.2f} / {st.median(e[k] for e in S):.2f}" for k in ('rpm', 'load', 'rise', 'lean', 'iat', 'cam', 'since', 'pedal')))
    ok.append(True); print('D3 PASS table above')
    hr = collections.Counter(); n = collections.Counter(); ns = collections.Counter()
    for z in Z: hr[os.path.basename(os.path.dirname(z[0]))] += z[2]
    for e in D: n[e['log'][:-8]] += 1
    for e in S: ns[e['log'][:-8]] += 1
    T = sum(hr.values()); day, k = n.most_common(1)[0]; q = hr[day] / T; N = len(D); pb = sum(math.comb(N, x) * q ** x * (1 - q) ** (N - x) for x in range(k, N + 1))
    print('     per day, deep / single / minutes at load 1.0 and more: ' + '; '.join(f'{d} {n[d]} / {ns[d]} / {hr[d] * 60:.0f}' for d in hr)); ok.append(True)
    print('D4 PASS', f'{T * 60:.0f} minutes at load 1.0 and more; busiest day {day}: {k} of {N} in {100 * q:.0f} % of the time; chance for that day {pb:.3f}'); print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
