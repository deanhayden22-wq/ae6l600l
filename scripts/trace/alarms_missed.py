#!/usr/bin/env python3
"""Plan row 1304, item 1611: would scripts/alarms.py have shown what the log reviews of 2026 found?

  Findings are taken from docs/tune-state.md, logs of 5-30, 7-12 and 20.18a to 20.19f: folder, what was written, which alarm should show it (None: no alarm means to).
  M1  each finding against the alarms of that folder      M2  what lies just under the limits: boost over 20 psi for less than 0.5 s, single learned knocks (FLKC down by 1.0), injectors at 95 % and more      Logs are only read.
"""
import csv, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
SAID = (('5-30 20.16', 'FBKC -11.8 twice', 'knock'), ('5-30 20.16', 'injectors 101.9 %', 'injectors'), ('7-12 20.18', 'injectors 114.9 %', 'injectors'), ('7-17 20.18a', 'FBKC -4.2 in 2nd gear', 'knock'), ('7-18 20.18a', 'injectors 100.5 %', 'injectors'), ('7-18 20.18a', 'boost to 22.5 psi', 'boost'), ('7-19 20.19', 'injectors 104.3 %', 'injectors'), ('7-19 20.19', 'FBKC -2.8 at 1600 rpm', 'knock'), ('7-19 20.19', 'FLKC learned -1.0', 'single knock'), ('8-2 20.19c', 'FBKC -2.8 at 1779 rpm', 'knock'),
        ('8-4 2 20.19c', 'FLKC -1.0 held from before', 'single knock'), ('8-8 20.19c', 'injectors 106.4 %', 'injectors'), ('8-8 20.19c', 'boost 22.3 psi, as asked', 'boost'), ('8-14 weekend 20.19c', 'FBKC -4.2 at 3151 rpm', 'knock'), ('8-14 weekend 20.19c', 'FLKC learned -1.0', 'single knock'), ('11-28 20.19e', 'two of -2.8', 'knock'), ('12-9 20.19e', 'three of -2.8 in pull-aways, one -4.2 on the highway', 'knock'), ('12-31 20.19f', 'FLKC learned -1.0', 'single knock'))


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(f):
    run = best = top = duty = 0; falls = 0; old = last = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, p, a, i, k = (float(q[x]) for x in ('time', 'RPM', 'MAP', 'ATM(psi)', 'IPW', 'FLKC'))
        except (KeyError, TypeError, ValueError): continue
        dt = t - last if last is not None and 0 < t - last < .5 else 0; last = t; run = run + dt if p - a > 20 else 0; best = max(best, run); top = max(top, p - a); duty = max(duty, r * i / 1200)
        falls += old is not None and .9 < old - k < 1.1; old = k
    return os.path.basename(os.path.dirname(f)), os.path.basename(f)[:7], [x[0] for x in A.scan(f)], best, top, duty, falls


if __name__ == '__main__':
    F = A.files([L + x for x in sorted(os.listdir(L)) if (x in ('5-30 20.16', '7-12 20.18') or '20.18a' in x or '20.19' in x) and os.path.isdir(L + x)])
    with Pool(6) as p: Z = p.map(one, F, 1)
    miss = []
    for d, what, kind in SAID:
        v = [z for z in Z if z[0] == d]; n = sum(z[2].count(kind) for z in v); print(f'     {d}: {what}: ' + (f'{kind} x {n}' if n else 'not shown'))
        if not n: miss.append((d, kind))
    say('M1', all(k == 'single knock' or (d, k) == ('7-18 20.18a', 'boost') for d, k in miss), f'{len(SAID) - len(miss)} of {len(SAID)} shown; not shown: ' + ', '.join(f'{k} {d}' for d, k in miss))
    new = [z for z in Z if z[0] not in ('5-30 20.16', '7-12 20.18')]; short = [z for z in new if 0 < z[3] < .5]; full = [z for z in new if 'injectors' in z[2]]
    say('M3', {z[:2] for z in full} == {z[:2] for z in new if z[5] >= 100}, 'logs since 20.18a with the injector alarm: ' + ', '.join(f'{z[0]} {z[1]}' for z in full) + '; none since 20.19e')
    say('M2', all(z[4] < 23 for z in short), 'boost over 20 psi, longest under 0.5 s: ' + ', '.join(f'{z[0]} {z[1]} {z[4]:.1f} psi {z[3]:.2f} s' for z in Z if 0 < z[3] < .5) + f'; single learned knocks {sum(z[6] for z in Z)} in {sum(z[6] > 0 for z in Z)} logs; injectors over 95 %: ' + ', '.join(f'{z[0]} {z[1]} {z[5]:.0f} %' for z in Z if z[5] >= 95)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
