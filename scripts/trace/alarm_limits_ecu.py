#!/usr/bin/env python3
"""Which limits of scripts/alarms.py does the ECU act on itself?  Plan row 1305.

  E1  the ECU's own limits beside the alarm limits, read from the ROM (20.19e and 20.19g, stock for comparison)
  E2  all car logs of 2026: the nearest the car came to each ECU limit, and seconds past it        Logs are only read.
"""
import csv, glob, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); sys.path[:0] = [S]
import defs, alarms as A
RO = {'stock': 'ae5l600l.bin', 'e': 'AE5L600L 20g rev 20.19e.bin', 'g': 'AE5L600L 20g rev 20.19g.bin'}; L = os.path.expanduser('~/personal/ae6l600l/logs/')
PSIA, WAIT, WARM, BAD = 36.48, .58, 213.8, -2.0


def flat(x): return [z for y in x for z in flat(y)] if hasattr(x, '__iter__') else [float(x)]


def rom():
    d = defs.load(); o = {}
    for n, f in RO.items():
        b = open(os.path.join(S, '..', 'rom', f), 'rb').read(); g = lambda k: flat(d.get(k).read(b))
        o[n] = dict(volt=max(g('Manifold Pressure Sensor Limits (CEL)')), wait=max(g('Manifold Pressure Sensor CEL Delays')), target=max(g('Target Boost_')), step=g('Feedback Correction Retard Value')[0], floor=g('Feedback Correction Retard Limit')[0],
                    cells=g('Boost Control Disable (Fine Correction)')[0], count=g('Boost Control Disable Delay (Fine Correction)')[0], iam=min(g('Boost Control Disable (IAM)')), fuel=g('Primary Open Loop Fuel Map Switch (IAM)')[0], start=g('Advance Multiplier (Initial)')[0])
    return o


def one(f):
    """[highest absolute pressure, longest stay over P0108, lowest IAM held .3 s, lowest FLKC, seconds FLKC under -2, hottest coolant, seconds over 214 F, lowest FBKC], rows"""
    o = [0, 0, 1, 0, 0, 0, 0, 0]; n = 0; on = last = None; low = None
    with open(f, errors='replace') as h:
        for q in csv.DictReader(h):
            try: t, p, ia, fl, fb, r = [float(q[k]) for k in ('time', 'MAP', 'IAM', 'FLKC', 'FBKC', 'RPM')]
            except (KeyError, TypeError, ValueError): continue
            if r < 400 or p > 45: continue
            dt = t - last if last is not None and 0 <= t - last < .5 else 0; last = t; n += 1
            on = (on if on is not None and dt else t) if p >= PSIA else None; low = (low if low is not None and dt else t) if ia < 1 else None
            o[0] = max(o[0], p); o[1] = max(o[1], t - on if on is not None else 0); o[3] = min(o[3], fl); o[4] += dt * (fl < BAD); o[7] = min(o[7], fb)
            if low is not None and t - low >= .3: o[2] = min(o[2], ia)
            try: e = float(q['ECT'])
            except (KeyError, TypeError, ValueError): continue
            o[5] = max(o[5], e); o[6] += dt * (e >= WARM)
    return f, o, n


if __name__ == '__main__':
    R = rom(); ok = R['g']['target'] + 14.4 < PSIA and R['e']['cells'] == BAD and R['e']['wait'] * .064 <= WAIT and R['g'] == {**R['e'], 'target': R['g']['target']}
    print('E1', 'PASS' if ok else 'FAIL'); [print('  ', n, {k: round(v, 3) for k, v in x.items()}) for n, x in R.items()]
    F = sorted((f for f in glob.glob(L + '*/log[0-9]*.csv') if '_stale' not in f), key=os.path.getsize, reverse=True)
    with Pool(6) as p: Z = [z for z in p.imap_unordered(one, F) if z[2]]
    I = lambda i, w: (lambda z: f'{z[1][i]:.2f} ({os.path.relpath(z[0], L)})')(w(Z, key=lambda z: z[1][i]))
    print('E2', len(Z), 'logs,', sum(z[2] for z in Z), 'rows'); k = ('highest absolute pressure psi', 'longest stay at or over 36.48 psi, s', 'lowest IAM held 0.3 s', 'lowest FLKC', 'longest FLKC under -2, s in a log', 'hottest coolant F', 'longest over 214 F, s', 'lowest FBKC')
    [print('  ', a, I(i, min if a.startswith('lowest') else max)) for i, a in enumerate(k)]; print('   logs with FLKC under -2:', sum(z[1][4] > 0 for z in Z)); sys.exit(not ok)
