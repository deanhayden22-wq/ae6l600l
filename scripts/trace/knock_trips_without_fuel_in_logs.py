#!/usr/bin/env python3
"""Item 609: does the knock flag come up where no cylinder can knock, and how often next to the learned -1.0 (FLKC) at 3100-3450 rpm in light boost?
Usage: knock_trips_without_fuel_in_logs.py <log.csv or folder> ...   Not a check: it needs the raw logs.  About a minute for 3.4 million rows.

  CUT     injector 1 at 0 for 1.5 s before and 0.12 s after the row, wideband 19 or leaner, rpm over 1200: all four injectors are off
          (the first stops 50 to 150 counts of 8 ms before the last, item 520, so a short time at 0 on injector 1 alone is not enough)
  VACUUM  warm, pedal on, 3100-3450 rpm steady, more than 3 psi of vacuum: real knock is unlikely, not impossible
  SPOT    3100-3450 rpm, ECU load 1.3 to 1.6; expected = VACUUM share of flagged rows x firings in the spot
  STEP    logged FLKC from 0 to -1.0 in one row, anywhere the ECU can learn (1600-6300 rpm, load 1.3-3.45)
"""
import glob, math, os, sys
from multiprocessing import Pool
import numpy as np, pandas as pd
C = ['time', 'RPM', 'load', 'load_ecu', 'MPH', 'Accelerator', 'mrp', 'ECT', 'IPW', 'KNOCK_FLAG', 'wbo2', 'FLKC', 'FBKC', 'Timing', 'src']


def job(f):
    d = pd.read_csv(f, usecols=lambda x: x in C, low_memory=False)
    for k in C[:-1]: d[k] = pd.to_numeric(d[k], errors='coerce') if k in d else np.nan
    if 'src' not in d: d['src'] = 'x'
    g = d.groupby('src', sort=False); dt = g.time.diff().clip(0, .2).fillna(0); L = d.load_ecu.fillna(d.load)
    off = d.IPW <= .01
    cut = off.rolling(39).min().fillna(0).astype(bool) & off[::-1].rolling(4).min()[::-1].fillna(0).astype(bool) & (d.wbo2 >= 19) & (d.RPM > 1200)
    calm = (d.RPM - g.RPM.shift(25)).abs().lt(60) & (d.RPM - g.RPM.shift(-12)).abs().lt(60); rp = d.RPM.between(3100, 3450)
    vac = calm & rp & (d.Accelerator > 3) & (d.ECT > 160) & (d.mrp < -3)
    spot = rp & L.between(1.3, 1.6); k = d.KNOCK_FLAG == 1
    step = (g.FLKC.shift() == 0) & (d.FLKC == -1) & d.RPM.between(1600, 6300) & L.between(1.3, 3.45)
    s = d[step].assign(L=L[step]); fire = float((dt * d.RPM / 30)[spot].sum())
    return f, [int((cut & k).sum()), int(cut.sum()), dt[cut].sum() / 60, int((vac & k).sum()), int(vac.sum()), dt[vac].sum() / 60, fire, dt[spot].sum() / 60, int((step & spot).sum())], s, float(d.wbo2.max())


if __name__ == '__main__':
    F = [f for a in sys.argv[1:] for f in (sorted(glob.glob(os.path.join(a, '**', '*.csv'), recursive=True)) if os.path.isdir(a) else [a])]
    if not F: sys.exit(__doc__)
    T = {'all': np.zeros(9), '20.19e and 20.19f': np.zeros(9)}
    with Pool(min(4, os.cpu_count() or 1)) as p:
        for f, o, s, w in p.imap(job, F):
            T['all'] += o
            if '20.19e' in f or '20.19f' in f: T['20.19e and 20.19f'] += o
            print(f'{os.path.join(*f.split(os.sep)[-2:]):46} cut {o[0]:2d} flagged of {o[1]:6d} ({o[2]:4.1f} min, wbo2 max {w:.1f}) | vacuum {o[3]:2d} of {o[4]:6d} | spot {o[7]:4.1f} min')
            for _, r in s.iterrows(): print(f'      STEP t {r.time:10.2f}  {r.RPM:4.0f} rpm  load {r.L:.2f}  {r.MPH:3.0f} mph  {r.mrp:5.1f} psi  timing {r.Timing}  FBKC {r.FBKC}  flag {r.KNOCK_FLAG:.0f}')
    for n, t in T.items():
        v = t[3] / max(t[4], 1); e = v * t[6]; n_ = int(t[8]); pr = 1 - sum(math.exp(-e) * e ** i / math.factorial(i) for i in range(n_))
        print(f'{n}: CUT {t[0]:.0f} flagged of {t[1]:.0f} rows in {t[2]:.1f} min | VACUUM {t[3]:.0f} of {t[4]:.0f} rows in {t[5]:.1f} min | SPOT {t[7]:.1f} min, {t[6]:.0f} firings, expected {e:.1f} trips, STEPs seen {n_} (chance of that many or more {pr:.2f})')
