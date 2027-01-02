#!/usr/bin/env python3
"""Plan row 1260, item 1260: does the replay fit ordinary warm drives better with the throttle-closed byte 0xFFFF6254 held at 1 while the pedal is up (item 1252)?

  Two pieces of 120 s each from five warm drives of 20.19c, 20.19e and 20.19f, the 120 s with the most changes between pedal up and down in the first and in the second half of the log, through the program of their own tune, as before and with the byte held.
  F1  timing error with the pedal up, both ways, by speed (under and over 14 km/h)      F2  control: with the pedal down nothing may get worse      F3  commanded mixture with the pedal up, fuel not cut, both ways      Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []; LOGS = (('8-8 20.19c', 'log0002'), ('11-20 20.19c', 'log0001'), ('12-9 20.19e', 'log0008'), ('12-9 20.19e', 'log0001'), ('12-31 20.19f', 'log0002'))
K = ('time', 'RPM', 'MAF', 'Accelerator', 'Throttle', 'Timing', 'ECT', 'IAT', 'MPH', 'FFB', 'ATM(psi)', 'MAP', 'AFC', 'AFL', 'FBKC', 'FLKC', 'RQTQ', 'Trgt_Boost', 'wgdc', 'IPW')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def pieces(d, n):
    R = []
    for q in csv.DictReader(open(glob.glob(os.path.expanduser(f'~/personal/ae6l600l/logs/{d}/{n}*.csv'))[0], errors='replace')):
        try: r = {k: float(q[k]) for k in K}
        except Exception: continue
        r['mrp'] = r['MAP'] - r['ATM(psi)']; r['load'] = r['MAF'] * 60 / max(r['RPM'], 1)
        if r['ECT'] > 167 and r['RPM'] > 500: R.append(r)
    E = [0]
    for a, b in zip(R, R[1:]): E.append(E[-1] + ((a['Accelerator'] < .3) != (b['Accelerator'] < .3)))
    for lo, hi in ((0, len(R) // 2), (len(R) // 2, len(R))): i = max(range(lo, max(lo + 1, hi - 3001), 50), key=lambda i: E[min(i + 3000, len(R) - 1)] - E[i]); yield R[i:i + 3000]


def run(k):
    import log_replay as P
    (d, n), j, hold = k; rows = list(pieces(d, n))[j]; R = P.Replay(d.split()[-1], rows[0], trims=True); last = rows[0]['time']; o = []
    for r in rows:
        dt = r['time'] - last; last = r['time']; slow = r['MPH'] < 2; R.e.set({0x65C0: int(slow), 0x65D0: int(slow)}); up = r['Accelerator'] < .3
        if hold and up: R.e.set({0x6254: 1})
        elif hold: R.e.free(0x6254)
        q = R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); o.append((up, r['MPH'] * 1.609 < 14, abs(r['Timing'] - r['FBKC'] - r['FLKC'] - q['Timing']), abs(r['FFB'] - q['FFB']) if r['IPW'] > .1 else None))
    return k, o[50:]


if __name__ == '__main__':
    with Pool(4) as p: D = dict(p.imap_unordered(run, [(l, j, h) for l in LOGS for j in (0, 1) for h in (0, 1)], 1))
    sel = lambda h, c, i: [x[i] for (l, j, hh), o in D.items() if hh == h for x in o if c(x) and x[i] is not None]
    for l in LOGS: print(f'     {l[0]} {l[1]}: pedal up, timing error ' + ', '.join(f'{st.mean(x[2] for j in (0, 1) for x in D[l, j, h] if x[0]):.2f} {"held" if h else "as before"}' for h in (0, 1)))
    a = {(h, s): sel(h, lambda x, s=s: x[0] and x[1] == s, 2) for h in (0, 1) for s in (0, 1)}; m = lambda v: st.mean(v) if v else float('nan'); say('F1', m(a[1, 1]) < m(a[0, 1]) and m(a[1, 0]) < m(a[0, 0]) + .05, f'pedal up under 14 km/h ({len(a[0, 1]) * .04:.0f} s): {m(a[0, 1]):.2f} to {m(a[1, 1]):.2f} degrees; over ({len(a[0, 0]) * .04:.0f} s): {m(a[0, 0]):.2f} to {m(a[1, 0]):.2f}')
    d = [m(sel(h, lambda x: not x[0], 2)) for h in (0, 1)]; say('F2', d[1] < d[0] + .05, f'pedal down: {d[0]:.2f} to {d[1]:.2f} degrees'); f = [m(sel(h, lambda x: x[0], 3)) for h in (0, 1)]; say('F3', f[1] < f[0] + .05, f'mixture asked, pedal up: {f[0]:.2f} to {f[1]:.2f} AFR'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
