#!/usr/bin/env python3
"""Plan rows 1270 and 1271, item 1270: what warm idle will read with the airflow curve of 20.19g.

  Warm idle of 20.19e and 20.19f (means over 2 s, as item 1258).  Logged sensor volts through "MAF Sensor Scaling" of the tune that made the log (must give the logged airflow) and of the 20.19g on origin/main.
  X1  control: volts through the log's own curve give the logged airflow      X2  airflow in 20.19g, and the trim that would follow if the same fuel is needed      X3  do the limits of the air conditioning rule (4.35 and 4.75 g/s) hold      Logs are only read.
"""
import csv, glob, hashlib, os, statistics as st, subprocess, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def curve(rom):
    t = next(t for t in defs.load().tables if t.name == 'MAF Sensor Scaling'); g = t.read(rom); x = t.axes[0].read(rom) if hasattr(t.axes[0], 'read') else None; flat = lambda v: [z for y in v for z in (flat(y) if isinstance(y, (list, tuple)) else [y])]
    return flat(x), flat(g)


def at(c, v):
    x, y = c; i = max(1, next((i for i, a in enumerate(x) if a >= v), len(x) - 1)); return y[i - 1] + (y[i] - y[i - 1]) * (v - x[i - 1]) / (x[i] - x[i - 1])


def log(f):
    o = []; B = []; run = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: r, m, v, a, e, u = [float(q[x]) for x in ('RPM', 'MAF', 'MPH', 'Accelerator', 'ECT', 'MAF(V)')]
        except Exception: continue
        run = run + 1 if v < 1 and a < .3 and e > 175 and 770 <= r <= 840 else 0
        if run <= 75: B = []; continue
        B.append((m, u))
        if len(B) == 50: o.append((st.mean(x[0] for x in B), st.mean(x[1] for x in B))); B = []
    return os.path.basename(os.path.dirname(f)).split()[-1], o


if __name__ == '__main__':
    g = subprocess.run(['git', 'show', 'origin/main:rom/AE5L600L 20g rev 20.19g.bin'], capture_output=True, cwd=H).stdout; assert hashlib.sha256(g).hexdigest().startswith('2434179d4b43'); G = curve(g)
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.19[cef]/log[0-9]*.csv'))) if '_stale' not in f]
    with Pool(2) as p: Z = p.map(log, F, 2)
    D = {}
    for t, o in Z: D.setdefault(t, []).extend(o)
    for t, o in D.items():
        if t not in M.ROMS or len(o) < 10: continue
        C = curve(M.ROMS[t]); e = [at(C, u) - m for m, u in o]; lo = [(m, u) for m, u in o if m < 4.35]; hi = [(m, u) for m, u in o if m > 4.75]; say('X1', abs(st.median(e)) < .05, f'{t}: own curve less logged airflow {st.median(e):+.3f} g/s, {len(o) / 30:.0f} minutes')
        for n, w in (('off', lo), ('on', hi)):
            if len(w) > 10: k = [at(G, u) for m, u in w]; print(f'     X2 {t}, air conditioning {n}: {st.median(m for m, u in w):.2f} g/s ({st.median(u for m, u in w):.3f} V) reads {st.median(k):.2f} in 20.19g ({100 * (st.median(k) / st.median(at(C, u) for m, u in w) - 1):+.1f} %)')
        if hi: print(f'     X3 {t}: highest off {max(at(G, u) for m, u in lo):.2f}, lowest on {min(at(G, u) for m, u in hi):.2f} in 20.19g')
    C = curve(M.ROMS['20.19f']); print('     curve, 20.19f / 20.19g: ' + ', '.join(f'{v:.2f} V {at(C, v):.2f} / {at(G, v):.2f}' for v in (1.2, 1.3, 1.4, 1.5, 1.6, 1.8, 2.0))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
