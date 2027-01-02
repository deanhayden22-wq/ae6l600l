#!/usr/bin/env python3
"""Plan row 758, item 958: how much air does the throttle plate pass at the same opening, over the year?

  Warm, pedal closed or open, manifold under half of outside pressure: then the air depends on the opening only (sonic flow), not on the engine.
  air = airflow (sensor voltage through one curve, so edits do not count) brought to 14.5 psi outside and 70 F.  Plate still within 0.5, pressure within 0.4 psi for 0.8 s.
  P1  air by plate opening and period      P2  each day against the average of May to August      P3  is the change the same in air (a clean or open path) or the same in angle (sensor zero)?      P4  slow growth inside each period (dirt)?
  P5  warm idle: plate, airflow, pressure      P6  control: a planted zero shift of 2 points is told apart      Logs are only read.
"""
import bisect, collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import defs, emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; key = lambda d: int(d.split('-')[0]) + int(d.split('-')[1]) / 31; STEP = 100 / 255


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    t = next(t for t in defs.load().tables if t.name == 'MAF Sensor Scaling'); G = t.read(M.ROMS['20.19e']); U = t.axes[0].read(M.ROMS['20.19e']); R = []; o = []; I = []; d = f[len(L):].split('/')[0].split()[0]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'Accelerator', 'Throttle', 'MAF(V)', 'MAP', 'IAT', 'ATM(psi)')] + [float(q.get('ECT') or 'nan')])
        except Exception: pass
    for i in range(50, len(R) - 5, 8):
        w = R[i - 20:i + 1]; x = R[i]
        if not (x[9] >= 170 or (x[9] != x[9] and x[0] - R[0][0] > 600)) or x[6] > .5 * x[8] or x[1] < 600: continue
        if any(max(y[k] for y in w) - min(y[k] for y in w) > e for k, e in ((4, .5), (6, .4), (5, .06))): continue
        v = st.fmean(y[5] for y in w); k = max(0, min(len(U) - 2, bisect.bisect(U, v) - 1)); g = G[k] + (v - U[k]) / (U[k + 1] - U[k]) * (G[k + 1] - G[k]); o.append((d, x[4], g / x[8] * ((x[7] + 459.7) / 530) ** .5 * 14.5))
        if x[2] < .5 and x[3] == 0 and 770 < x[1] < 840: I.append((d, x[4], g, x[6]))
    return o, I


def curve(A):
    C = collections.defaultdict(list); [C[round(a[1] / STEP)].append(a[2]) for a in A]; return {k: md(v) for k, v in C.items() if len(v) >= 25}


def gaps(old, new):
    """air gap at equal plate; plate gap at equal air"""
    a = {k: new[k] - old[k] for k in new if k in old}; p = {}; s = sorted(old)
    for k, v in new.items():
        for i, j in zip(s, s[1:]):
            if old[i] <= v <= old[j] and old[j] > old[i]: p[k] = (i + (v - old[i]) / (old[j] - old[i]) - k) * STEP; break
    return a, p


if __name__ == '__main__':
    with Pool(6) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.*/log[0-9]*.csv')) if '_stale' not in f], 1)
    A = [x for z in Z for x in z[0]]; I = [x for z in Z for x in z[1]]; old = curve([a for a in A if key(a[0]) < 9]); new = curve([a for a in A if key(a[0]) > 11]); g, h = gaps(old, new)
    print('   plate %: air May to August, November and December, g/s; gap in air; gap in plate for the same air')
    for k in sorted(g): print(f'     {k * STEP:5.1f}  {old[k]:5.1f}  {new[k]:5.1f}  {g[k]:+.1f}' + (f'  {h[k]:+.1f}' if k in h else ''))
    say('P1', min(g.values()) > .5, f'{len(A)} points: at every opening more air since November, {min(g.values()):+.1f} to {max(g.values()):+.1f} g/s, middle {md(g.values()):+.1f}'); D = {}
    for d in sorted({a[0] for a in A}, key=key):
        v = [a[2] - old[round(a[1] / STEP)] for a in A if a[0] == d and round(a[1] / STEP) in old]
        if len(v) > 100: D[d] = md(v)
    print('   day: air against the average of May to August, g/s: ' + ', '.join(f'{d} {v:+.1f}' for d, v in D.items())); a = [v for d, v in D.items() if key(d) < 9]; b = [v for d, v in D.items() if key(d) > 11]; say('P2', min(b) > max(a) + .3, f'all days to 8-22 from {min(a):+.1f} to {max(a):+.1f}, all from 11-20 on from {min(b):+.1f} to {max(b):+.1f}: one step between the two dates')
    def spread(x): lo = md(v for k, v in x.items() if k * STEP < 9); hi = md(v for k, v in x.items() if k * STEP >= 12); return lo, hi, hi / lo
    ga, hp = spread(g), spread({k: -v if md(h.values()) < 0 else v for k, v in h.items()}); say('P3', .7 < ga[2] < 1.6 and hp[2] < .75, f'gap under 9 % plate and over 12 %: in air {ga[0]:.1f} and {ga[1]:.1f} g/s (the same), in plate {hp[0]:.1f} and {hp[1]:.1f} points (not the same)')
    def slope(v): X = [(key(d), y) for d, y in v]; mx = st.fmean(x for x, _ in X); my = st.fmean(y for _, y in X); return sum((x - mx) * (y - my) for x, y in X) / sum((x - mx) ** 2 for x, _ in X)
    s1 = slope([x for x in D.items() if key(x[0]) < 9]); s2 = slope([x for x in D.items() if key(x[0]) > 11]); say('P4', abs(s1) < .15, f'change a month: May to August {s1:+.2f} g/s, November and December {s2:+.2f}: no sign of dirt building up')
    q = [[x for x in I if f(key(x[0]))] for f in (lambda k: k < 9, lambda k: k > 11)]; say('P5', md(x[1] for x in q[1]) < md(x[1] for x in q[0]) - 1, 'warm idle at 770 to 840 rpm, plate, airflow, pressure: to August ' + ' and since November '.join(f'{md(x[1] for x in v):.1f} %, {md(x[2] for x in v):.1f} g/s, {md(x[3] for x in v):.1f} psi ({len(v)})' for v in q))
    fake = {k - round(2 / STEP): v for k, v in old.items()}; gg, hh = gaps(old, fake); w = spread(gg); y = spread(hh); say('P6', .9 < y[2] < 1.1 and w[2] > 1.15, f'control, sensor zero moved by 2 points: gap in plate {y[0]:.1f} and {y[1]:.1f} (the same), in air {w[0]:.1f} and {w[1]:.1f} (not the same)'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
