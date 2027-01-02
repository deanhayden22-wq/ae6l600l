#!/usr/bin/env python3
"""Plan row 749, item 949: the 426 rows of item 908 whose logged boost target fits no neighbouring row.

  The pedal sensor is read in steps of 0.392 %.  A step that comes and goes between two log rows reaches the target but not the logged torque.
  P1  size of one pedal step in logged torque (rows one after another)      P2  the left-over rows with one pedal step more or less allowed, and two      P3  control: the same allowance on targets moved by 2 psi
  P4  what one pedal step is worth in boost target, by rpm, in stock and the tunes      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; os.chdir(os.path.join(H, '..', '..'))
import defs, boost_target_misses as K
OK = []; md = st.median; STEP = 100 / 255


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    r = K.M.ROMS['20.19e' if '20.19e' in f else '20.19c']; T = K.grid(r, 0xAA9F0); ia = K.one(r, 0xAA974); R = []; o = []; d = []; n = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K.KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(3, len(R) - 2):
        x = R[i]; W = R[i - 2:i + 2]
        if x[6] < 3 or x[1] < 1200 or x[5] <= 5: continue
        n += 1; fac = ia((x[4] - 32) / 1.8) * K.PSI; y = R[i + 1]
        if abs(abs(y[6] - x[6]) - STEP) < .02 and abs(y[2] - x[2]) > .5: d.append(abs(y[2] - x[2]))
        def miss(w, add=0.): c = [T(a[2] + s, b[1]) * fac - x[3] for a in W for b in W for s in (-w, 0, w)]; lo, hi = min(c), max(c); v = x[5] + add; return 0 if lo <= v <= hi else min(abs(v - lo), abs(v - hi))
        if miss(0) >= .3: o.append((f[len(K.LOGS):], x[0], miss(3.4), miss(6.8), miss(3.4, 2.), miss(3.4, -2.), x[1], x[2]))
    return o, d, n


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(K.LOGS + '*20.19[ce]*/log*.csv')), 1)
    L = [x for z in Z for x in z[0]]; d = [x for z in Z for x in z[1]]; n = len(L); q = lambda k: sum(x[k] < .3 for x in L)
    say('P1', 2 < md(d) < 5, f'one pedal step is {md(d):.1f} units of torque (middle of {len(d)} steps)'); say('P2', q(2) / n > .8, f'{n} left-over rows: {q(2)} fit with one pedal step more or less ({q(2) / n:.0%}), {q(3)} with two ({q(3) / n:.0%})')
    say('P3', q(4) / n < .3 and q(5) / n < .3, f'control, target moved by 2 psi: {q(4) / n:.0%} and {q(5) / n:.0%} would fit'); TB = {t.name: t for t in defs.load().tables}; rt = next(t for a, t in TB.items() if a.startswith('Requested Torque (Accelerator Pedal) SI-DRIVE Sport') and 'Sharp' not in a)
    print('   largest boost target change for one pedal step (0.39 %), psi, at 1500..5500 rpm; pedal where'); mx = {}
    for name in ('stock', '20.11', '20.18a', '20.19c', '20.19e', '20.19f', '20.19g'):
        r = K.M.ROMS[name]; T = K.grid(r, 0xAA9F0); V = rt.read(r); ax = [a.read(r) for a in rt.axes]; px, ry = (ax[0], ax[1]) if 'edal' in rt.axes[0].name or 'ccel' in rt.axes[0].name else (ax[1], ax[0]); sw = px is ax[1]
        def tq(p, n):
            i = max(0, min(len(px) - 2, sum(a <= p for a in px) - 1)); j = max(0, min(len(ry) - 2, sum(a <= n for a in ry) - 1)); a = min(1, max(0, (p - px[i]) / (px[i + 1] - px[i]))); b = min(1, max(0, (n - ry[j]) / (ry[j + 1] - ry[j]))); v = (lambda i, j: V[i][j]) if sw else (lambda i, j: V[j][i])
            return (1 - b) * ((1 - a) * v(i, j) + a * v(i + 1, j)) + b * ((1 - a) * v(i, j + 1) + a * v(i + 1, j + 1))
        row = []
        for n_ in range(1500, 6000, 500): c = [(abs(T(tq(k * STEP + STEP, n_), n_) - T(tq(k * STEP, n_), n_)) * K.PSI, k * STEP) for k in range(255) if T(tq(k * STEP + STEP, n_), n_) * K.PSI > 15.7]; row.append(max(c) if c else (0, 0))
        mx[name] = max(row)[0]; print(f'     {name:7}' + ' '.join(f'{a:.2f}@{b:.0f}' for a, b in row))
    say('P4', mx['20.19e'] > .3, 'largest: ' + ', '.join(f'{k} {v:.2f} psi' for k, v in mx.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
