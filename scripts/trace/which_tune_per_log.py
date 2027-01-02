#!/usr/bin/env python3
"""Plan row 723, item 923: which tune was in the car for each log?  Fingerprints from the log against the tables of every bin.

  air     logged MAF against "MAF Sensor Scaling"(MAF volts)
  pedal   logged torque request against the Sport pedal map (rpm x pedal)
  timing  logged timing against base + coolant + intake air + knock advance x IAM + FBKC + FLKC, load worked out from MAF, rpm and MAP (item 904)
Only rows where the inputs stand still are used.  A bin is "possible" when each fingerprint is as good as the best bin's, within a margin.  Logs are only read.
"""
import csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, desc_types as DT, emu_editor_limits as M
from second_read_injector_pulse import grid, interp
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'MAF', 'MAF(V)', 'MAP', 'Timing', 'FBKC', 'FLKC', 'IAM', 'IAT', 'Accelerator', 'RQTQ', 'MPH')
ROMS = dict(M.ROMS); BASE = os.path.join(os.path.dirname(os.path.dirname(H)), 'rom', '13 20g Base rev 25 e garn.hex')
if os.path.exists(BASE) and os.path.getsize(BASE) == 1 << 20: ROMS['garn base'] = open(BASE, 'rb').read()


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def flat(v): return [x for r in v for x in (r if isinstance(r, list) else [r])]


def tables():
    T = defs.load().tables; T = list(T.values()) if isinstance(T, dict) else list(T); maf = next(t for t in T if t.name == 'MAF Sensor Scaling'); ped = next(t for t in T if t.name.startswith('Requested Torque') and t.name.endswith('SI-DRIVE Sport')); out = {}
    for n, r in ROMS.items():
        one = lambda a: (lambda d: (d['axes']['x'], d['values']))(DT.read_table(r, a))
        out[n] = dict(maf=(maf.axes[0].read(r), flat(maf.read(r))), ped=(ped.axes[0].read(r), ped.axes[1].read(r), ped.read(r)), ect=one(0xADBD8), iat=one(0xADC14), g={k: grid(r, a) for k, a in (('base', 0xAE31C), ('act', 0xAE38C), ('ka', 0xAE680), ('comp', 0xAB004))})
    return out


def look(P, rpm, ped):
    a, b, V = P; (X, x), (Y, y) = ((a, ped), (b, rpm)) if a[-1] < 200 else ((a, rpm), (b, ped))      # the pedal axis ends at 100 or less
    if len(V) != len(Y) or len(V[0]) != len(X): X, x, Y, y = Y, y, X, x
    return interp(y, Y, [interp(x, X, r) for r in V])


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K] + [float(q.get('ECT') or 190)]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    if len(R) < 500: return None
    A, P, I = [], [], []
    for i in range(10, len(R) - 4):
        W = R[i - 3:i + 2]; x = R[i]
        sp = lambda k: max(y[k] for y in W) - min(y[k] for y in W)
        if W[-1][0] - W[0][0] > 1: continue
        if sp(3) < .012 and x[2] > 3: A.append((x[3], x[2]))
        if sp(1) < 40 and sp(10) < .01 and x[10] > 3 and x[12] > 10: P.append((x[1], x[10], x[11]))
        L = R[i - 10:i + 1]
        if x[13] > 170 and x[10] > 3 and x[12] > 25 and x[1] > 1500 and max(y[1] for y in L) - min(y[1] for y in L) < 40 and max(y[2] for y in L) - min(y[2] for y in L) < .04 * x[2] and min(y[10] for y in L) > 2: I.append(x)
    s = lambda q, n: q[::max(1, len(q) // n)]; A, P, I = s(A, 600), s(P, 400), s(I, 400); out = {}
    for n, t in tables().items():
        a = st.median(abs(interp(v, *t['maf']) / m - 1) * 100 for v, m in A) if len(A) > 40 else None
        p = st.median(abs(look(t['ped'], r, k) - q) for r, k, q in P) if len(P) > 40 else None; e = []
        for x in I:
            l = 60 * x[2] / x[1] * t['g']['comp'](x[4] / .01933677, x[1]); e.append(abs(t['g']['base'](l, x[1]) + interp((x[13] - 32) / 1.8, *t['ect']) + interp((x[9] - 32) / 1.8, *t['iat']) * t['g']['act'](x[1], l) + t['g']['ka'](l, x[1]) * x[8] + x[6] + x[7] - x[5]))
        out[n] = (a, p, st.mean(min(v, 5) for v in e) if len(e) > 40 else None)
    return f[len(LOGS):], out, (len(A), len(P), len(I))


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(LOGS + '**/*.csv', recursive=True)) if 'MAF(V)' in open(f, errors='replace').readline() and (os.path.basename(f).startswith('log') or re.match(r'(Older|April|5-|20)', f[len(LOGS):]))]
    with Pool(8) as p: Z = [z for z in p.map(log, F, 1) if z]
    fit = {}
    for f, o, n in Z:
        b = [min((v[k] for v in o.values() if v[k] is not None), default=None) for k in range(3)]; t = lambda v: '-' if v is None else f'{v:.2f}'
        good = fit[f] = [m for m, v in o.items() if all(b[k] is None or v[k] <= b[k] + (.15, .6, .15)[k] for k in range(3))]
        print(f'   {f:36} air {t(b[0])} % pedal {t(b[1])} timing {t(b[2])}: ' + (' '.join(m.replace(' tiny wrex', '') for m in good) or 'no bin fits all three; best by each: ' + ', '.join(f'{w} {min(o, key=lambda m: o[m][k])}' for k, w in enumerate(('air', 'pedal', 'timing')) if b[k] is not None)))
    full = {f for f, o, n in Z if n[1] > 40 and n[2] > 40}; rev = lambda f: (re.search(r'(20\.\d+[a-g]?)', f.split('/')[-2] if '/' in f else f) or [None, None])[1]
    named = [f for f in full if rev(f) and not f.startswith('_')]; has = lambda f, r: any(m.split()[0] == r for m in fit[f]); bad = [f for f in named if not has(f, rev(f))]
    say('L1', len(bad) <= 2, f'{len(named)} logs in a folder with a tune name and enough rows for all three: the named tune is possible in {len(named) - len(bad)}; not in {bad}')
    wr = [(f, r) for f in named for r in ('stock', '20.8', '20.12', '20.15', '20.17', '20.18') if r[:5] != rev(f)[:5] and has(f, r)]; say('C1', len(wr) < .1 * len(named), f'control: a tune from a clearly other group passes {len(wr)} times in {6 * len(named)} tries: {sorted(wr)[:8]}')
    old = [f for f in fit if f.startswith('Older')]; say('L2', all(has('Older/' + f, '20.8') and not has('Older/' + f, 'stock') and 'garn base' not in fit['Older/' + f] for f in ('3-30.csv', '4-1.csv')), 'the logs of 3-30 and 4-1 carry the three tables of 20.8, not those of stock or of the garn base file')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
