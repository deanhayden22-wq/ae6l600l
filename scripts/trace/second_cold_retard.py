#!/usr/bin/env python3
"""Plan row 738, item 938: is it the air conditioning that hides the second cold retard [8000] (0x0415B8)?

  expected = table 0x0AE450(running coolant, load) x 0x0AE488(plate) x 0x0ADDE0(rpm), pedal down for 0.3 s, over 4 km/h, inside the time limit of item 926 and the air limit less the head start of table 0x0AD054.   missing = full timing sum of item 904 less logged timing
  added air = what the plate holds over pedal table + air floor (method of item 910), in the same rows; the compressor adds 1.1 to 1.3
  T1  the ROM routine: compressor byte [5BE3] 0 and 1, pedal, speed      L1  all starts: missing timing against expected      L2  starts with the term and without it, by added air      L3  the rows with a small expected value: does the plate and rpm factor hold?
  L5  grams of air at which it ends, against the limit with and without the head start      L4  inside one start: rows with and without the term, added air of each
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as DT
from emu_requested_torque import b2f, f2b
from emu_torque_self_tests import A as AD, C as IMG, call, mk
from odd_cold_starts import M, TQ, TS, grid, one
from second_read_plate_target import interp, solve
HS = one(M.ROMS['20.19e'], 0xAD054); LIM = lambda c: (TQ(c) - HS(c)) * .032                                                     # the air sum starts at table 0x0AD054(start coolant), written by 0x034EC8
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'Timing', 'MAF', 'MAP', 'FBKC', 'FLKC', 'IAM', 'IAT', 'Throttle', 'RQTQ', 'ATM(psi)')


def more(f): return log(f, True)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f, late=False):
    n = f.split('/')[-2]; r = M.ROMS['20.18' if '20.18' in n else '20.19c' if '20.19c' in n else '20.19f' if '20.19f' in n else '20.19e' if '20.19e' in n else '20.19']
    B, KA, AC, CO, T2, TT, F, GG = (grid(r, a) for a in (0xAE31C, 0xAE680, 0xAE38C, 0xAB004, 0xAE450, 0xAF248, 0xAF090, 0xAF398)); EC, IA, RF, base, fac = (one(r, a) for a in (0xADBD8, 0xADC14, 0xADDE0, 0xAF144, 0xAF194))
    d = DT.read_table(r, 0xAE488); py, pv = d['axes']['y'], d['values'][0]; d = DT.read_table(r, 0xAF1CC); X, V = d['axes']['x'], d['values']; R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(1, len(R) - 150):
        if not (R[i - 1][1] < 350 <= R[i][1] and max(x[1] for x in R[i:i + 60]) > 700 and max(x[1] for x in R[max(0, i - 20):i]) < 400): continue
        W = [x for x in R[i:i + 5000] if x[0] - R[i][0] < 140]; C = (md(x[2] for x in W[25:60]) - 32) / 1.8; g = 0; Q = []
        if C >= 69: continue
        for j in range(8, len(W)):
            a, x = W[j - 1], W[j]; c, ia, t = (x[2] - 32) / 1.8, (x[11] - 32) / 1.8, x[0] - R[i][0]
            if x[0] - a[0] > 1: break
            g += x[6] * (x[0] - a[0]); w = W[j - 8:j + 1]
            if x[1] < 900 or min(y[4] for y in w) <= 2 or x[3] <= 6 or t >= TS(C) * 1.024 or g >= LIM(C) + (600 if late else 0): continue
            l = 60 * x[6] / x[1] * CO(x[7] / .01933677, x[1]); want = B(l, x[1]) + EC(c) + IA(ia) * AC(x[1], l) + KA(l, x[1]) * x[10] + x[8] + x[9]; air = None
            if x[1] > 1400 and max(y[4] for y in w) - min(y[4] for y in w) < 1 and max(y[1] for y in w) - min(y[1] for y in w) < 90:
                k = fac(x[14] / .01933677); left = x[12] / 1.25 - TT(x[13] / base(x[1]), x[1])
                if left > .3: air = interp(solve(lambda z: GG(z, x[1]), GG(left, x[1]) / k, 40.), V, X) - max(F(x[1], c), 3.)
            Q.append((t, T2(c, l) * interp(x[12] / 1.25, py, pv) * RF(x[1]), want - x[5], air, g))
        if len(Q) > 60: out.append((f[len(LOGS):], C, Q, md(x[11] for x in W[:200])))
    return out


if __name__ == '__main__':
    def rom(ac, rel=0, kmh=40.):
        c = mk(IMG)
        for a, v in ((0x78B0, 200.), (0x6354, 20.), (0x65FC, kmh), (0x6350, 30.), (0x62DC, 10.), (0x63F8, .6), (0x6624, 2000.), (0x8008, 1.)): c.write(AD(a), 4, f2b(v))
        c.write(AD(0x67EE), 2, 20); [c.write(AD(a), 1, v) for a, v in ((0x5BE3, ac), (0x85D7, rel))]
        for _ in range(12): call(c, 0x0415B8)
        return b2f(c.read(AD(0x8000), 4))
    v = rom(0), rom(1), rom(0, 1), rom(0, 0, 3.); say('T1', v[0] > 4.9 and max(v[1:]) == 0, f'ROM routine, start at 20 C, 12 calls: compressor off {v[0]:.2f} degrees, on {v[1]:.2f}, pedal released {v[2]:.2f}, 3 km/h {v[3]:.2f}')
    fs = sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv'))
    with Pool(8) as p: Z = [x for z in p.map(log, fs, 1) for x in z]; ZL = [x for z in p.map(more, fs, 1) for x in z]
    b = [M.ROMS[n] for n in ('stock', '20.11', '20.19c', '20.19e', '20.19g')]; say('T2', all(DT.read_table(r, 0xAD054)['values'] == DT.read_table(b[0], 0xAD054)['values'] for r in b), 'head start of the air sum, same in five bins; grams left: ' + ', '.join(f'{LIM(c):.0f} at {c} C' for c in (0, 20, 30, 40, 50, 60)))
    f = lambda q: f'{md(q):5.2f} ({len(q):3})' if len(q) > 15 else '   -       '; Y, N, X_ = [], [], []; lo = []
    print('   start: coolant C, intake F: missing where over 4 is expected, where under 2 is expected, added air')
    for n, C, Q, ia in sorted(Z, key=lambda z: z[1]):
        hi, l2, a = [y[2] for y in Q if y[1] > 4], [y for y in Q if .3 < y[1] < 2.5], [y[3] for y in Q if y[3] is not None]; print(f'     {n:34}{C:3.0f} {ia:4.0f}:  {f(hi)}   {f([y[2] for y in l2])}   {f(a)}')
        if len(hi) > 15 and len(a) > 15: s = md(hi); (Y if s > 4 else N if s < .6 else X_).append((md(a), n))
        if len(hi) > 15 and md(hi) > 4: lo += [y[2] - y[1] for y in l2]
    say('L1', len(X_) <= 1, f'{len(Y)} starts have the whole term, {len(N)} none of it, {len(X_)} in between'); u = lambda q: f'{min(q)[0]:.2f} to {max(q)[0]:.2f}'
    say('L2', max(Y)[0] < min(N)[0], f'added air with the term {u(Y)}, without it {u(N)}')
    say('L3', abs(md(lo)) < .5, f'in the starts with the term, rows with 0.3 to 2.5 expected miss it by {md(lo):+.2f} in the middle ({len(lo)})'); o = []
    for n, C, Q, ia in Z:
        a, b = [y[3] for y in Q if y[1] > 4 and y[3] is not None and y[2] > 4], [y[3] for y in Q if y[1] > 4 and y[3] is not None and y[2] < 1]
        if len(a) > 7 and len(b) > 7: o.append(md(b) - md(a)); print(f'     {n}: added air {md(a):.2f} while it is there ({len(a)}), {md(b):.2f} while it is not ({len(b)})')
    say('L4', all(x > .5 for x in o), f'{len(o)} starts switch; added air is higher without the term in all of them')
    E = []
    for n, C, Q, ia in (z for z in ZL if z[0] not in {x[1] for x in N}):  # starts with the compressor on are left out: it ends the term too.                                                                                                           # blocks of 1.5 s with over 3.5 expected: grams at the end of the last with the term and at the start of the first without it after that
        b, c = [], []
        for y in Q + [(1e9, 0, 0, None, 0)]:
            if c and y[0] - c[0][0] > 1.5:
                if len(c) > 9 and md(z[1] for z in c) > 3.5: b.append((c[0][4], c[-1][4], md(z[2] for z in c) / md(z[1] for z in c)))
                c = []
            c.append(y)
        k = [i for i, x in enumerate(b) if x[2] > .85]
        if k and any(x[2] < .15 for x in b[k[-1] + 1:]): z = next(x for x in b[k[-1] + 1:] if x[2] < .15); E.append((C, b[k[-1]][1], z[0], LIM(C), TQ(C) * .032)); print(f'     {n}: start {C:.0f} C, term there up to {E[-1][1]:.0f} g, gone from {z[0]:.0f} g; limit {LIM(C):.0f} with the head start, {E[-1][4]:.0f} without')
    say('L5', len(E) >= 5 and all(e[1] < e[3] + 60 and e[2] > e[3] for e in E) and any(e[2] < e[4] for e in E), f'{len(E)} starts with the compressor off whose end is in the log: the limit with the head start lies inside all of them (60 g allowed for the block length), the one without is missed by {sum(e[2] < e[4] for e in E)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
