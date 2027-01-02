#!/usr/bin/env python3
"""Plan row 715, item 915: does every sudden timing drop in the warm 20.19c and 20.19e logs have a known cause that is not knock?

  a drop, pedal down    = logged timing falls 3 degrees or more in one log row and ends over 5 degrees under what the maps, FBKC and FLKC give
  a drop, pedal closed  = logged timing falls 5 degrees or more in one row, from 15 or more, 0.1 s or more after the pedal closed
  L1  pedal down: how long after the pedal opened (the tip-in pull of item 224 has a window of 0.7 s)      T1  the late ones played through the ROM's own routines
  L2  pedal closed: clutch lift (item 226), end of a fuel cut (item 113), step down to the coasting floor (item 122), and what is left
Logs are only read.  About 70 seconds.
"""
import bisect, collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import desc_types as DT, emu_editor_limits as M, replay_tipin_timing_pull as RP
from second_read_injector_pulse import grid, interp
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'MAF', 'MAP', 'Timing', 'FBKC', 'FLKC', 'IAM', 'IAT', 'ECT', 'Accelerator', 'MPH', 'Throttle')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def rows(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    return R


def find(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; G = {k: grid(r, a) for k, a in (('base', 0xAE31C), ('act', 0xAE38C), ('ka', 0xAE680), ('comp', 0xAB004))}
    one = lambda a: (lambda d: (lambda v: interp(v, d['axes']['x'], d['values'])))(DT.read_table(r, a)); ect, iat = one(0xADBD8), one(0xADC14); R = rows(f); L = None; opened = shut = None; X = []; down = []; closed = []; n = 0
    for i, v in enumerate(R):
        t, rpm, maf, mp, tim, fb, fk, im, ia, ec, ped = v[:11]; now = 60 * maf / max(rpm, 300) * G['comp'](mp / .01933677, rpm); dt = t - R[i - 1][0] if i else 9
        L = now if L is None or not 0 < dt < .5 else now + (L - now) * .91 ** (dt * rpm / 30)
        if dt > .5: opened, shut = (t - 99, None) if ped > .3 else (None, None)
        if ped > .3: opened, shut = (t if opened is None else opened), None
        else: opened, shut = None, (t if shut is None else shut)
        p = lambda l: G['base'](l, rpm) + ect((ec - 32) / 1.8) + iat((ia - 32) / 1.8) * G['act'](rpm, l) + G['ka'](l, rpm) * im + fb + fk
        X.append((min(p(L), p(now)) - tim, t - opened if opened is not None else None)); q = R[i - 1]
        if i < 4 or ec < 170 or dt > .5: continue
        if opened is not None and rpm > 900:
            n += 1
            if X[-1][0] > 5 and X[-2][0] < 3 and X[-2][1] is not None and q[4] - tim > 3: down.append((f, t, X[-1][1], X[-1][0], fb, max(x[10] for x in R[i - 2:i + 1])))
        elif shut is not None and rpm > 1100 and t - shut >= .1 and q[10] <= .3 and q[4] - tim >= 5 and q[4] >= 15: closed.append((t - shut, rpm - R[i - 3][1], tim, rpm, min((x[4] for x in R[i:i + 4]))))
    return down, closed, n


def rom(a):
    f, t0 = a; R = rows(f); i = min(range(len(R)), key=lambda j: abs(R[j][0] - t0)); seg = R[max(0, i - 60):i + 6]; ts = [x[0] for x in seg]; A = RP.A; e = RP.mk(); w = lambda a, s, v: e.write(A(a), s, v); fl = lambda a, v: e.write(A(a), 4, RP.T.f2b(v))
    fl(0x73E8, 1.); w(0x65C0, 1, 0); w(0x65C5, 1, 1); w(0x6254, 1, 0); w(0x64F4, 1, 1); w(0x5E74, 2, 0); fl(0x6350, 90.); [fl(a, 0.) for a in (0x62FC, 0x6344, 0x6348)]; best = 0.; t = ts[0] + .01
    while t < ts[-1]:                                                              # every 8 ms, straight lines between log rows
        j = max(1, bisect.bisect_left(ts, t)); a, b = seg[j - 1], seg[j]; u = (t - a[0]) / (b[0] - a[0]); I = lambda k: a[k] + (b[k] - a[k]) * u; rpm = I(1); v = I(11) * 1.609344
        fl(0x6624, rpm); fl(0x65FC, v); w(0x6810, 1, 1 + sum(v / rpm * 1000 >= x for x in (13.416, 18.048, 23.545, 32.543))); fl(0x62DC, I(12) * .84); w(0x64F5, 1, int(a[10] <= .3))
        for x in (0x1F5F2,) + RP.CH: e.steps = 0; e.call(x)
        if abs(t - t0) < .1: best = min(best, struct.unpack('>f', struct.pack('>I', e.read(A(0x805C), 4)))[0])
        t += .008
    return best


if __name__ == '__main__':
    with Pool(8) as p:
        Z = p.map(find, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')), 1); D = [x for z in Z for x in z[0]]; C = [x for z in Z for x in z[1]]
        late = [x for x in D if x[2] > .8]; far = [x for x in late if x[2] > 1.1]; kn = sum(x[4] < 0 for x in D)
        say('L1', len(late) / len(D) < .03 and kn < 5, f'{len(D)} drops in {sum(z[2] for z in Z)} rows with the pedal down: {len(D) - len(late)} within 0.8 s of the pedal opening, {len(late) - len(far)} at 0.8 to 1.1 s, {len(far)} later; FBKC was below 0 in {kn}')
        print(f'   the {len(far)} late ones: pedal {min(x[5] for x in far):.1f} to {max(x[5] for x in far):.1f} %, {min(x[3] for x in far):.0f} to {max(x[3] for x in far):.0f} degrees, FBKC {min(x[4] for x in far):.1f}')
        random.seed(2); E = random.sample([x for x in D if x[2] <= .7], 48); q = p.map(rom, [x[:2] for x in E + late], 1)
        say('T1', sum(x < -5 for x in q[:48]) >= 30 and not any(x < -5 for x in q[48:]), f'ROM routines on the logged pedal, plate and rpm: pull in {sum(x < -5 for x in q[:48])} of 48 early drops, in {sum(x < -5 for x in q[48:])} of the {len(late)} late ones')
    k = lambda x: 'step down to the coasting floor (17 or more)' if x[4] >= 17 else 'clutch lift: rpm rising, within 1.1 s' if x[0] < 1.1 and x[1] > 0 else 'end of a fuel cut: under 0, 1600 to 2300 rpm' if x[4] < 1 and 1600 < x[3] < 2300 else 'left over'
    N = collections.Counter(map(k, C)); print('   pedal closed: ' + '; '.join(f'{a} {b}' for a, b in N.most_common()))
    left = [x for x in C if k(x) == 'left over']; print('   left over (s since closed, rpm change in 3 rows, timing, rpm):', [tuple(round(v, 1) for v in x[:4]) for x in left[:30]])
    say('L2', len(left) / len(C) < .15, f'{len(C)} drops with the pedal closed, {len(left)} without a known cause by these marks')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
