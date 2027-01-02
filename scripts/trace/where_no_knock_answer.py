#!/usr/bin/env python3
"""Plan row 1206, item 1206: where does the ECU not answer knock at all, in the tune and in stock, and how long is the car there?

  Borders read out of each file: FBKC "Feedback Correction Range (RPM)" and "... Minimum Load", FLKC "Fine Correction Range (RPM)" and "(Load)".  Each pair is off / on, so a crossing in between keeps the old state; here the inner (on) values are used.
  N1  borders by revision      N2  the gates run: FBKC step or none at the detector's flag, over a grid of rpm and load (whole program, 20.19e and stock)      N3  logs since 20.18a: hours and flags in the places without an answer, and what stock would have answered there      N4  the pedal range of the new 20.19g throttle: share of it under load 1.0
"""
import csv, glob, os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; OK = []; TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f')
NM = ('Feedback Correction Range (RPM)', 'Feedback Correction Minimum Load', 'Fine Correction Range (RPM)', 'Fine Correction Range (Load)')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = [0] * 8; fl = [0] * 8; p = 1.; n35 = [0, 0]
    for q in csv.DictReader(open(f, errors='replace')):
        try: n, a, k, ped = (float(q[c]) for c in ('RPM', 'MAF', 'KNOCK_FLAG', 'Accelerator'))
        except Exception: continue
        if n < 1000: p = k; continue
        l = a * 60 / n; i = 0 if n > 6100 else 1 if l >= 1 else 2 if l >= .8 else 3 if l >= .6 else 4; i = 5 if i < 4 and n < 1200 else i; o[i] += 1; fl[i] += k >= .5 and p < .5; p = k
        if 40 <= ped <= 65 and 2800 <= n <= 4800: n35[0] += 1; n35[1] += l < 1
    return o, fl, n35


def one(k):
    import emu_knock_whole_program as K
    name, rpm, load = k; c = K.Knock(name, rpm, load); c.drive(5000); c.knock = {c.half + 2, c.half + 6}; lo = [0., 0.]
    def each(cc, t): lo[0] = min(lo[0], cc.f(0x81F0)); lo[1] = min(lo[1], cc.f(0x828C))
    c.drive(400, each); return k, [round(x, 1) for x in lo]


if __name__ == '__main__':
    import defs, emu_editor_limits as M
    T = {t.name: t for t in defs.load().tables}; B = {r: [[round(x, 2) for x in T[n].read(M.ROMS[r])] for n in NM] for r in ('stock', '20.19c', '20.19e', '20.19g')}; [print('    ', r, dict(zip(NM, b))) for r, b in B.items()]; say('N1', B['20.19c'] == B['20.19e'] == B['20.19g'] and B['stock'] != B['20.19g'], 'the same in 20.19c, e and g; stock differs')
    with Pool(4) as p:
        R = dict(p.map(one, [(n, r, l) for n in ('20.19e', 'stock') for r in (1150, 2600, 6250) for l in (.7, .9, 1.1)], 1)); [print('    ', n, ', '.join(f'{r} rpm load {l}: {R[n, r, l]}' for r in (1150, 2600, 6250) for l in (.7, .9, 1.1))) for n in ('20.19e', 'stock')]
        say('N2', R['20.19e', 2600, .9] == [0, 0] and min(R['stock', 2600, .9]) < -.9 and min(R['20.19e', 2600, 1.1]) < -.9, 'at 2600 rpm and load 0.9 stock answers a knock and 20.19e does not')
        G = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU and 'KNOCK_FLAG' in open(f, errors='replace').readline()], 2)
    o, fl, z = ([sum(g[j][i] for g in G) for i in range(len(G[0][j]))] for j in range(3)); nm = ('over 6100 rpm', 'load 1.0 and more', 'load 0.8 to 1.0', 'load 0.6 to 0.8', 'load under 0.6', 'under 1200 rpm, load 0.6 and more'); say('N3', o[1] > 1e4, 'logs since 20.18a: ' + '; '.join(f'{nm[i]} {o[i] * .04 / 60:.1f} min, {fl[i]} flags' for i in range(6))); say('N4', z[0] > 1000, f'pedal 40 to 65 %, 2800 to 4800 rpm: {z[0] * .04:.0f} s, {z[1] / z[0]:.0%} of it under load 1.0'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
