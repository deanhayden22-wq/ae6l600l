#!/usr/bin/env python3
"""Plan row 1205, item 1205: how long does the ECU take no knock step after the pedal leaves closed, and what sets it?

  Whole program of 20.19e (emu_knock_whole_program.Knock): coasting with the pedal closed, then a press to load 1.15 (FBKC answers from load 1.0), with the detector's flag at 1 on every firing from the press on.
  B1  time from the press to the first FBKC step at four engine speeds; the blend weight [7F10] and the released flag [85D7] on the way      B2  the two numbers that set it, 0x0D2AD0 (pedal closed) and 0x0D2AD4 (pedal down), the change of the weight per 8 ms, changed in memory: the time must follow      B3  a press out of a pedal held at a little over closed, and after a lift of only 0.2 s      B4  the logs: first FBKC step after a press, seconds; only 20.1x, pedal closed for 0.6 s and more before
  B5  the logs at load 1.0 to 3: FBKC steps and knock flags a minute by time after the press, by how long the injectors were off before it
  B6  the pedal range of the new 20.19g throttle (item 987): knocks there since 20.18a against other pedal positions at the same seconds after the press and the same load
"""
import csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(k):
    import emu_knock_whole_program as K
    rpm, load, before, edit, lift = k; M = K.M; name = '20.19e'
    if edit: r = bytearray(M.ROMS[name]); r[edit[0]:edit[0] + 4] = struct.pack('>f', edit[1]); M.ROMS['edit'] = bytes(r); name = 'edit'; K.XY.pop('edit', None)
    c = K.Knock(name, rpm, .3); s = K.state(name, rpm, .3); s['pedal'] = before; s['map'] = 260.
    if lift: c.at(rpm, .9); c.drive(4000); c.state(s); c.drive(lift)
    else: c.state(s); c.drive(4000)
    k0, r0 = c.f(0x7F10), c.b(0x85D7); c.at(rpm, load); t0 = c.t; c.knock = set(range(c.half, c.half + 400)); o = {}
    def each(cc, t):
        t -= t0
        for n, hit in (('released flag off', cc.b(0x85D7) != 1), ('load gate open', cc.b(0x824A) == 0), ('weight 1', cc.f(0x7F10) > .996), ('first step', cc.f(0x81F0) < -.5), ('learned step', cc.f(0x828C) < -.5)):
            if hit and n not in o: o[n] = t
    c.drive(1500, each); return k, round(k0, 3), r0, o


def log(f):
    R = []; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'Accelerator', 'FBKC', 'MAF')])
        except Exception: pass
    op = None; shut = None
    for a, b in zip(R, R[1:]):
        if b[2] < .5: shut = shut if shut is not None else b[0]; op = None
        elif a[2] < .5: op = b[0] if shut is not None and b[0] - shut > .6 else None; shut = None
        if op is not None and b[3] - a[3] < -.9:
            if b[0] - op < 5: o.append((b[0] - op, b[1]))
            op = None
    return o


def rate(f):
    """(seconds after the press, length of the cut before it, step, flag) for every row at load 1 to 3"""
    R = []; o = []; M = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'Accelerator', 'FBKC', 'MAF', 'IPW', 'KNOCK_FLAG')])
        except Exception: pass
    op = cs = None; last = end = 0; hit = -9; new = os.path.basename(os.path.dirname(f)).split()[-1] in ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); low = -99
    for a, b in zip(R, R[1:]):
        st_ = b[3] - a[3] < -.9; ev = st_ and b[0] - hit > 3; hit = b[0] if st_ else hit; low = b[0] if b[2] < 20 else low; l = b[4] * 60 / max(b[1], 1)
        if new and l >= 1 and b[1] >= 1800: M.append((37 <= b[2] < 66 and 2600 <= b[1] < 5000, min([x for x in (.5, .75, 1, 2, 5, 9999) if b[0] - low < x] or [9999]), int(min(l, 3) / .25), ev))
        if b[5] == 0 != a[5]: cs = b[0]
        if a[5] == 0 != b[5] and cs is not None: last = b[0] - cs; end = b[0]
        if b[2] < .5: op = None
        elif a[2] < .5: op = b[0]; cut = None
        if op is None: continue
        if cut is None and b[5] != 0: cut = last if b[0] - end < .5 else 0; last = 0
        t = b[0] - op
        if cut is not None and t < 3 and 1200 < b[1] < 6000 and 1 <= b[4] * 60 / b[1] < 3: o.append((t, cut, b[3] - a[3] < -.9, b[6] >= .5 > a[6]))
    return o, M


if __name__ == '__main__':
    J = [(r, 1.15, .6, None, 0) for r in (1600, 2400, 3200, 4500)] + [(2400, 1.8, .6, None, 0), (2400, 1.15, 1.3, None, 0), (2400, 1.15, .6, None, 200), (2400, 1.15, .6, (0xD2AD4, .0312), 0), (2400, 1.15, .6, (0xD2AD0, .0312), 0)]
    with Pool(4) as p:
        R = p.map(one, J, 1); [print('    ', r) for r in R]; F = [r[3].get('first step', 9999) for r in R]
        say('B1', all(500 < x < 560 for x in F[:5]), f'first step {min(F[:5])} to {max(F[:5])} ms after the press at 1600 to 4500 rpm'); say('B2', F[7] < 300 and abs(F[8] - F[1]) < 20, f'0x0D2AD4 doubled: {F[7]} ms; 0x0D2AD0 doubled: {F[8]}'); say('B3', F[5] < 260 and F[6] < 300, f'pedal a little open before: {F[5]} ms (that is the load gate); lift of 0.2 s: {F[6]} ms')
        fs = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f]; Y = p.map(rate, fs, 2); Z = [x for o, _ in Y for x in o]; M = [x for _, m in Y for x in m]
        L = [x for o in p.map(log, fs, 2) for x in o]
    say('B4', min(x for x, _ in L) > .45, f'logs: {len(L)} first steps within 5 s of a press; earliest {min(x for x, _ in L):.2f} s; under 0.6 s {sum(x < .6 for x, _ in L)}, 0.6 to 1 s {sum(.6 <= x < 1 for x, _ in L)}, 1 to 2 s {sum(1 <= x < 2 for x, _ in L)}, later {sum(x >= 2 for x, _ in L)}'); W = ((.2, .5), (.5, .7), (.7, 1), (1, 2), (2, 3)); q = {}
    for n, lo, hi in (('all', 0, 99), ('injectors on before', 0, .001), ('off up to 1 s', .001, 1), ('off 1 s and more', 1, 99)):
        v = [[z for z in Z if a <= z[0] < b and lo <= z[1] < hi] for a, b in W]; q[n] = [sum(z[2] for z in x) / (len(x) * .04 / 60) for x in v]; print(f'       {n}: ' + '; '.join(f'{a} to {b} s: {sum(z[2] for z in x)} steps, {sum(z[3] for z in x)} flags in {len(x) * .04:.0f} s ({r:.1f} and {sum(z[3] for z in x) / (len(x) * .04 / 60):.1f} a minute)' for (a, b), x, r in zip(W, v, q[n])))
    say('B5', q['all'][1] > 3 * q['all'][4], f'FBKC steps a minute right after the blind time {q["all"][1]:.1f}, from 2 s on {q["all"][4]:.1f}')
    c = {}
    for m, w, l, ev in M:
        if not m: x = c.setdefault((w, l), [0, 0]); x[0] += 1; x[1] += ev
    V = [x for x in M if x[0]]; lam = sum(c[x[1], x[2]][1] / c[x[1], x[2]][0] for x in V if (x[1], x[2]) in c); u = [x for x in M if not x[0]]; flat = len(V) * sum(x[3] for x in u) / len(u); tl = [x for x in V if x[1] > 1]; lt = sum(c[x[1], x[2]][1] / c[x[1], x[2]][0] for x in tl if (x[1], x[2]) in c); say('B6', len(V) > 1000, f'37 to 66 % pedal since 20.18a: {sum(x[3] for x in V)} events in {len(V) * .04:.0f} s; expected from other pedal positions {flat:.1f}, at the same seconds after the press and load {lam:.1f}; only from 1 s after the press on: {sum(x[3] for x in tl)} events, {lt:.1f} expected'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
