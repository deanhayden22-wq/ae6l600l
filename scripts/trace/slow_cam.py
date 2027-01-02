#!/usr/bin/env python3
"""Row 1724: a cam that moves, but slowly.  How slow before the 1.5 s drop-out of item 140 shows, and before P0011 / P0021 comes?
  program   whole program with the cam model of item 764's runs, its top speed turned down; cam at rest, then one steady point for 60 s
  drives    the car's own drives, pass by pass (64 ms), with a cam of that speed behind the map of 20.19g, slow both ways or slow forward only (back at 20 degrees per second): monitor model of item 1603,
            drop-out after 11.5 s (as the whole program does it) short by more than the table of item 140 with the pedal down, once per pedal press
  car       the cam angle the car itself logged on 20.19c, e and f against the map it had: how often is it short today?
slow_cam.py [program|drives|car] [workers]"""
import bisect, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
SPEED = (150., 10., 5., 3., 2., 1., .5, .15)
PT = ((1900., .55), (3600., 2.2))
SHORT = ((1300, 4.64), (2000, 3.85), (2500, 3.37), (3000, 2.79), (3600, 2.56), (9000, 2.56))          # item 140


def program(k):
    import cam_monitor_in_tune as C, emu_cam_whole_program as P
    n, (rpm, load), v = k; W = P.W; r = C.rom(n); i = W.Car.__init__; W.Car.__init__ = lambda s, a, st, **kw: i(s, a, st, rom=r, **kw)
    try: c = P.Cam(n, VMAX=v)
    finally: W.Car.__init__ = i
    P.idle(c, 1000); c.VMAX = 150.; c.run(12000); c.go(rpm, load); c.adv = [0., 0.]; c.VMAX = v; t0 = c.t; near = [None]; trip = []; last = [0]

    def e(cc, t):
        if t % 20: return
        if near[0] is None and t - t0 > 200 and cc.f(0x9244) > 3 and cc.f(0x9244) - cc.adv[0] < 2: near[0] = (t - t0) / 1000
        b = cc.b(0x9128)
        if b and not last[0]: trip.append(round((t - t0) / 1000, 1))
        last[0] = b
    c.run(45000, e); z = c.now()
    return k, z['target'], near[0], trip, sorted({(q, round((t - t0) / 1000)) for t, q in c.said(t0) if q in ('P0011', 'P0021')})


def need(rpm):
    i = min(max(bisect.bisect_right([x[0] for x in SHORT], rpm) - 1, 0), len(SHORT) - 2); (a, p), (b, q) = SHORT[i], SHORT[i + 1]
    return p + (q - p) * min(max((rpm - a) / (b - a), 0), 1)


def drive(f):
    import drive_by_drive as DD, stuck_cam_blind_area as S
    L = []
    for r in DD.rows(f, ('time', 'RPM', 'MAF', 'Accelerator', 'ECT', 'avcs')):
        if r and (not L or r[0] > L[-1][0]): L.append(r)
    if len(L) < 2000: return None
    K = [(w, v) for w in ('both ways', 'forward') for v in SPEED]; M = {k: S.Monitor('20.19g') for k in K}; pos = dict.fromkeys(K, 0.); low = dict.fromkeys(K, 0.); off = dict.fromkeys(K, 0.); used = dict.fromkeys(K, False)
    out = {k: [0, 0, None, 0, None, 0.] for k in K}; i = 0; t = L[0][0]; run = warm = drove = 0.                       # verdicts, fails, first fail s, drop-outs, first drop-out s, seconds > 3 deg short
    while t < L[-1][0]:
        while L[i + 1][0] < t: i += 1
        a, b = L[i], L[i + 1]; p = (t - a[0]) / (b[0] - a[0]); t += .064
        if b[0] - a[0] > 1.5: continue
        rpm, maf, ped, ect, cam = (a[j] + (b[j] - a[j]) * p for j in range(1, 6)); ect = (ect - 32) / 1.8
        if rpm < 400:
            run = 0.
            for k in K: M[k].stop(); pos[k] = low[k] = 0.
            continue
        run += .064; drove += .064; warm += .064 * (ect > 60); down = ped > .5; load = maf * 60 / rpm; tg = S.look(S.MAPS['20.19g'], load, rpm) if down and ect >= 60 else 0.; lim = need(rpm)
        for k in K:
            w, v = k; g = tg; o = out[k]; on = ect >= 60 and run >= 10 and (g > 3 or rpm >= 3000)
            if not down: used[k] = False; low[k] = 0.
            if off[k] > 0: off[k] -= .064; g = 0.
            d = g - pos[k]; pos[k] += max(-(v if w == 'both ways' else max(v, 20.)) * .064, min(v * .064, d)); d = g - pos[k]
            low[k] = low[k] + .064 if on and d > lim else 0.
            o[5] += .064 * (down and on and d > 3)
            if low[k] >= 11.5 and not used[k]: used[k] = True; off[k] = 1.5; low[k] = 0.; o[3] += 1; o[4] = o[4] or drove
            x = M[k].go(g, rpm, ect, pos[k], on)
            if x: o[0] += 1; o[1] += x == 'fail'; o[2] = o[2] or (drove if x == 'fail' else None)
    return f, drove, warm, out


def car(f):
    import drive_by_drive as DD, re, stuck_cam_blind_area as S
    n = re.search(r'20\.19[cef]', f).group(); r = open(os.path.join(H, '../../rom/AE5L600L 20g rev %s.bin' % n), 'rb').read(); t = S.D.get('Intake Cam Advance Angle Cruise (AVCS)')
    m = (*([S.F(r, a.address + 4 * i) for i in range(a.elements)] for a in t.axes), t.read(r)); c = [0, 0, 0]; top = 0.; last = None; low = 0.; old = []
    for q in DD.rows(f, ('time', 'RPM', 'MAF', 'Accelerator', 'ECT', 'avcs')):
        if q is None or q[1] < 500: last = None; old = []; continue
        d = q[0] - last if last else 0.; last = q[0]
        if not 0 < d < .3: low = 0.; old = []; continue
        if q[4] < 160 or q[3] <= .5: low = 0.; old = []; continue
        g = S.look(m, q[2] * 60 / q[1], q[1]); c[0] += 1; k = g - q[5]; c[1] += k > 3; low = low + d if g > 3 and k > need(q[1]) else 0.; top = max(top, low)
        old = [x for x in old if q[0] - x[0] < .3] + [(q[0], q[5])]; c[2] = max(c[2], (q[5] - old[0][1]) / .25 if q[0] - old[0][0] > .22 else 0)
    return n, f, c, top


def main():
    w = next((a for a in sys.argv[1:] if not a.isdigit()), ''); k = next((int(a) for a in sys.argv[1:] if a.isdigit()), 6); ok = []

    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    if w in ('', 'program'):
        J = [('20.19g', PT[1], v) for v in (150., 5., 3., 2., 1., .3)] + [('20.19g', PT[0], v) for v in (2., .5)]
        with Pool(k) as p: R = list(p.imap(program, J, 1))
        print('whole program: (program, (rpm, load), degrees per second) | target | s until within 2 degrees | drop-outs at s | codes at s')
        for r in R: print('  ', *r[0], '|', *r[1:])
        say('P1', all(bool(r[3]) == (r[0][2] <= 2 and r[0][1] == PT[1] or r[0][2] <= .5) for r in R), 'drop-out only at 2 degrees per second or less on boost, 0.5 at light cruise')
        say('P2', all(bool(r[4]) == (r[0][2] == .3) for r in R), 'the code comes only at 0.3 degrees per second')
    if w in ('', 'drives'):
        import leak_in_logs as Q
        with Pool(k) as p: R = [r for r in p.imap_unordered(drive, [f for d, fs in Q.files() for f in sorted(fs)], 1) if r]
        lg = [r for r in R if r[2] > 1200]; print(f'{len(R)} logs, {sum(r[1] for r in R) / 3600:.1f} h; {len(lg)} of them over 20 minutes warm')
        print('slow, degrees per second | logs with a code, of those over 20 minutes | first code after min, middle | drop-outs, logs with one | pedal down and over 3 degrees short, % of the time')
        for q in R[0][3]:
            o = [r[3][q] for r in R]; c = sorted(x[2] / 60 for x in o if x[2])
            print(f'   {q[0]:9s} {q[1]:6g} | {len(c):3d} of {len(R)}, {sum(r[3][q][2] is not None for r in lg):2d} of {len(lg)} | {c[len(c) // 2] if c else 0:5.1f} | {sum(x[3] for x in o):5d}, {sum(x[3] > 0 for x in o):3d} | {100 * sum(x[5] for x in o) / sum(r[1] for r in R):5.1f}')
        z = lambda q, i: sum(r[3][q][i] is not None if i == 2 else r[3][q][i] for r in R)
        say('D1', all(z(('both ways', v), 2) == 0 and z(('forward', v), 2) == 0 for v in SPEED if v >= .5), 'no code in any log down to 0.5 degrees per second')
        say('D2', all(z((x, v), 3) == 0 for x in ('both ways', 'forward') for v in SPEED if v >= 5), 'no drop-out at 5 degrees per second or more')
    if w in ('', 'car'):
        import glob, re
        F = [f for f in glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.19[cef]*/log0*.csv'))]
        with Pool(k) as p: R = [r for r in p.imap_unordered(car, F, 1) if r[2][0] > 3000]
        for n in ('20.19c', '20.19e', '20.19f'):
            q = [r for r in R if r[0] == n]; a = sorted(100 * r[2][1] / r[2][0] for r in q); v = sorted(r[2][2] for r in q)
            if q: print(f'car, {n}: {len(q)} logs; pedal down and over 3 degrees short: {100 * sum(r[2][1] for r in q) / sum(r[2][0] for r in q):.1f} % of the rows, per log {a[0]:.1f} to {a[-1]:.1f}; longest time short {max(r[3] for r in q):.1f} s; fastest rise in a log, degrees per second: {v[0]:.0f} to {v[-1]:.0f}')
        say('L1', all(r[2][2] > 40 for r in R), 'in every log the cam rises at over 40 degrees per second at least once')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return not all(ok)


if __name__ == '__main__': sys.exit(main())
