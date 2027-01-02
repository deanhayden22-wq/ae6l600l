#!/usr/bin/env python3
"""Plan row 1951: the cam stands still for 1 to 4 s with its target well ahead.  When, and is it the ECU?

  LOGS of 20.19c, e and f: each moment the target (worked out from map 0x0AF8D8 as in second_read_cam_follow.py) passes 8 degrees with the cam at 3 or less, warm engine.  How long until the cam passes 3 degrees, for the first time after an
       engine start that is in the log, and for all later times by how long the cam had been down.
  PROGRAM: whole program of 20.19e with the cam model of emu_cam_whole_program.py.  Idle 12 s from a start, pull away at 1700 rpm, load 0.6, idle, pull away again.  true = the valve duty at which this engine's cam really stands still;
       the ECU begins every drive with 40 % (number 0x0D9F40) and has to learn it.  The same with another number there, in a copy.
  L1  the first rise is slow, later ones are not, even after a minute down      E1  the program does the same when true is 44 and more, and not at 42 or less      E2  a better first number takes it away
  cam_first_rise.py [workers]
"""
import csv, glob, os, statistics as St, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.dirname(H)]
import emu_cam_whole_program as C
import second_read_cam_follow as F
M = C.W.M; START = 0xD9F40


def log(f):
    r = M.ROMS['20.19e' if '20.19e' in f or '20.19f' in f else '20.19c']; T = F.grid(r, 0xAF8D8); comp = F.grid(r, 0xAB004); R = []; L = None; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in F.KEYS]
        except Exception: continue
        b = R[-1] if R else None; now = 60 * v[2] / max(v[1], 300) * comp(v[3] / .01933677, v[1]); dt = v[0] - b[0] if b else 9
        L = now if L is None or not 0 < dt < .5 else now + (L - now) * .91 ** (dt * v[1] / 30); R.append(v + [0. if v[4] <= .3 else T(L, v[1])])
    last = None; start = None; i = 1
    while i < len(R) - 60:
        x = R[i]
        if x[1] < 400: start = x[0]; last = None
        if x[6] > 5: last = x[0]
        if x[7] >= 8 > R[i - 1][7] and x[6] <= 3 and x[5] > 150 and 1000 <= x[1] < 2600 and (last is not None or start is not None):
            w = [y for y in R[i:i + 150] if 0 <= y[0] - x[0] < 4]; d = next((y[0] - x[0] for y in w if y[6] > 3), None); e = next((y[0] - x[0] for y in w if y[7] < 8 or y[4] <= .3), 4.)
            if d is not None and d <= e + .1: o.append((None if last is None else x[0] - last, d))
            elif e > .6: o.append((None if last is None else x[0] - last, e))          # the target went away first: at least this long
            i += 3
        else: i += 1
    return o


def prog(k):
    first, true = k; n = f'20.19e start {first}'; b = bytearray(M.ROMS['20.19e']); b[START:START + 4] = struct.pack('>f', first); M.ROMS[n] = bytes(b); c = C.Cam(n, true=true); o = []
    def to(rpm, load, **q): s = C.state(n, rpm, load); s.update(q); c.state(s)
    to(800., .28, pedal=.95, speed=0.); c.run(12000)
    for _ in range(2):
        to(1700., .6, speed=10.); t0 = c.t; d = [None]; top = [0.]; h = c.f(0x9288)
        def e(cc, x):
            if d[0] is None and c.adv[0] > 3: d[0] = (x - t0) / 1000
            top[0] = max(top[0], c.adv[0] - c.f(0x9244))
        c.run(5000, e); o.append((h, d[0], top[0])); to(800., .28, pedal=.95, speed=0.); c.run(3000)
    return k, o


if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 6; ok = []; L = glob.glob(F.LOGS + '*20.19[cef]*/log*.csv'); J = [(40., t) for t in (36., 40., 42., 43., 44., 45., 46., 48.)] + [(44., t) for t in (36., 40., 44., 46., 48.)]
    with Pool(W) as p: A = [x for z in p.map(log, L, 1) for x in z]; P = dict(p.map(prog, J, 1))
    def show(t, v): v = sorted(v); print(f'   {t}: {len(v)} times, middle {St.median(v):.2f} s, slowest tenth from {v[int(.9 * len(v))]:.2f} s, over 0.6 s {sum(x > .6 for x in v) / len(v):.0%}'); return sum(x > .6 for x in v) / len(v), St.median(v)
    print(f'{len(L)} logs: seconds until the cam moves'); a = show('first time after a start', [d for g, d in A if g is None]); b = [show(f'later, cam down for {lo} to {hi} s', [d for g, d in A if g is not None and lo <= g < hi]) for lo, hi in ((0, 10), (10, 60), (60, 9999))]
    print('program: first number, true hold duty | first rise: hold duty then, seconds until the cam moves, most over its target | second rise')
    for k, o in P.items(): print(f'   {k[0]:.0f}, {k[1]:.0f} | ' + ' | '.join(f'{h:.1f} %, {"never" if d is None else format(d, ".2f")} s, {t:.1f}' for h, d, t in o))
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    say('L1', a[0] > .5 and max(x[0] for x in b) < .1, f'over 0.6 s: {a[0]:.0%} of first rises, {max(x[0] for x in b):.0%} of later ones at most')
    say('E1', all(P[40., t][0][1] > .6 for t in (44., 45., 46., 48.)) and all(P[40., t][0][1] < .3 for t in (36., 40., 42.)) and all(o[1][1] < .3 for k, o in P.items()), 'first rise slow from true 44 up, prompt to 42; second rise always prompt')
    near = [t for t in (43., 44., 45., 46., 48.) if P[40., t][0][1] >= a[1]]; print(f'   the middle of the logs, {a[1]:.2f} s, is reached at a true hold duty of about {near[0]:.0f} %' if near else '   not matched')
    say('E2', all(P[44., t][0][1] < .6 for t in (36., 40., 44., 46.)), 'with 44 as first number: ' + ', '.join(f'true {t:.0f}: {P[44., t][0][1]:.2f} s, {P[44., t][0][2]:.1f} over' for t in (36., 40., 44., 46., 48.)))
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
