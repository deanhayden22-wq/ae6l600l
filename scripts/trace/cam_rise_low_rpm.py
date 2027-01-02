#!/usr/bin/env python3
"""Plan row 1932: why does the logged cam rise slower under 2000 rpm: oil pressure, a map that asks for little, or a weaker push by the ECU?

  Logs: the moments in which the target (map 0x0AF8D8 at lagged load and rpm, as in second_read_cam_follow.py) jumps to 8 degrees and more over the cam and stays there for 0.6 s with the pedal down; coolant 75 C and more, 60 s after the
  start of the log and later (the cam learns its zero after a start).  How much of the gap has the cam closed after 0.2, 0.4 and 0.6 s?
  ROM: the valve duty for the same error at each speed (0x0623FE, kick 0x063150, 0x061FEA).
  L1  the gap asked for is about the same      L2  at 1500 to 1750 rpm the cam closes 0.5 to 0.85 of what it closes from 2000 up, after 0.2 and 0.4 s, and is there after 0.6 s      R1  the ECU pushes over 80 % as hard there
  cam_rise_low_rpm.py [workers]
"""
import csv, glob, os, statistics as S, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
import second_read_cam_follow as F
BAND = (1200, 1500, 1750, 2000, 2500, 3000, 4000)


def job(f):
    r = M.ROMS['20.19e' if '20.19e' in f or '20.19f' in f else '20.19c']; T = F.grid(r, 0xAF8D8); comp = F.grid(r, 0xAB004); R = []; L = None; first = None; o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in F.KEYS]
        except Exception: continue
        first = v[0] if first is None else first
        if R and v[0] <= R[-1][0]: R.append(None); L = None
        b = R[-1] if R else None; now = 60 * v[2] / max(v[1], 300) * comp(v[3] / .01933677, v[1]); dt = v[0] - b[0] if b else 9
        L = now if L is None or not 0 < dt < .5 else now + (L - now) * .91 ** (dt * v[1] / 30); R.append(v + [0. if v[4] <= .3 else T(L, v[1])])
    i = 3
    while i < len(R) - 40:
        a, x = R[i - 1], R[i]
        if a and x and x[0] - first > 60 and x[5] > 167 and x[7] - x[6] >= 8 > a[7] - a[6]:
            w = [y for y in R[i:i + 40] if y and 0 <= y[0] - x[0] < .68]
            if w[-1][0] - x[0] > .58 and all(y[4] > 2 for y in w[2:]) and all(y[7] - x[6] >= 8 for y in w) and max(y[1] for y in w) - min(y[1] for y in w) < 500:
                at = lambda s: next(y[6] for y in reversed(w) if y[0] - x[0] <= s + .02); g = S.median(y[7] for y in w) - x[6]; o.append((S.mean(y[1] for y in w), g, [(at(s) - x[6]) / g for s in (.2, .4, .6)], [at(s) - x[6] for s in (.2, .4, .6)])); i += len(w); continue
        i += 1
    return o


def push(rpm, err=15.):
    """valve duty over the hold duty: slow part, kick"""
    import emu_names_cam as N
    e = N.base(err=err, rpm=float(rpm)); e.call(0x623FE, max_steps=9000); e.steps = 0; N.F(e, 0x92BC, err); e.call(0x63150, max_steps=9000); return N.G(e, 0x91E0), N.G(e, 0x92AC)


if __name__ == '__main__':
    L = glob.glob(F.LOGS + '*20.19[cef]*/log*.csv'); ok = []
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 5) as p: A = [x for z in p.map(job, L, 1) for x in z]
    md = S.median; D = {}; print(f'{len(L)} logs, {len(A)} jumps of the target')
    for a, b in zip(BAND, BAND[1:]):
        q = [x for x in A if a <= x[0] < b]; D[a] = (md(x[1] for x in q), [md(x[2][j] for x in q) for j in (0, 1, 2)], [md(x[3][j] for x in q) for j in (0, 1, 2)], push((a + b) / 2))
        print(f'   {a} to {b} rpm, {len(q):3d} jumps: gap {D[a][0]:.1f} degrees; closed after 0.2, 0.4, 0.6 s: ' + ', '.join(f'{v:.0%}' for v in D[a][1]) + ' = ' + ', '.join(f'{v:.0f}' for v in D[a][2]) + f' degrees | ECU push at 15 degrees error: {D[a][3][0]:.1f} + kick {D[a][3][1]:.1f} % duty')
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    lo, hi = D[1500], D[2000]
    say('L1', lo[0] > .7 * hi[0], f'gap {lo[0]:.1f} at 1500 to 1750 rpm, {hi[0]:.1f} at 2000 to 2500')
    say('L2', all(.5 < lo[1][j] / hi[1][j] < .85 for j in (0, 1)) and lo[1][2] > .9, f'closed after 0.2 s {lo[1][0]:.0%} against {hi[1][0]:.0%}, 0.4 s {lo[1][1]:.0%} against {hi[1][1]:.0%}, 0.6 s {lo[1][2]:.0%} against {hi[1][2]:.0%}')
    say('R1', sum(lo[3]) > .8 * sum(hi[3]) and lo[3][0] > .8 * hi[3][0], f'push over the hold duty {lo[3][0]:.1f} against {hi[3][0]:.1f} %, the kick the same')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
