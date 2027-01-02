#!/usr/bin/env python3
"""Plan row 712, item 912: second reading of the cam target, and how far the real cam trails it in all 20.19c and 20.19e logs.

  target here = map 0x0AF8D8 at the ECU load (item 909) and rpm, 0 with the pedal released; the log channel `avcs` is the measured angle of one cam
  L1  pedal down, warm: how close        L2  a sudden rise or fall of the target: how long the cam needs        L3  full pedal pulls
  L4  the longest time the cam stood 2.6 degrees or more short of the target (item 140: 8 s drops the cam)     L5  when the cam leaves its parked place
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
KEYS = ('time', 'RPM', 'MAF', 'MAP', 'Accelerator', 'ECT', 'avcs')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; T = grid(r, 0xAF8D8); comp = grid(r, 0xAB004); R = []; L = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if R and v == R[-1][:7]: continue
        now = 60 * v[2] / max(v[1], 300) * comp(v[3] / .01933677, v[1]); dt = v[0] - R[-1][0] if R else 9
        L = now if L is None or not 0 < dt < .5 else now + (L - now) * .91 ** (dt * v[1] / 30); R.append(v + [0. if v[4] <= .3 else T(L, v[1])])
    gap = []; steps = []; pull = []; cold = []; t0 = None; worst = (0, 0); since = 0.
    for i in range(3, len(R) - 15):
        t, rpm, _, _, ped, ect, cam, g = R[i]; d = g - cam
        if ect < 150:
            if ped > .5 and g > 8 and rpm > 1300 and R[i - 3][7] > 8: cold.append(((ect - 32) / 1.8, cam > .5 * g))
            continue
        if ped > .5: gap.append(d)
        since = t if ped <= .3 else since
        if ped > 60 and rpm > 2500: pull.append((rpm, d, t - since))
        t0 = (t0 or t) if d >= 2.6 and t - R[i - 1][0] < .5 else None
        if t0 and t - t0 > worst[0]: worst = (t - t0, rpm)
        g0 = R[i - 2][7]; F = R[i:i + 15]; g1 = [x[7] for x in F]; c0 = R[i - 2][6]
        if abs(g - g0) > 10 and max(g1) - min(g1) < 3 and F[-1][0] - t < 1 and abs(R[i - 1][7] - g0) < 1 and abs(g - c0) > 8: steps.append((rpm, g > g0, [(x[6] - c0) / (g - c0) for x in F]))
    return gap, steps, pull, worst, f[len(LOGS):], cold


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')), 1)
    G = [x for z in Z for x in z[0]]; S = [x for z in Z for x in z[1]]; P = [x for z in Z for x in z[2]]; C = [x for z in Z for x in z[5]]; md = st.median
    say('L1', sum(abs(x) < 2 for x in G) / len(G) > .9, f'{len(G)} rows with the pedal down, warm: {sum(abs(x) < 2 for x in G) / len(G):.1%} within 2 degrees, middle {md(G):+.2f}')
    half = {}
    for up in (True, False):
        for lo in (1000, 2000, 3000):
            q = [x[2] for x in S if x[1] == up and lo <= x[0] < lo + 1000]; c = [md(x[j] for x in q) for j in range(15)]; top = c[-1]; at = lambda s: next(j for j, v in enumerate(c) if v >= s * top) * .04
            half[up, lo] = at(.5), at(.9); print(f'   target {"up" if up else "down"} by over 10 degrees, {lo} to {lo + 999} rpm, {len(q)} times: first tenth after {at(.1):.2f} s, half {at(.5):.2f} s, nine tenths {at(.9):.2f} s')
    say('L2', all(.2 <= half[True, n][0] <= .36 and .3 <= half[True, n][1] <= .52 for n in (1000, 2000, 3000)) and all(half[False, n][0] <= half[True, n][0] for n in (1000, 2000, 3000)), 'rising: half way after about 0.3 s, there after 0.35 to 0.5 s; falling (pedal released) is faster')
    band = [(a, [d for _, d, u in P if a <= u < a + .2]) for a in (0, .2, .4, .6, .8)]; print('   pedal over 60 %, seconds since the pedal was released (upshift, tip-in), degrees short: ' + ', '.join(f'{a:.1f} s {md(q):+.1f}' for a, q in band))
    late = [(r, d) for r, d, u in P if u > 1]; print('   over 1 s after that: ' + '; '.join(f'{lo} rpm {md(q):+.1f} ({len(q)} rows)' for lo in range(2500, 6500, 500) for q in [[d for r, d in late if lo <= r < lo + 500]] if len(q) > 15))
    say('L3', md(band[0][1]) > 8 and md(band[4][1]) < 2.6 and abs(md(d for _, d in late)) < 1 and all(abs(md([d for r, d in late if lo <= r < lo + 500])) < 2.6 for lo in range(2500, 6500, 500) if sum(lo <= r < lo + 500 for r, _ in late) > 15), 'after an upshift or a tip-in the cam starts from 0 and is there after 0.6 to 0.8 s; later in the pull it follows within 2.6 degrees')
    w = sorted(((*z[3], z[4]) for z in Z), reverse=True)[:3]; say('L4', w[0][0] < 8, 'longest time 2.6 degrees or more short: ' + ', '.join(f'{a:.1f} s at {b:.0f} rpm ({c})' for a, b, c in w))
    b = lambda lo, hi: [x for t, x in C if lo <= t < hi]; print('   cold, map over 8 degrees, cam past half of it: ' + ', '.join(f'{lo} to {lo + 4} C {sum(b(lo, lo + 4)) / len(b(lo, lo + 4)):.0%} of {len(b(lo, lo + 4))}' for lo in range(36, 66, 4) if b(lo, lo + 4)))
    say('L5', sum(b(0, 58)) / len(b(0, 58)) < .02 and sum(b(64, 66)) / len(b(64, 66)) > .9, 'parked below 60 C coolant, moving from there')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
