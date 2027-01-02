#!/usr/bin/env python3
"""Plan row 722, item 922: logged timing with the pedal closed in the 20.19c and 20.19e logs against the rules of items 113, 122 and 226.

  T1  the constants used here, in five bins
  L1  coasting, pedal closed for 1 s or more: timing = "Base Timing Idle Minimum"(rpm), not under the idle base(coolant)
  L2  fuel back after a cut, pedal closed: the 25-degree pull of 0x041BE4 comes unless engine speed falls fast ([6634] < -20, cal 0x0D2C08)
  L3  the 51 closed-pedal drops item 915 left open: size against the clutch-lift pull, table 0x0ADB10(manifold pressure)
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_duty import one
from second_read_injector_pulse import interp
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'MPH', 'Accelerator', 'Timing', 'MAP', 'ECT', 'IPW')
R9 = M.ROMS['20.19e']; FL, CL = one(R9, 0xADB38), one(R9, 0xADB10)   # floor(rpm), clutch-lift pull(mmHg)
IT = [v * .3515625 - 20 for v in R9[0xD31A6:0xD31B6]]; IB = lambda c: interp(c, [-40 + 10 * k for k in range(16)], IT)   # "Base Timing Idle A (In-Gear)" by coolant, C; the four idle tables are equal
F32 = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; pl = collections.Counter(); miss = []; ex = []; dr = []; shut = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(26, len(R) - 26):
        x, q = R[i], R[i - 1]
        if x[0] - q[0] > .5 or x[3] > .3: shut = None; continue
        shut = x[0] if shut is None else shut; t = x[0] - shut
        if x[6] < 170: continue
        if t >= 1 and x[2] > 6:
            c = [max(FL(y[1]), IB((x[6] - 32) / 1.8)) for y in R[i - 5:i + 4]]; ok = min(c) - 1.2 <= x[4] <= max(c) + 1.2; pl[x[2] >= 12, ok] += 1
            if not ok: miss.append((x[2] >= 12, x[1], x[4] - FL(x[1]), t))
        if t >= 1 and x[7] > .05 and q[7] <= .05 and max(y[3] for y in R[i:i + 15]) <= .3:
            ex.append((min(y[4] for y in R[i - 4:i + 12]), x[1], (x[1] - R[i - 10][1]) / (x[0] - R[i - 10][0]), R[i - 6][4], next((R[i + k][0] - x[0] for k in range(25) if R[i + k][4] >= 10), 1)))
        if x[1] > 1100 and t >= .1 and q[3] <= .3 and q[4] - x[4] >= 5 and q[4] >= 15:
            m = min(y[4] for y in R[i:i + 4]); d = x[1] - R[i - 3][1]
            if m >= 17 or (t < 1.1 and d > 0) or (m < 1 and 1600 < x[1] < 2300): continue
            dr.append((f[len(LOGS):], x[0], t, x[1], q[4] - x[4], CL(x[5] / .0193368), x[2], x[5], R[i - 2][4], max(0, min(3, q[4] - R[i - 2][4]))))
    return pl, ex, dr, miss


if __name__ == '__main__':
    B = [M.ROMS[n] for n in ('stock', '20.11', '20.19c', '20.19e', '20.19g')]
    say('T1', all(F32(r, 0xD2C08) == -20 and abs(one(r, 0xADE08)(90) + 25) < .2 and abs(one(r, 0xADB10)(300) - 7.38) < .01 for r in B), 'in all five bins: pull at the end of a cut 25 degrees from 70 C, dropped when [6634] is under -20; clutch-lift pull 7.38 up to 400 mmHg, 20.04 from 700')
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')), 1)
    P = sum((z[0] for z in Z), collections.Counter()); X = [x for z in Z for x in z[1]]; D = [x for z in Z for x in z[2]]; md = st.median
    a, b = P[True, True] / (P[True, True] + P[True, False]), P[False, True] / (P[False, True] + P[False, False])
    say('L1', a > .95, f'{sum(P.values())} coasting rows: on the rule within 1.2 degrees in {a:.1%} at 12 mph or more, {b:.1%} at 6 to 12 mph')
    for hi in (True, False):
        q = collections.Counter((int(x[1] // 300 * 300), 'over' if x[2] > 0 else 'under') for z in Z for x in z[3] if x[0] == hi); print(f'   off the rule, {"12 mph or more" if hi else "6 to 12 mph"}: ' + ', '.join(f'{a} rpm {b} {n}' for (a, b), n in q.most_common(6)))
    yes, no = [x for x in X if x[0] < 1], [x for x in X if x[0] >= 15]; lim = -700
    for n, q in (('pull', yes), ('no pull', no)): s = sorted(x[2] for x in q); print(f'   {n}: {len(q)} ends of a cut, rpm {md(x[1] for x in q):.0f}, engine speed changing by {s[len(s) // 10]:.0f} / {md(s):.0f} / {s[len(s) * 9 // 10]:.0f} rpm a second')
    hit = sum((x[2] > lim) == (x[0] < 1) for x in yes + no) / len(yes + no)
    say('L2', hit > .9 and len(yes) + len(no) > .9 * len(X), f'{len(X)} ends of a cut: with a limit of {-lim} rpm a second the rule is right in {hit:.0%}; lowest timing {md(x[0] for x in yes):.0f}, over 10 again after {md(x[4] for x in yes):.1f} s')
    fast = [x for x in D if x[6] >= 12]; slow = [x for x in D if x[6] < 12]; g = [x for x in fast if min(abs(x[4] - x[5]), abs(x[4] + x[9] - x[5])) <= 1.6]
    say('L3', len(g) / len(fast) > .75, f'{len(D)} drops: {len(fast)} at 12 mph or more, of which {len(g)} have the size of the clutch-lift pull within 1.6 degrees, the climb of the row before allowed for (drop {md(x[4] for x in fast):.1f}, table {md(x[5] for x in fast):.1f}); {len(slow)} under 12 mph, where that pull is off')
    for x in fast:
        if x not in g: print(f'     other size: {x[0]} {x[1]:.1f} s, {x[2]:.1f} s after closing, {x[3]:.0f} rpm: {x[4]:.1f} against {x[5]:.1f}')
    blip = [x for x in slow if x[8] < 12]; print(f'   under 12 mph: {len(blip)} are one row jumping up and back, {len(slow) - len(blip)} are drops of {md(x[4] for x in slow if x not in blip):.1f} degrees at {md(x[3] for x in slow if x not in blip):.0f} rpm')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
