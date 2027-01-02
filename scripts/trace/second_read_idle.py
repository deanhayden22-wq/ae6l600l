#!/usr/bin/env python3
"""Plan row 719, item 919: second reading of idle in all 20.19 to 20.19f logs: how close to its target, how the target falls with coolant, and the deepest dips.

  target = "Idle Speed Target A" at the coolant temperature (800 warm), raised by floors (items 120, 154)
  L1  warm idle after 5 s standing      L2  cold and warming up against table A      L3  coming to a stop: the lowest speed, and does it recover
  L4  timing and mixture at warm idle
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'Throttle', 'Timing', 'MAF', 'AFR', 'FFB', 'IPW')
AX = [-40 + 18 * i for i in range(16)]                                             # coolant, F (axis 0x0D67C8)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; stop = []; i = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    still = lambda x: x[3] < 1 and x[4] <= .3 and x[1] > 0
    while i < len(R):
        if not still(R[i]): i += 1; continue
        j = i
        while j + 1 < len(R) and still(R[j + 1]) and R[j + 1][0] - R[j][0] < .5: j += 1
        W = R[i:j + 1]; moved = i > 0 and R[i - 1][3] >= 1 and R[i][0] - R[i - 1][0] < .5
        o += [x for x in W if x[0] - W[0][0] > 5][::5]
        if moved and W[-1][0] - W[0][0] > 3 and W[0][2] > 170:
            A = R[max(0, i - 25):i + 75]; k = min(range(len(A)), key=lambda n: A[n][1]); stop.append((A[k][1], max((x[1] for x in A[k:]), default=0) > 700, f[len(LOGS):], A[k][0]))
        i = j + 1
    return o, stop


if __name__ == '__main__':
    d = defs.load(); T = next(t for t in (d.tables.values() if isinstance(d.tables, dict) else d.tables) if t.name == 'Idle Speed Target A').read(M.ROMS['20.19e']); T = T[0] if isinstance(T[0], list) else T
    tgt = lambda c: next((T[k] + (T[k + 1] - T[k]) * (c - AX[k]) / 18 for k in range(15) if AX[k] <= c < AX[k + 1]), T[-1])
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19*/log*.csv')), 1)
    O = [x for z in Z for x in z[0] if x[1] > 500]; S = [x for z in Z for x in z[1]]; pc = lambda q, p: sorted(q)[int(len(q) * p)]; w = [x for x in O if x[2] > 175]
    say('L1', sum(abs(x[1] - 800) < 50 for x in w) / len(w) > .9, f'{len(w) * .2 / 60:.0f} minutes of warm idle: {pc([x[1] for x in w], .05):.0f} / {pc([x[1] for x in w], .5):.0f} / {pc([x[1] for x in w], .95):.0f} rpm (one in twenty, middle, nineteen in twenty); {sum(abs(x[1] - 800) < 50 for x in w) / len(w):.0%} within 50 of 800')
    gap = {}
    for a in range(40, 180, 20):
        q = [x for x in O if a <= x[2] < a + 20]
        if len(q) > 200: gap[a] = st.median(x[1] - tgt(x[2]) for x in q); print(f'   {a} to {a + 20} F: {st.median(x[1] for x in q):.0f} rpm, {gap[a]:+.0f} against table A, timing {st.median(x[6] for x in q):.0f}, wideband less FFB {st.median(x[8] - x[9] for x in q):+.1f} ({len(q) * .2 / 60:.0f} min)')
    say('L2', all(abs(v) < 60 for v in gap.values()), 'while warming up the idle follows table A')
    low = [x for x in S if x[1]]; off = [x for x in S if not x[1]]; H_ = collections.Counter(min(int(x[0] // 50 * 50), 800) for x in low)
    print(f'   {len(S)} warm stops from rolling: {len(off)} end with the engine switched off or dead within 3 s; lowest speed of the others, per 50 rpm: ' + ', '.join(f'{k} {v}' for k, v in sorted(H_.items()))); print('   deepest that recover:', [(round(x[0]), x[2], round(x[3], 1)) for x in sorted(low)[:6]], ' not:', [(round(x[0]), x[2], round(x[3], 1)) for x in off[:4]])
    say('L3', sum(x[0] < 600 for x in low) / len(low) < .05, f'{sum(x[0] < 600 for x in low)} of {len(low)} dip under 600 rpm and recover')
    say('L4', 8 < st.median(x[6] for x in w) < 15 and abs(st.median(x[8] - x[9] for x in w)) < .2, f'warm idle: timing {pc([x[6] for x in w], .05):.1f} / {pc([x[6] for x in w], .5):.1f} / {pc([x[6] for x in w], .95):.1f}, wideband less FFB {pc([x[8] - x[9] for x in w], .05):+.2f} / {pc([x[8] - x[9] for x in w], .5):+.2f} / {pc([x[8] - x[9] for x in w], .95):+.2f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
