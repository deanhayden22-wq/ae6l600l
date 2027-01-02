#!/usr/bin/env python3
"""Plan row 716, item 916: second reading of the overrun fuel cut in every warm 20.19 to 20.19e log.

  a cut = logged injector time 0 with the pedal released.  The log shows one injector.
  L1  wait from the pedal closing to the cut, against "Overrun Fuel Cut Delay" (gear, rpm band): count x 8 ms + 16 ms and up to 150 counts more (item 520)
  L2  rpm at which fuel comes back with the pedal still released: threshold 1000 + idle target 800 = 1800 (items 113, 120), 2100 with the air conditioning on
  L3  at which rpm a cut may start: 2000 (1800 + band 200), or 2400 (2100 + 300) with the air conditioning on (overrun_ladder_trace.txt)       L4  share of the time off the pedal without fuel
Logs are only read.
"""
import csv, glob, os, re, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
K = ('time', 'RPM', 'MPH', 'IPW', 'Accelerator', 'ECT', 'Timing', 'FFB')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    n = re.search(r'20\.19[a-g]?', f).group(); r = M.ROMS[n]; D = [struct.unpack('>4B', r[a:a + 4]) if 0 else [int.from_bytes(r[a + 2 * i:a + 2 * i + 2], 'big') for i in range(4)] for a in (0xCBCA0, 0xCBCA8, 0xCBCB0, 0xCBCB8)]
    edge = struct.unpack('>3f', r[0xCC4EC:0xCC4F8]); R = []; wait = []; back = []; none = []; off = [0., 0.]; i = 0; start = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    while i < len(R) - 1:
        i += 1
        if not (R[i][4] <= .3 < R[i - 1][4]) or R[i][0] - R[i - 1][0] > .1: continue
        a = i; clean = R[a - 1][3] > 0 and a > 25 and all(x[4] > .3 for x in R[a - 25:a])             # fuel on, and pedal down for about a second before
        while i < len(R) - 1 and R[i + 1][4] <= .3 and R[i + 1][0] - R[i][0] < .2: i += 1
        W = R[a:i + 1]; t0, rpm, mph = W[0][0], W[0][1], W[0][2]
        if W[0][5] < 170 or rpm < 1500 or mph < 10: continue
        q = mph * 1.609344 / rpm * 1000; g = 1 + sum(q >= x for x in (13.416, 18.048, 23.545, 32.543)); cnt = D[min(g, 4) - 1][sum(rpm >= e for e in edge)]
        if not clean: continue
        c = next((j for j, x in enumerate(W) if x[3] <= 0), None); late = next((x for x in W if x[0] - t0 >= cnt * .008 + .1), None)
        if late: start.append((t0, late[1], any(x[3] <= 0 and x[0] - t0 <= cnt * .008 + .16 for x in W)))
        off[0] += W[-1][0] - t0
        if c is None:
            continue
        wait.append((n, g, rpm, cnt, W[c][0] - t0)); e = next((j for j in range(c, len(W)) if W[j][3] > 0), None); off[1] += W[e if e else -1][0] - W[c][0]
        if e and W[e][0] - W[e - 1][0] < .1: back.append((n, W[e][1], W[e - 1][1], (W[e][1] - W[max(c, e - 5)][1]) / max(.04, W[e][0] - W[max(c, e - 5)][0]), W[e][6], W[e - 1][6], W[e][2], t0))
    return wait, back, start, off, n


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(f for f in glob.glob(LOGS + '*20.19*/log*.csv') if re.search(r'20\.19[a-g]?', f).group() in M.ROMS), 1)
    A = [x for z in Z for x in z[0]]; B = [x for z in Z for x in z[1]]; N = [x for z in Z for x in z[2]]; md = st.median
    print('   tunes:', sorted({z[4] for z in Z}), len(A), 'cuts'); G = {}
    for x in A: G.setdefault(x[3], []).append(x[4])
    for c in sorted(G): print(f'   table cell {c:3} = {c * .008 + .016:.2f} s: first logged row without fuel after {md(G[c]):.2f} s in the middle, one in ten under {sorted(G[c])[len(G[c]) // 10]:.2f}, nine in ten under {sorted(G[c])[len(G[c]) * 9 // 10]:.2f} ({len(G[c])} cuts)')
    early = [x for x in A if x[4] < x[3] * .008 + .016 - .05]; late = [x for x in A if x[4] > x[3] * .008 + .016 + 1.3]
    say('L1', len(early) / len(A) < .05 and len(late) / len(A) < .05, f'{len(early)} of {len(A)} cuts start over 0.05 s before the table time, {len(late)} over 1.3 s (150 counts and a row) after it')
    s = [x for x in B if -900 < x[3] < 0]; print('   fuel back with the pedal released, rpm falling under 900 rpm a second:', len(s), 'of', len(B), 'rpm', *(f'{sorted(x[1] for x in s)[int(len(s) * p)]:.0f}' for p in (.05, .25, .5, .75, .95)))
    h = {c: sum(c - 40 <= x[1] < c + 40 for x in s) for c in range(1640, 2400, 80)}; print('   rpm of the return, count per 80 rpm: ' + ', '.join(f'{c} {k}' for c, k in h.items()))
    near = [min(abs(x[1] - 1800), abs(x[1] - 2100)) < 60 for x in s]; say('L2', sum(near) / len(near) > .8, f'{sum(near) / len(near):.0%} come back within 60 rpm of 1800 or of 2100 (air conditioning: 300 more)')
    J = []                                                                         # lifts between the two start speeds, with a return of fuel in the same log within 10 minutes
    for z in Z:
        m = [(x[7], x[1]) for x in z[1] if -900 < x[3] < 0 and min(abs(x[1] - 1800), abs(x[1] - 2100)) < 60]
        for t, rpm, cut in z[2]:
            q = min(m, key=lambda y: abs(y[0] - t), default=None)
            if q and abs(q[0] - t) < 600 and 2060 <= rpm < 2340: J.append((q[1] > 1950, cut))
    sh = lambda lo, hi: [c for _, r, c in N if lo <= r < hi]; rate = lambda q: sum(q) / max(1, len(q)); lo_, hi_ = [c for k, c in J if not k], [c for k, c in J if k]
    print('   rpm when the table time is over, share of lifts whose fuel is then cut: ' + ', '.join(f'{lo} {rate(sh(lo, lo + 50)):.0%} of {len(sh(lo, lo + 50))}' for lo in range(1800, 2400, 50)) + f'; from 2400 {rate(sh(2400, 9e9)):.1%} of {len(sh(2400, 9e9))}')
    say('L3', rate(sh(1800, 1900)) < .1 and rate(sh(2400, 9e9)) > .99 and rate(lo_) > rate(hi_) + .2, f'from 2400 rpm every lift gets a cut; at 2060 to 2340 rpm {rate(lo_):.0%} of {len(lo_)} do where fuel came back near 1800 in the same ten minutes, {rate(hi_):.0%} of {len(hi_)} where it came back near 2100')
    o = [sum(z[3][i] for z in Z) for i in (0, 1)]; say('L4', .2 < o[1] / o[0] < .95, f'{o[0] / 60:.0f} minutes off the pedal after lifts from 1500 rpm up, {o[1] / o[0]:.0%} of it without fuel')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
