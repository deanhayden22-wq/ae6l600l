#!/usr/bin/env python3
"""Plan row 1812, item 1751: fuel in the three minutes after a lift of 5.2 s or more, all terms together, from the car logs.
For each such lift, by time since the injectors came back: front sensor less the aim (items 928, 932), base fuel, AFC, learned AFL.  Logs are only read."""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
from lean_step_on_car import A, C, G, LOGS
OK = []; md = st.median
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'FFB', 'AFC', 'AFL', 'wbo2')
BIN = (0, 1, 2, 3, 5, 8, 15, 25, 42, 80, 140)


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    if not R: return [], []
    aim = []
    for x in R:
        ld = 60 * x[6] / max(x[1], 1) * G(x[7] / .01933677, x[1]); aim.append(14.7 + A(ld, x[1]) + C(x[3], ld))
    out = []; far = []; cut0 = None; last = -999.; i = 1; cur = None; prev = (0, 0)
    for i in range(1, len(R)):
        x = R[i]
        if x[2] <= 0 and x[1] > 500:
            if cut0 is None: cut0 = i; cur = None
            continue
        if cut0 is not None:
            L = R[i - 1][0] - R[cut0][0]; p = R[cut0 - 1]; cut0 = None
            if L >= .2: last = x[0]
            if L >= 5.2 and x[3] >= 165:
                cur = dict(t0=x[0], L=L, afl0=p[10], rows=[], f=os.path.basename(os.path.dirname(f)) + '/' + os.path.basename(f)); out.append(cur)
        if x[1] < 500: cur = None; continue
        dt = min(.2, max(0., x[0] - R[i - 1][0]))
        if cur and x[0] - cur['t0'] < 180: cur['rows'].append((x[0] - cur['t0'], x[4] - aim[i], x[8], x[9], x[10], x[5], x[6] * dt, aim[i], x[11] - aim[i], x[1], x[6]))
        elif x[0] - last > 60 and x[3] >= 165 and x[5] == 8 and i % 7 == 0: far.append((x[4] - aim[i], x[8], x[9], x[10], x[11] - aim[i]))
    return out, far


def learn(rom, target, afc, part):
    """the learning step 0x034884 for 40 windows: target and front sensor at `target`, lagged AFC `afc`, [7BA8] = part; the learned cell afterwards"""
    import emu_requested_torque as T
    e = T.machine(rom); W = lambda a, v: e.write(0xFFFF0000 | a, 4, T.f2b(v)); w = lambda a, v: e.write(0xFFFF0000 | a, 1, v)
    for a, v in ((0x6540, target), (0x77C8, target), (0x7704, afc), (0x7BA8, part), (0x7878, 0.)): W(a, v)
    for a, v in ((0x787F, 1), (0x78A0, 0), (0x78A1, 1), (0x78A6, 0), (0x7884, 1), (0x78A9, 200), (0x7881, 0), (0x7882, 128)): w(a, v)
    for _ in range(4): e.call(0xBDBCC, regs={4: 0xFFFF316C + 8 * _}, fregs={4: 0.}, max_steps=1000)
    for _ in range(41 * 15): e.steps = 0; e.call(0x34884, regs={4: 0x63A5C, 5: 1}, max_steps=3000)
    return round(T.b2f(e.read(0xFFFF3174, 4)), 4)


if __name__ == '__main__':
    import emu_editor_limits as M
    r = {b: [learn(M.ROMS[b], *x) for x in ((.94, 1.034, .03), (.94, 1.034, 0.), (1., 1.03, 0.), (1., 1.0, 0.))] for b in ('stock', '20.19c', '20.19e')}
    say('E1', all(v == [0., -.015, .015, 0.] for v in r.values()), f'learning while the aim is 0.94 lambda, AFC +3.4 % and base fuel +3 %: cell moves {r["20.19e"][0]}; controls: without the base part {r["20.19e"][1]}, AFC +3 % at aim 1.00 {r["20.19e"][2]}, all at rest {r["20.19e"][3]} in 15 windows; the same in {", ".join(r)}')
    fs = sorted(glob.glob(LOGS + '*20.19*/log*.csv'))
    with Pool(5) as p: X = p.map(log, fs, 1)
    E = [e for a, _ in X for e in a if e['rows']]; F = [r for _, b in X for r in b]
    print(f'   {len(E)} lifts of 5.2 s or more, warm; far from any cut ({len(F)} rows, closed loop): front - aim {md(r[0] for r in F):+.2f}, base fuel {md(r[1] for r in F):.2f}'); B = {}
    for a, b in zip(BIN, BIN[1:]):
        q = [r for e in E for r in e['rows'] if a <= r[0] < b]; c = [r for r in q if r[5] == 8]; n = sum(any(a <= r[0] < b for r in e['rows']) for e in E)
        if len(c) < 30: continue
        B[a] = (md(r[1] for r in c), len(c) / len(q), md(r[2] for r in q))
        print(f'   {a:3}-{b:3} s: {n:3} lifts, closed loop {len(c) / len(q):.0%}, base fuel {md(r[2] for r in q):.2f}; in closed loop front - aim {md(r[1] for r in c):+.2f}, wideband - aim {md(r[8] for r in c):+.2f} AFR')
    W = collections.defaultdict(list); up = collections.Counter(); sec = collections.Counter(); gr = []
    for e in E:
        r = e['rows']; x = 0.
        for k in range(10, len(r) - 10):
            if r[k][0] < 1 or r[k][5] != 8: continue
            x += r[k][6] * (1 / (r[k][7] + r[k][1]) - 1 / r[k][7])
            if r[k][0] < 3: continue
            m = md(y[1] for y in r[k - 10:k + 11]); s = 'on' if -1.15 <= m < -.55 else 'off' if abs(m) < .25 else None
            if not s: continue
            W[s].append((14.7 / r[k][2], r[k][3], r[k][4])); sec[s] += min(.2, r[k][0] - r[k - 1][0]); d = r[k][4] - r[k - 1][4]
            if abs(d) < 3: up[s, 'up'] += d > .1; up[s, 'down'] += d < -.1
        gr.append(x)
    m = {s: [st.mean(w[k] for w in W[s]) for k in range(3)] for s in W}; net = {s: (up[s, 'up'] - up[s, 'down']) for s in W}
    for s, n in (('on', 'richer aim on'), ('off', 'richer aim over')): print(f'   {n}: {sec[s] / 60:.0f} min, base fuel {m[s][0] - 1:+.1%}, AFC {m[s][1]:+.1f} %, AFL {m[s][2]:+.1f} %; AFL went up {up[s, "up"]} and down {up[s, "down"]} times')
    say('L1', B[0][2] < 12.8 and B[0][1] < .3 and B[1][1] > .7, f'first second: closed loop in {B[0][1]:.0%} of the rows, base fuel {B[0][2]:.2f} (15 % extra, item 220); from then on closed loop {B[1][1]:.0%}')
    say('L2', all(-.75 < B[a][0] < -.5 for a in (1, 2, 3)) and abs(B[25][0]) < .1, f'richer than the aim by {-B[3][0]:.2f} AFR at 3 to 5 s, {-B[8][0]:.2f} at 8 to 15 s, {-B[25][0]:.2f} from 25 s: only lifts without another cut so far are counted, so in most of them the rear sensor has ended it by then')
    say('L3', .02 < m['on'][0] - m['off'][0] < .04 and 2.5 < m['on'][1] - m['off'][1] < 4.5 and abs(m['on'][2] - m['off'][2]) < 1, f'the richer aim is made half by base fuel ({m["on"][0] - m["off"][0]:+.1%}) and half by AFC ({m["on"][1] - m["off"][1]:+.1f} %); AFL {m["on"][2] - m["off"][2]:+.1f} %')
    say('L4', md(gr) < .3 and max(gr) < 20, f'extra fuel from the 1st second on: {md(gr):.1f} g a lift in the middle, {st.mean(gr):.1f} on average, {max(gr):.0f} at most')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
