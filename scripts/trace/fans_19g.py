#!/usr/bin/env python3
"""Plan row 790, item 988: will the radiator fans of 20.19g ever shut off at a warm idle?

  20.19g: first stage on at 197.6 F, off at 190.4 (20.19c to f: on 203.0, off 195.8; with cruise and A/C off 212.0 / 204.8).  No fan channel is logged; a fan is seen as coolant that turns at the on limit and falls while standing.
  Q1  standing warm: coolant swings, top and bottom      Q2  how fast it falls with the fan on, by temperature: 203-201, 201-199, 199-197, 197-195.8      Q3  the temperature the fall is heading for (straight line of rate against temperature)      Q4  coldest coolant standing over 3 min, and on the move: where the thermostat holds it
  Q5  the swing with the new limits: minutes on and off, by air temperature      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; rise = []; stand = []; move = []; t0 = None; s = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'ECT', 'MPH', 'RPM', 'IAT')])
        except Exception: pass
    R = R[::25]                                                     # one row a second
    for i in range(1, len(R)):
        x = R[i]; s = s + 1 if x[2] < 1 and x[3] > 400 else 0
        if x[2] > 40 and x[1] > 160: move.append(x[1])
        if s > 180 and x[1] > 160: stand.append(x[1])
    i = 1
    while i < len(R):                                               # falls and rises while standing
        if R[i][2] >= 1 or R[i][3] < 400: i += 1; continue
        j = i
        while j < len(R) and R[j][2] < 1 and R[j][3] > 400: j += 1
        w = R[i:j]; i = j + 1
        if len(w) < 30 or max(x[1] for x in w) < 190: continue
        k = 0; up = None; down = None
        for a in range(1, len(w)):
            if w[a][1] == w[a - 1][1]: continue
            o.append((w[a - 1][1], w[a][1], w[a][0] - w[k][0], w[a][4])) if k else None; k = a
    return f, o, stand, move


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(L + '*20.19*/log[0-9]*.csv')) if '_stale' not in f], 2)
    S = [x for z in Z for x in z[2]]; V = [x for z in Z for x in z[3]]; E = [e for z in Z for e in z[1]]; q = lambda v, k: sorted(v)[int(len(v) * k)]
    say('Q4', len(S) > 500, f'standing over 3 min: coolant {q(S, .05):.0f} to {q(S, .95):.0f} F (middle {md(S):.0f}), lowest {min(S):.0f}; over 40 mph {q(V, .05):.0f} to {q(V, .95):.0f} (middle {md(V):.0f})')
    down = collections.defaultdict(list); up = collections.defaultdict(list)
    for a, b, d, air in E: (down if b < a else up)[round(a)].append(abs(b - a) / d * 60)
    print('     standing, F a minute, falling: ' + ', '.join(f'{k}: {md(v):.1f} ({len(v)})' for k, v in sorted(down.items(), reverse=True) if len(v) > 4)); print('     rising: ' + ', '.join(f'{k}: {md(v):.1f} ({len(v)})' for k, v in sorted(up.items()) if len(v) > 4)); r = [(k, md(v)) for k, v in down.items() if len(v) > 4 and k < 204]; mx, my = (st.fmean(c) for c in zip(*r)); k = sum((a - mx) * (b - my) for a, b in r) / sum((a - mx) ** 2 for a, b in r); z = mx - my / k
    say('Q3', z < 189, f'the fall gets slower by {k:.2f} F a minute for each degree and would stop at {z:.0f} F; {len([1 for a, b, d, t in E if b < a and a < 192])} falls below 192 F were seen standing'); hot = [abs(b - a) / d * 60 for a, b, d, t in E if b < a and 194 < a < 199 and t >= 100]; cool = [abs(b - a) / d * 60 for a, b, d, t in E if b < a and 194 < a < 199 and t < 100]; say('Q2', min(map(md, (hot, cool))) > 4 if hot and cool else False, f'fall at 199 to 194 F: intake air under 100 F {md(cool):.1f} F a minute ({len(cool)}), 100 and more {md(hot):.1f} ({len(hot)})')
    fl = lambda t: my + k * (t - mx); ri = lambda a, b: md(abs(y - x) / d * 60 for x, y, d, t in E if y > x and a <= x < b); tm = lambda hi, lo: sum(.1 / fl(lo + .1 * j) for j in range(int((hi - lo) * 10))); say('Q5', True, f'one round: now on {tm(203, 195.8):.1f} min, off {7.2 / ri(194, 203):.1f} min; with 20.19g on {tm(197.6, 190.4):.1f} min, off {7.2 / ri(188.5, 198):.1f} min; share of the time on {tm(203, 195.8) / (tm(203, 195.8) + 7.2 / ri(194, 203)):.0%} and {tm(197.6, 190.4) / (tm(197.6, 190.4) + 7.2 / ri(188.5, 198)):.0%}')
    say('Q1', True, f'standing and warm the coolant is over 197.6 F in {sum(x > 197.6 for x in S) / len(S):.0%} of the time after 3 min, over 203 in {sum(x > 203 for x in S) / len(S):.1%}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK))
    sys.exit(not all(OK))
