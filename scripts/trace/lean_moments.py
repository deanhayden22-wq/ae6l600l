#!/usr/bin/env python3
"""Plan row 1300, item 1300: what caused each of the lean moments that scripts/alarms.py finds in the logs of 20.18a to 20.19f?

For every hit of kind lean the wideband is compared with the command of LAG seconds EARLIER (the wideband is late, channel-index row wbo2), in the same rows as the alarm.
  late     the excess over the command of LAG s before is under 0.35: the command had just gone richer, the sensor had not seen it yet
  rise     excess left, and pressure rose 4 psi or more in 0.6 s (the eight fall apart by themselves: 0.4, 1.7, 2.0 against 6.2, 8.1, 14.5)
  held     excess left with the command level and pressure nearly so
For every hit also: the same rpm (+-400) and load (+-15 %) elsewhere in the same log with pressure flat: how far over the command the wideband sits there ("usual").
  M4  the held ones against the other rows of the same log at the same rpm (+-400) and pressure (+-1 psi), pressure flat: load per psi, and pulse x command / load
      (pulse less 0.9 ms of dead time, a round number).  Both unchanged = the ECU read the air and gave the fuel as always, and the mixture still read lean
  M1  all hits found and each in one group      M2  the lag itself: the shift that fits wideband to command best over all logs with these hits, load over 1.0      M3  the groups hold with a lag of 0.24 and 0.40 s
Logs are only read.
"""
import bisect, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(H)]
import alarms as A
L = os.path.expanduser('~/personal/ae6l600l/logs/'); EARLY = ('20.15', '20.16', '20.17', '20.17a', '20.18'); K = ('time', 'RPM', 'MAF', 'MAP', 'FFB', 'wbo2', 'IPW', 'Accelerator', 'AFR')


def rows(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in K])
        except (KeyError, TypeError, ValueError): pass
    return R


def one(f):
    hits = [x for x in A.scan(f) if x[0] == 'lean']
    if not hits: return None
    R = rows(f); T = [r[0] for r in R]; at = lambda t: R[max(0, min(len(R) - 1, bisect.bisect_left(T, t)))]
    load = lambda r: r[2] * 60 / max(r[1], 1); o = []
    flat = [(r[1], load(r), r[5] - at(r[0] - .32)[4]) for r in R[50:] if load(r) > 1 and r[6] > .5 and abs(r[3] - at(r[0] - .6)[3]) < .6 and abs(r[4] - at(r[0] - .6)[4]) < .3]
    err = []
    for k in range(0, 16): D = [abs(r[5] - R[i - k][4]) for i, r in enumerate(R) if i > 50 and load(r) > 1.2 and r[6] > .5 and 9 < R[i - k][4] < 14.5 and r[5] < 16]; err.append((st.mean(D), k * .04))
    for h in hits:
        W = [r for r in R if h[1] <= r[0] <= h[1] + h[2]]; w = max(W, key=lambda r: r[5] - r[4]); ex = {g: st.median(r[5] - at(r[0] - g)[4] for r in W) for g in (0, .24, .32, .4)}
        rise = max(at(r[0])[3] - at(r[0] - .6)[3] for r in W); u = [x[2] for x in flat if abs(x[0] - w[1]) < 400 and abs(x[1] / load(w) - 1) < .15]
        o.append(dict(log=os.path.basename(os.path.dirname(f)) + ' ' + os.path.basename(f)[:7], t=h[1], ex=ex, rise=rise, rpm=w[1], load=load(w), cmd=w[4], wb=w[5], drop=max(at(r[0] - .32)[4] - r[4] for r in W), usual=(st.median(u), len(u)) if len(u) > 20 else None))
    for h in o:
        W = [r for r in R if h['t'] <= r[0] <= h['t'] + .5]; md = lambda g, X: st.median(g(r) for r in X); rp, mp = md(lambda r: r[1], W), md(lambda r: r[3], W)
        Q = [r for i, r in enumerate(R) if i > 20 and abs(r[0] - h['t']) > 4 and abs(r[1] - rp) < 400 and abs(r[3] - mp) < 1 and r[6] > .5 and abs(r[3] - R[i - 15][3]) < .7]
        if len(Q) > 20: h['same'] = len(Q), *[100 * (md(g, W) / md(g, Q) - 1) for g in (lambda r: load(r) / r[3], lambda r: (r[6] - .9) * r[4] / load(r))]
        if len(Q) > 20: v = sorted(r[5] - r[4] for r in Q); h['spread'] = v[len(v) // 10], v[len(v) // 2], v[len(v) * 9 // 10]
    return o, min(err)[1], len(R)


def group(h, g=.32): return 'late' if h['ex'][g] < .35 else 'rise' if h['rise'] >= 4 else 'held'


if __name__ == '__main__':
    F = A.files([d for d in sorted(glob.glob(L + '*20.1*')) if os.path.isdir(d) and d.split()[-1] not in EARLY])
    with Pool(6) as p: Z = [z for z in p.map(one, F, 1) if z]
    Hs = [h for z in Z for h in z[0]]; ok = []
    for h in Hs: print(f"     {h['log']} at {h['t']:.1f} s: {group(h)}; {h['rpm']:.0f} rpm, load {h['load']:.2f}, command {h['cmd']:.1f}, wideband {h['wb']:.1f}; over the command of that moment {h['ex'][0]:+.2f}, of 0.24 / 0.32 / 0.40 s before {h['ex'][.24]:+.2f} / {h['ex'][.32]:+.2f} / {h['ex'][.4]:+.2f}; command fell {h['drop']:.2f} in 0.32 s; pressure rose {h['rise']:.1f} psi in 0.6 s; usual here " + (f"{h['usual'][0]:+.2f} ({h['usual'][1]} rows)" if h['usual'] else 'no flat rows'))
    c = {g: sum(group(h) == g for h in Hs) for g in ('late', 'rise', 'held')}
    ok.append(len(Hs) == 8); print('M1', 'PASS' if ok[-1] else 'FAIL', len(Hs), 'lean moments:', c)
    lg = [z[1] for z in Z]; ok.append(.16 <= st.median(lg) <= .44); print('M2', 'PASS' if ok[-1] else 'FAIL', 'best shift per log, s:', [round(x, 2) for x in lg])
    d = [(h['log'], h['t'], group(h, .24), group(h), group(h, .4)) for h in Hs if len({group(h, g) for g in (.24, .32, .4)}) > 1]; ok.append(len(d) <= 2); print('M3', 'PASS' if ok[-1] else 'FAIL', 'change group with the lag:', d or 'none')
    X = [h for h in Hs if group(h) == 'held']; ok.append(all(abs(h['same'][2]) < 2 for h in X)); print('M4', 'PASS' if ok[-1] else 'FAIL', 'held, against the same rpm and pressure elsewhere in the log: ' + '; '.join(f"{h['log']} load per psi {h['same'][1]:+.1f} %, fuel for that air {h['same'][2]:+.1f} %, over the command {h['ex'][0]:+.2f} where the middle 80 of 100 of {h['same'][0]} rows are {h['spread'][0]:+.2f} to {h['spread'][2]:+.2f}" for h in X))
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
