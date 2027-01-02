#!/usr/bin/env python3
"""Plan row 1252, item 1252: why do some logged starts of item 1244 fit the program badly with the pedal up?

  The same seven starts through the whole program of their own tune with 438, the air conditioning forced off and on (bytes 0xFFFF5BE2 and 0xFFFF5BE3), off with the clutch taken from rpm / mph instead of road speed, and off with the throttle-closed byte 0xFFFF6254 held at 1 while the pedal is up.  Timing error with the pedal up from 2 s after the start.
  D1  the starts that are over 1.5 degrees off fit within 1 with the air conditioning on (the first guess, every summer start better with it on and every winter start with it off, is printed beside it)      D2  the clutch: taken from the gears it changes the error by less than 0.2 degrees      D3  the byte 0xFFFF6254 (throttle closed) held at 1 with the pedal up: no start fits worse and the error over all starts falls by 30 % or more      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import window_b_in_logs as W
OK = []; G = (186., 102., 82., 62., 38.)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    import log_replay as P
    (n, f, rows, ect, t0), how = k; R = P.ColdStart(n, rows[0]); o = []; last = rows[0]['time']; ac = int(how == 'A/C on')
    for r in rows:
        dt = r['time'] - last; last = r['time']; slow = r['MPH'] < 2; x = r['RPM'] / max(r['MPH'], .1); off = slow or how == 'clutch' and min(abs(x / g - 1) for g in G) > .08
        R.e.set({0x65C0: int(slow), 0x65D0: int(off), 0x5BE3: ac, 0x5BE2: ac})
        if how == 'closed' and r['Accelerator'] < .3: R.e.set({0x6254: 1})
        elif how == 'closed': R.e.free(0x6254)
        q = R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); o.append((r['time'] - t0, abs(r['Timing'] - r['FBKC'] - r['FLKC'] - q['Timing']), r['Accelerator'] < .3, R.e.b(0x6254)))
    return f, how, ([x[1] for x in o if x[0] > 2 and x[2]], [x[3] for x in o if x[0] > 2 and x[2]])


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/log[0-9]*.csv'))) if '_stale' not in f]; HOW = ('A/C off', 'A/C on', 'clutch', 'closed')
    with Pool(3) as p: C = [c for c in p.map(W.find, F, 4) if c]; D = {}; Y = {}
    with Pool(3) as p:
        for f, h, (o, y) in p.imap_unordered(run, [(c, h) for c in C for h in HOW], 1): D[f, h] = o; Y[f, h] = 100 * sum(y) / max(len(y), 1)
    hot = []; cold = []; A = collections.defaultdict(list)
    for c in C:
        e = {h: st.mean(D[c[1], h]) for h in HOW}; m = int(c[1].split('-')[0]); (hot if m in (7, 8) else cold).append(e['A/C off'] - e['A/C on']); [A[h].extend(D[c[1], h]) for h in HOW]
        print(f'     {c[0]} {c[1]}, coolant {c[3]} F, intake air {st.median(r["IAT"] for r in c[2]):.0f} F, pedal up {len(D[c[1], "A/C on"]) * .04:.0f} s: mean error ' + ', '.join(f'{v:.1f} {h}' for h, v in e.items()) + f'; byte [6254] at 1: {Y[c[1], "A/C off"]:.0f} % off, {Y[c[1], "A/C on"]:.0f} % on', flush=True)
    bad = [c[1] for c in C if st.mean(D[c[1], 'A/C off']) > 1.5]; print(f'     first guess, summer better with the A/C on and winter with it off: better by (degrees, A/C on) summer {", ".join(f"{x:+.1f}" for x in hot)}; winter {", ".join(f"{x:+.1f}" for x in cold)}: holds for 4 of 7'.replace('4 of 7', f'{sum(x > .05 for x in hot) + sum(x < -.05 for x in cold)} of {len(C)}'))
    say('D1', len(bad) > 1 and all(st.mean(D[f, 'A/C on']) < 1 for f in bad), f'starts over 1.5 degrees off with the A/C off: {", ".join(bad)}; with it on all under 1'); m = {h: st.mean(A[h]) for h in HOW}; say('D2', abs(m['A/C off'] - m['clutch']) < .2, f'all starts, A/C off: {m["A/C off"]:.2f} by road speed, {m["clutch"]:.2f} by gear'); say('D3', all(st.mean(D[c[1], 'closed']) <= st.mean(D[c[1], 'A/C off']) + .02 for c in C) and m['closed'] < .7 * m['A/C off'], f'byte [6254] held at 1 with the pedal up: no start fits worse, all together {m["A/C off"]:.2f} to {m["closed"]:.2f} degrees'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
