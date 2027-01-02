#!/usr/bin/env python3
"""Plan row 1933: from the moment crank pulses count again after a restart, how long until the first injection and the first spark?

  The ROM's position decoder starts from empty memory at 24 crank angles (every 30 degrees of two turns) on the modelled wheel of items 303 and 1725; its messages drive the 30-degree list, the coil code and the injector code
  of the whole program (method of item 1755, warm car at that speed and load).  Degrees count from the opening of the gate [4172].
  S1  the position is always found      S2  first injection and first spark, degrees: shortest, middle, longest      S3  after the first one none is missing and none is at a wrong place      S4  the same degrees at every speed
  S5  each coil fires at its own crank place, whatever the start angle
  reset_to_first_spark.py [workers]
"""
import os, statistics as st_, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import position_lost_outputs as P, lost_crank_tooth as L
plain, make = P.decoder, P.mk; ANG = range(0, 720, 30); CASES = ((1000., .4), (2000., .4), (3000., .6))


def run(k):
    rpm, load, a = k; seen = {}

    def dec(drop, rpm, cycles=6):
        gone = [c * 720 + d for c in range(cycles) for d in L.TEETH if c * 720 + d < 720 + a]
        skip = [sum(c * 720 + d - 30.5 < 720 + a for c in range(cycles) for d, cams in L.CHECK.items() for _ in cams)]        # cam pulses before the gate opens: 0x713C writes nothing then
        def mk(rom):
            e = make(rom); real = e.call
            def call(f, **q):
                if f == 0x713C and skip[0]: skip[0] -= 1; return
                return real(f, **q)
            e.call = call; return e
        P.mk = mk; o = plain(set(gone), rpm, cycles); P.mk = make
        seen['m'] = [(x[0], x[1], x[4] - 720 - a) for x in o]; return o
    P.decoder = dec; _, spark, pulse, notes, stop, left = P.run((rpm, load, None))
    s = sorted((x[3] - 720 - a, x[0], (x[2] - x[1]) * .004) for x in spark); p = sorted((x[3] - 720 - a, x[0], (x[2] - x[1]) * .004) for x in pulse)
    return k, next((d for m, v, d in seen['m'] if m == 13), None), s, p, [x for x in seen['m'] if x[0] in (22, 23)][:4]


if __name__ == '__main__':
    ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t, flush=True)
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 5) as p: R = {r[0]: r[1:] for r in p.imap_unordered(run, [(*c, a) for c in CASES for a in ANG], 1)}
    T = {}
    for c in CASES:
        f = 1000 / (6 * c[0]); q = [R[(*c, a)] for a in ANG]; print(f'   {c[0]:.0f} rpm: start angle: position known, first injection, first spark (degrees after the gate opens)')
        print('      ' + '; '.join(f'{a}: {x[0]:.0f}, {x[2][0][0]:.0f}, {x[1][0][0]:.0f}' for a, x in zip(ANG, q)))
        for n, g in (('position', [x[0] for x in q]), ('injection', [x[2][0][0] for x in q]), ('spark', [x[1][0][0] for x in q]), ('spark with fuel', [next(s[0] for s in x[1] if s[0] > x[2][0][0] + 200) for x in q])):
            T[c[0], n] = (min(g), st_.median(g), max(g)); print(f'      {n}: ' + ', '.join(f'{d:.0f} degrees = {d * f:.0f} ms' for d in T[c[0], n]))
        b = R[(*c, 0)]; print('      start angle 0: sparks (degrees, coil, ms on)', [tuple(round(y, 1) for y in x) for x in b[1][:5]], 'pulses', [tuple(round(y, 1) for y in x) for x in b[2][:5]], 'messages', b[3])
    say('S1', all(r[0] is not None for r in R.values()), f'position found in all {len(R)} runs, at most {max(r[0] for r in R.values()):.0f} degrees after the gate opens')
    say('S2', all(T[c[0], 'spark'][2] < 1100 for c in CASES), 'first spark at most ' + ', '.join(f'{T[c[0], "spark"][2] / (6 * c[0]) * 1000:.0f} ms at {c[0]:.0f} rpm' for c in CASES))
    gap = [b[0] - a[0] for r in R.values() for a, b in zip(r[1], r[1][1:])]; gp = [b[0] - a[0] for r in R.values() for a, b in zip(r[2], r[2][1:])]; on = [x[2] for r in R.values() for x in r[1]]
    say('S3', all(150 < g < 210 for g in gap) and max(on) < 8, f'sparks {min(gap):.0f} to {max(gap):.0f} degrees apart, coils on {min(on):.1f} to {max(on):.1f} ms; injections {min(gp):.0f} to {max(gp):.0f} apart')
    place = {}
    for (n, l, a), r in R.items():
        for d, i, _ in r[1][1:6]: place.setdefault((n, i), []).append((d + a) % 720)
    w = {k: max(abs((x - v[0] + 360) % 720 - 360) for x in v) for k, v in place.items()}; f1 = max(abs((r[1][0][0] + k[2] - place[k[0], r[1][0][1]][0] + 360) % 720 - 360) for k, r in R.items())
    say('S5', len(place) == 12 and max(w.values()) < 3 and f1 < 25, f'each coil fires at the same crank place whatever the start angle: {max(w.values()):.1f} degrees apart at most from the second spark on; the first spark is {f1:.0f} degrees off at most')
    say('S4', max(abs(T[CASES[0][0], n][1] - T[CASES[2][0], n][1]) for n in ('position', 'injection', 'spark')) < 60, 'middle values in degrees hardly depend on speed')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
