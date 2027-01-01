#!/usr/bin/env python3
"""Row 291: full pedal with a turbo that answers the wastegate duty.  The turbo is a small model set from the car's logs:
boost heads for hold(rpm) + slope x (duty - 60 %), and climbs no faster than the logs show at that engine speed.  About 3 minutes."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as W
from emu_knock_whole_program import volts
from emu_full_pedal_limits import cells
PSI, LIMIT = 51.71493, 36.48                                                                                      # LIMIT: P0108, psi absolute (item 358)
RISE = [(2700, 3.), (3000, 5.), (3300, 6.5), (3600, 9.5), (3900, 14.5), (4200, 20.), (4500, 26.), (7000, 26.)]    # psi/s, medians of the logs while more than 4 psi short
HOLD = [(2700, 13.), (3200, 17.), (4000, 18.), (4800, 19.), (5600, 19.), (6400, 17.)]                            # boost at 60 % duty, from logged samples within 0.7 psi of the target
SPRING = -99.                                                                                                    # psi the wastegate spring alone holds; not used unless a caller sets it (row 343)
HEALTHY_NET = {0x971C: 0, 0x9704: 0}                                                                             # no network is fed: without this the pedal is cut above 5082 rpm (0x0BB9EA)
SPEED, RAMP = {3: 20., 5: 35.}, {3: 550., 5: 130.}                                                               # km/h per 1000 rpm; rpm per second


def at(t, x):
    for (a, p), (b, q) in zip(t, t[1:]):
        if x <= b: return p + (q - p) * max(0., x - a) / (b - a)
    return t[-1][1]


def run(k):
    """(rom, gear, first rpm, last rpm, ms, atmosphere psi, psi stronger, psi per %, lag s, target table times)"""
    name, gear, rpm, top, ms, atm, hold, slope, tau, part = k; rom = bytearray(W.M.ROMS[name])
    if part != 1: cells(rom, 'Target Boost_', lambda v: v * part)
    a = atm * PSI; s = {'p': 0., 'rpm': float(rpm)}
    st = lambda pedal: dict(rpm=s['rpm'], pedal=pedal, map=(s['p'] + atm) * PSI, maf=volts(name, min(430., .095 * (s['p'] + atm) * s['rpm'] / 60)), speed=SPEED[gear] * s['rpm'] / 1000)
    c = W.Car(name, {**st(1.15), 'map': 500., 'maf': 1.75}, gear=gear, rom=bytes(rom), force={**HEALTHY_NET, 0x6354: 90., 0x6898: a, 0x689C: a}); [c.e.put(x, 1, 0) for x in HEALTHY_NET]; c.drive(15000); t0 = c.t; duty = [75.]; L = []

    def each(_, t):
        if t % 10: return
        duty.append(c.f(0x5C98)); duty[:] = duty[-8:]                       # 0.08 s in valve and hose: assumed
        s['rpm'] = min(float(top), s['rpm'] + RAMP[gear] / 100); goal = max(SPRING, at(HOLD, s['rpm']) + hold + slope * (duty[0] - 60))
        s['p'] += max(-30., min(at(RISE, s['rpm']), (goal - s['p']) / tau)) / 100; c.state(st(4.4))
        L.append(((t - t0) / 1000, s['rpm'], s['p'], c.f(0x5CA4) / PSI, c.f(0x5C98), c.f(0x5CAC), c.f(0x5CB0), c.f(0x5CC4), c.b(0x9707)))
    c.drive(ms, each); hit = next((x for x in L if x[3] > 12 and x[2] >= x[3] - .5), None); codes = [(t, q) for t, q in c.said(t0) if q.startswith('P01')]; e = L[-50:]; m = lambda i: sum(x[i] for x in e) / 50
    r = dict(reached=hit and round(hit[0], 2), rpm=hit and round(hit[1]), over=round(max(x[2] - x[3] for x in L if x[3] > min(12, max(y[3] for y in L) - .5)), 2), top=round(max(x[2] for x in L), 1),
             end=round(m(2) - m(3), 2), target=round(m(3), 1), duty=round(m(4), 1), I=round(m(6), 2), limit=round(m(7), 1), above=round(sum(x[2] + atm > LIMIT for x in L) / 100, 2), codes=codes, bad=dict(c.e.bad))
    return k, r, L


TURBOS = ((0, .55, .35), (3, .55, .35), (-3, .55, .35), (0, .55, .8), (0, .9, .35), (0, .3, .35))
FAULTS = ((0, 0), (1, 0), (0, 1))                                                                                # [9704] speed sensor code, [971C] network code


def pedal(k):
    c = W.Car('20.19e', dict(rpm=3000., pedal=1.15, map=500., maf=1.75, speed=60.), gear=3, force={0x9704: k[0], 0x971C: k[1]}); [c.e.put(a, 1, v) for a, v in ((0x9704, k[0]), (0x971C, k[1]))]; c.drive(6000); o = {}
    for r in (4800., 5200., 5400., 5600., 5800., 6200.): c.state(dict(rpm=r, pedal=4.4, map=1500., maf=volts('20.19e', 240.), speed=r / 50)); c.drive(600); o[r] = round(c.f(0x64D8))
    return k, o


if __name__ == '__main__':
    J = [(n, g, 3000 if g == 3 else 2800, 6000 if g == 3 else 3700, 5400 if g == 3 else 7000, 14.4, *t, 1) for n in ('20.19c', '20.19e') for g in (3, 5) for t in TURBOS]
    J += [('20.19c', 3, 3000, 4800, 6000, a, 0, .55, .35, q) for a, q in ((14.7, 1), (14.2, 1), (13.5, 1), (14.7, .96), (14.4, .96))]
    with Pool(8) as p: q = p.map_async(pedal, FAULTS); R = p.map(run, J, 1); F = dict(q.get())
    print('rom, gear, rpm from, to, ms, outside psi, turbo (stronger psi, psi per %, lag s), target x | result (reached: s after the pedal; end: psi over the target in the last 0.5 s; above: s over 36.48 psi absolute)')
    for k, r, _ in R: print(*k, '|', ', '.join(f'{a} {b}' for a, b in r.items() if a != 'bad'))
    ok = []; g = lambda n, gear: [(k, r) for k, r, _ in R[:24] if k[0] == n and k[1] == gear]

    def report(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)
    report('T0', not any(r['bad'] for _, r, _ in R), 'every function ran')
    e = g('20.19e', 3) + g('20.19e', 5) + g('20.19c', 5)
    report('T1', all(r['reached'] and r['over'] < 3 and abs(r['end']) < 1 for _, r in e), f"where no code comes the target is reached and held with every turbo: most over {sorted(r['over'] for _, r in e)}, at the end {sorted(r['end'] for _, r in e)}")
    report('T2', not any(r['codes'] for _, r in e), '20.19e in 3rd and 5th, 20.19c in 5th: no pressure code')
    report('T3', sum(bool(r['codes']) for _, r in g('20.19c', 3)) >= 4, f"20.19c in 3rd: P0108 with {sum(bool(r['codes']) for _, r in g('20.19c', 3))} of 6 turbos, first after {[r['codes'][0][0] if r['codes'] else None for _, r in g('20.19c', 3)]} ms")
    x = {k[5:6] + k[9:]: r for k, r, _ in R[24:]}
    report('T4', x[14.7, 1]['codes'] and x[14.2, 1]['codes'] and not x[13.5, 1]['codes'] and not x[14.4, .96]['codes'], f"20.19c in 3rd by outside pressure and target: {[(a, round(r['above'], 2), r['codes'][:1]) for a, r in x.items()]}")
    report('T5', F[0, 0] == dict.fromkeys(F[0, 0], 100) and F[1, 0] == F[0, 1] and F[1, 0][5800.] == 20, f'full pedal as the program reads it, by rpm: healthy {F[0, 0]}, speed sensor or network code {F[1, 0]}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
