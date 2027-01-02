#!/usr/bin/env python3
"""Row 1825: the highest boost of the newest 20.19g against 20.19f, 2nd to 4th gear, whole program with the turbo model of item 478 (emu_boost_loop_whole_program.py).
pedal  full (4.4 V) and half (2.0 V = 51 %), where the newest file opens the throttle most, 6 to 7 points further
turbo  as logged, and one that holds 3 psi more at the same duty
plate  at half pedal the plate takes pressure away: manifold = turbo side x PL(plate).  PL is a guess through item 998 (5 points more plate = 23 % more load at 18 to 30 %, 4.4 % at 40 to 50 %); with PL = 1 it would be the upper end
The true air is given in the volts of 20.19f's curve to both files.   highest_boost_19g.py [workers]"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_hot_air_full_pedal as P, files_19g
W, B, PSI, ATM, at = P.W, P.B, P.PSI, P.ATM, P.at; files_19g.put(W.M.ROMS, B.W.M.ROMS); N = ('20.19f', '20.19g newest'); LIMIT = 36.48 - ATM
GEAR = {2: (13., 13.5), 3: (5.5, 20.), 4: (3.3, 27.)}                    # rpm per 10 ms at full pedal, km/h per 1000 rpm
PL = [(0., .3), (20., .5), (30., .72), (40., .85), (45., .9), (50., .94), (60., .98), (75., 1.), (100., 1.)]


def pull(k):
    n, g, ped, more = k; up, kmh = GEAR[g]; up *= 1. if ped > 4 else .6; s = dict(p=0., m=0., rpm=2200.); d = [75.]; L = []
    st = lambda q: dict(rpm=s['rpm'], pedal=q, map=(s['m'] + ATM) * PSI, maf=B.volts('20.19f', min(430., .095 * (s['m'] + ATM) * s['rpm'] / 60)), speed=kmh * s['rpm'] / 1000)
    c = W.Car(n, {**st(1.15), 'map': 500., 'maf': 1.75}, gear=g, force={**B.HEALTHY_NET, 0x6354: 90., 0x6364: 27., 0x6898: ATM * PSI, 0x689C: ATM * PSI}); [c.e.put(x, 1, 0) for x in B.HEALTHY_NET]; c.drive(15000); t0 = c.t

    def f(_, t):
        if t % 10: return
        d.append(c.f(0x5C98)); d[:] = d[-8:]; s['rpm'] = min(6400., s['rpm'] + up); goal = at(B.HOLD, s['rpm']) + more + .55 * (d[0] - 60)
        s['p'] += max(-30., min(at(B.RISE, s['rpm']), (goal - s['p']) / .35)) / 100; s['m'] = (s['p'] + ATM) * at(PL, c.f(0x62DC)) - ATM; c.state(st(ped))
        L.append((s['rpm'], s['m'], c.f(0x5CA4) / PSI, c.f(0x5C98), c.f(0x8CE0), c.f(0x7E90), c.f(0x62DC)))
    c.drive(int(4200 / up * 10) + 600, f); return k, L, sorted({q for _, q in c.said(t0)}), dict(c.e.bad)


def main():
    w = int(sys.argv[1]) if len(sys.argv) > 1 else 5; J = [(n, g, v, h) for g in (4, 3, 2) for v in (2.0, 4.4) for h in (0., 3.) for n in N]; ok = []
    with Pool(w) as p: R = {z[0]: z[1:] for z in p.map(pull, J, 1)}
    print('gear, pedal, turbo | highest boost psi (at rpm) 20.19f, newest 20.19g | s over the P0108 limit %.1f psi | boost at 3000, 3600, 4200, 5000 rpm, f then g | plate asked at 3600 | lowest duty after the peak | codes' % LIMIT)
    for g in (2, 3, 4):
        for v in (4.4, 2.0):
            for h in (0., 3.):
                a, b = (R[n, g, v, h] for n in N); top = lambda L: max((x[1], x[0]) for x in L); at_ = lambda L, r, i: next((x[i] for x in L if x[0] >= r), float('nan'))
                print(f"   {g}, {'full' if v > 4 else 'half'}, {'+%g psi' % h if h else 'as logged'} |", *['%.1f (%d)' % top(x[0]) for x in (a, b)], '|', *['%.2f' % (sum(y[1] > LIMIT for y in x[0]) / 100) for x in (a, b)], '|', *['/'.join('%.1f' % at_(x[0], r, 1) for x in (a, b)) for r in (3000, 3600, 4200, 5000)], '|', '/'.join('%.0f' % at_(x[0], 3600, 4) for x in (a, b)), '|', '/'.join('%.0f' % min(y[3] for y in x[0][max(range(len(x[0])), key=lambda i: x[0][i][1]):]) for x in (a, b)), '|', a[1], b[1])
    def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)
    D = lambda v: max(abs(max(x[1] for x in R[N[0], g, v, h][0]) - max(x[1] for x in R[N[1], g, v, h][0])) for g in GEAR for h in (0., 3.))
    say('B0', not any(x[2] for x in R.values()), 'every function ran'); say('B1', D(4.4) < .1, 'full pedal: highest boost of the two files differs by %.2f psi at most' % D(4.4)); T = lambda n, g, v, h: max(x[1] for x in R[n, g, v, h][0]); say('B2', all(T(N[1], g, 2.0, h) <= T(N[1], g, 4.4, h) for g in GEAR for h in (0., 3.)), 'half pedal: up to %.2f psi higher in the newest file, never over the same pull at full pedal' % D(2.0))
    say('B3', all(R[N[0], g, v, h][1] == R[N[1], g, v, h][1] for g in GEAR for v in (2.0, 4.4) for h in (0., 3.)), 'the same codes')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return not all(ok)


if __name__ == '__main__': sys.exit(main())
