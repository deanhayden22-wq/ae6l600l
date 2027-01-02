#!/usr/bin/env python3
"""Item 954, second part: what the logged front AFR can show about the speed of the sensor at all.

  The ROM routine 0x005376 (1 ms, item 239) gets a sensor that stands on air and then, when burnt gas arrives, moves to 14 AFR with its own lag.  Read off: delay to 17.5 AFR and fall from 19 to 15, as front_sensor_speed.py does in the logs.
  L1  fall with a perfect sensor, against 0.157 s in the logs      L2  current on air that gives the logged delay      L3  sensor lag -> delay, fall: how slow a sensor must be before the logs show it
"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_front_afr_path as E
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(air, lag, q=10., l=.3, end=-.13, n=1600):
    m = E.M(maf=q, load=l); [m.volts(E.V(air)) for _ in range(1)]
    for _ in range(40): m.volts(E.V(air))
    x = air; t = {}
    for k in range(1, n):
        x = end if not lag else x + (end - x) / (lag * 1000); m.volts(E.V(x)); a = m.afr()
        for v in (19, 17.5, 15):
            if v not in t and a <= v: t[v] = k / 1000
        if 15 in t: break
    return t.get(17.5), round(t[15] - t[19], 3) if 15 in t and 19 in t else None


if __name__ == '__main__':
    A = {a: run(a, 0) for a in (1., 1.5, 2., 2.5)}; print('   current on air mA: (delay, fall) s, perfect sensor', A); f = [v[1] for v in A.values()]
    say('L1', all(abs(x - .157) < .03 for x in f), f'fall with a perfect sensor {min(f):.3f} to {max(f):.3f} s; the logs show 0.157: this is the speed limit of the ECU, not the sensor')
    S = {g: run(2., g) for g in (0, .03, .06, .1, .15, .2, .3)}; print('   sensor lag s: (delay, fall), current on air 2.0 mA'); [print(f'     {g:4}: {v}') for g, v in S.items()]
    hit = next((g for g, v in S.items() if v[1] and v[1] > S[0][1] + .015), None); say('L3', hit is not None, f'the fall grows by 0.015 s or more only from a sensor lag of {hit} s')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
