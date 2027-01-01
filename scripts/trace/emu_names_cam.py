#!/usr/bin/env python3
"""Row 223: how the cam error becomes valve duty, and what the cam and flap cells with guessed names hold."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 3)
def F(e, a, v): e.write(A(a), 4, T.f2b(v))
def base(R=C, err=0., rpm=3000., hold=40., rate=0., coast=0):
    """Cam control active; err = target minus position, given to both channels."""
    e = mk(R)
    for a, v in ((0x9126, 1), (0x36E8, 1), (0x91B6, 1), (0x85D7, coast), (0x9127, 0), (0x9124, 0), (0x9125, 0)): e.write(A(a), 1, v)
    e.write(A(0x67EC), 2, 60000)
    for a, v in ((0x6368, 90.), (0x6354, 90.), (0x912C, 90.), (0x6364, 30.), (0x6624, rpm), (0x65FC, 0.), (0x924C, 20.), (0x9184, err), (0x9188, err), (0x919C, rate), (0x91A0, rate), (0x9288, hold), (0x928C, hold), (0x92AC, 0.), (0x92B0, 0.)): F(e, a, v)
    e.stub(0x2999C, r0=0)
    return e
def duty(**k):
    e = base(**k); e.call(0x623FE, max_steps=9000); e.steps = 0; e.call(0x61FEA, max_steps=9000)
    return e.read(A(0x91F9), 1), G(e, 0x91E0), G(e, 0x91C4), G(e, 0x91C8)
if __name__ == '__main__':
    sp = ((0x61FEA, 0x62104), (0x623FE, 0x628A8), (0x62F08, 0x630C6), (0xAF6D8, 0xAF8D8), (0xD9E98, 0xD9F90))
    same = [all(R[a:b] == C[a:b] for R in BINS.values()) for a, b in sp]
    t = {n: [duty(R=R, err=x) for x in (-10., -3., 0., 3., 10.)] for n, R in BINS.items()}
    report('V1', all(v == t['20.19c'] for v in t.values()) and all(v[0] == 1 for v in t['20.19c']), f'spans same in the three bins {same}; (active, error part, duty 1, duty 2) for error -10, -3, 0, 3, 10 degrees, hold 40: {t["20.19c"]}')
    r = {rpm: [duty(err=x, rpm=rpm)[1] for x in (-20., -10., -5., -2., 0., 2., 5., 10., 20.)] for rpm in (1000., 3000., 6000.)}
    report('V2', all(all(a <= b for a, b in zip(v, v[1:])) for v in r.values()), f'error part by rpm for error -20 .. 20: {r}')
    h = {x: duty(err=0., hold=x)[2] for x in (24.4, 40., 52.8)}
    report('V3', all(abs(h[x] - x) < .01 for x in h), f'with no error the duty is the hold duty: {h}')
    c = [duty(err=5., coast=k)[1] for k in (0, 1)]; q = [duty(err=5., rate=k)[1] for k in (0., 5., -5.)]
    report('V4', c[0] == c[1] and len(set(q)) == 1, f'pedal pressed / released {c}; second input 0, 5, -5: {q}')
    e = base(err=1.5); o = []
    for k in range(400):
        for a, v in ((0x9230, 20.), (0x9234, 20.), (0x9238, 20.), (0x923C, 20.), (0x9164, 18.5), (0x9168, 18.5), (0x916C, 18.5), (0x9170, 18.5)): F(e, a, v)
        if k == 0:
            for a in (0x9280, 0x9284): F(e, a, 40.)
        for f in (0x623FE, 0x61FEA, 0x62F08): e.steps = 0; e.call(f, max_steps=9000)
        F(e, 0x91E0, G(e, 0x91E0)); o.append(G(e, 0x9288))
    report('V5', o[50] == 40. and o[-1] > 40.05, f'hold duty with a steady 1.5 degree lag at calls 50, 70, 200, 400: {[o[i] for i in (49, 69, 199, 399)]}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
