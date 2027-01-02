#!/usr/bin/env python3
"""Plan row 930, item 1128: the engine stalls at 50 km/h and is started again, by the starter or by letting the clutch out, against the same stall at a standstill.

Whole program of 20.19c (and stock), warm engine, pedal up, clutch pressed.  Engine speed, pressure and airflow are given from outside: 800 rpm, 400, 0 for 2 s, then either 190 rpm for 0.8 s (starter) or straight to 1300 (clutch).
The engine does not answer to fuel here; what is shown is what the ECU asks for.  The cells [726C] (stalled) and [65F6] run free, the others of emu P.NORMAL stay held.
  C1 control: the stall is seen   C2 fuel   C3 a start by the clutch   C4 timing and plate   C5 codes   C6 pedal down while it turns   C7 stock the same   L1 the logs: lowest engine speed while rolling"""
import csv, glob, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import whole_car as W
from emu_knock_whole_program import volts
N = '20.19c'
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []


def car(speed, cool=90., name=N):
    c = W.Car(name, dict(rpm=800., pedal=.95, map=260., maf=volts(name, 3.8), speed=speed), gear=3 if speed else 0, force={0x6354: cool, 0x6350: cool, 0x4144: cool}); c.speed = speed; c.name = name
    c.e.free(0x726C, 0x65F6); flag(c, 0x65D0, 1); return c


def flag(c, a, v): c.e.c.flen[a] = 1; c.e.c.fval[a] = v; c.e.put(a, 1, v)


def go(c, rpm, mm, g, ms, each=None, pedal=.95, speed=None):
    flag(c, 0x415C, int(rpm < 30)); c.state(dict(rpm=max(rpm, .0), pedal=pedal, map=mm, maf=volts(c.name, g), speed=c.speed if speed is None else speed)); c.drive(ms, each)


def see(c): return dict(stall=c.b(0x726C), kind=c.b(0x72A1), cut=c.b(0x7D80) & 15, pulse=round(c.f(0x7D94)), timing=round(c.f(0x7E90), 1), plate=round(c.f(0x8CE0), 1), ffb=round(c.f(0x7310), 2), idle=round(c.f(0x895C)), hold=c.b(0x6620), pump=round(c.f(0x7FBC), 1), said=[x for x in c.said(0)])


def one(k):
    name, sp, how, ped = k; c = car(sp, name=name); go(c, 800., 260., 3.8, 5000); a = see(c); go(c, 400., 400., 3., 200); go(c, 0., 745., .5, 2000); z = see(c); t0 = c.t; first = [None]; L = []
    def each(cc, t):
        if first[0] is None and cc.f(0x7D94) != p0: first[0] = t - t0
        if (t - t0) % 100 == 0: L.append((t - t0, round(cc.f(0x7D94)), round(cc.f(0x7E90), 1), round(cc.f(0x8CE0), 1), cc.b(0x726C)))
    p0 = c.f(0x7D94)
    if how == 'starter': go(c, 190., 690., 3., 800, each, ped)
    go(c, 1300., 330., 7., 6000, each, ped); return k, a, z, first[0], L, sorted({x[1] for x in c.said(t0)} - {x[1] for x in a['said']}), dict(c.e.bad)


def low(f):
    m = None; P = None
    try:
        for q in csv.DictReader(open(f, errors='replace')):
            try: x = float(q['time']), float(q['RPM']), float(q['MPH'])
            except Exception: continue
            if x[2] > 5 and x[1] > 0 and P and 0 < x[0] - P[0] < 1 and (m is None or x[1] < m[0]): m = x[1], x[2], f[len(LOGS):]
            P = x
    except Exception: pass
    return m


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


if __name__ == '__main__':
    K = [('20.19c', 0., 'starter', .95), ('20.19c', 50., 'starter', .95), ('20.19c', 50., 'clutch', .95), ('20.19c', 50., 'clutch', 2.), ('20.19c', 0., 'starter', 2.), ('stock', 50., 'starter', .95), ('stock', 0., 'starter', .95)]
    with Pool(7) as p: R = {r[0]: r[1:] for r in p.map(one, K, 1)}; G = [x for x in p.map(low, sorted(glob.glob(LOGS + '*20.*/log[0-9]*.csv')), 2) if x]
    for k in K:
        a, z, f, L, s, b = R[k]; print('  ', *k, '| idle', a['pulse'], a['timing'], a['plate'], '| stalled', z['stall'], 'kind', z['kind'], 'plate', z['plate'], '| first new pulse after', f, 'ms | codes', s, b or '')
        print('       ms, pulse us, timing, plate, stalled:', *[x for x in L if x[0] in (100, 300, 500, 700, 900, 1000, 1200, 1500, 2000, 3000, 5000, 6000)])
    A, B, C, D, E, S, S0 = (R[k] for k in K); col = lambda r, i: [x[i] for x in r[3]]
    say('C1', all(r[1]['stall'] == 1 and r[1]['kind'] == 2 for r in R.values()) and all(x[4] == 0 for r in R.values() for x in r[3][-30:]), 'the stall is seen in every run ([726C] = 1, kind of start [72A1] = 2) and ends when the engine turns')
    d = max(abs(x - y) for x, y in zip(col(A, 1), col(B, 1))); say('C2', d <= 8, f'starter: every pulse at 50 km/h within {d} us of the one at a standstill; first after {A[2]} and {B[2]} ms')
    say('C3', C[2] is not None and C[2] < 150, f'clutch: first new pulse {C[2]} ms after the engine turns; pulses {C[3][0][1]}, {C[3][4][1]}, {C[3][19][1]}, {C[3][-1][1]} us at 0.1, 0.5, 2 and 6 s, against {C[0]["pulse"]} at idle before')
    say('C4', max(col(B, 2)) - min(col(B, 2)) < 1.5, f'timing {min(col(B, 2))} to {max(col(B, 2))} while rolling, {min(col(A, 2))} to {max(col(A, 2))} at a standstill; plate {min(col(B, 3))} to {max(col(B, 3))} and {min(col(A, 3))} to {max(col(A, 3))}')
    say('C5', set(B[4]) <= set(A[4]) and set(C[4]) <= set(A[4]) | {'P0616'}, f'codes after the stall: standstill {A[4]}, rolling {B[4]}, clutch {C[4]} (all from inputs the model does not move)')
    say('C6', D[3][-1][3] > C[3][-1][3] + 3 and min(col(D, 1)) > 500, f'pedal down while it turns: plate {D[3][-1][3]} instead of {C[3][-1][3]}, pulses never under {min(col(D, 1))} us: no cut, no hold')
    d = max(abs(x - y) for x, y in zip(col(S, 1), col(S0, 1))); say('C7', d <= 8, f'stock: rolling and standing within {d} us of each other too')
    m = sorted(G)[:3]; say('L1', len(G) > 50 and m[0][0] > 300, f'{len(G)} logs: lowest engine speed above 5 mph ' + '; '.join('%.0f rpm at %.0f mph (%s)' % x for x in m))
    print('ALL PASS' if all(OK) else 'NOT ALL PASS', len(OK)); sys.exit(not all(OK))
