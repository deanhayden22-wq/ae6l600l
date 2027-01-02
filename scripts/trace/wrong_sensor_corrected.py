#!/usr/bin/env python3
"""Plan row 1934: a sensor reads a little wrong WITH the front oxygen sensor correcting, newest 20.19g.  How much does closed loop hide, what shows in AFC and AFL, and what is left at boost?
Whole program with the engine model of item 480 (true mixture = true air / fuel injected; front sensor with delay and lag), made exact for the injector dead time: the injector has the true one, the ECU takes the one of its readings.
Trims settle with right sensors, then the sensor goes wrong: 60 s at 10 g/s, 60 s at 28 g/s, 60 s at 43 g/s, then 6 s at 3300 rpm / load 1.5 (open loop).

    python3 scripts/trace/wrong_sensor_corrected.py [workers] [case ...]        about 15 minutes on 5 processes
    python3 scripts/trace/wrong_sensor_corrected.py read FILE                the checks again on a saved output"""
import json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import defs, files_19g, whole_car as W, emu_fuel_learning_maf as FL
files_19g.put(W.M.ROMS); NEW = '20.19g newest'; LAT = defs.load().get('Injector Latency_')
CASES = {'right': None, 'airflow 5 % low': ('MAF', .95), 'airflow 2 % low': ('MAF', .98), 'airflow 2 % high': ('MAF', 1.02), 'airflow 5 % high': ('MAF', 1.05), 'battery 0.5 V low': (W.BATT, 13.5 / 14), 'battery 0.5 V high': (W.BATT, 14.5 / 14),
         'pressure 5 % low': (W.MAP, .95), 'pressure 5 % high': (W.MAP, 1.05), 'intake air hot': (W.IAT, .9), 'intake air cold': (W.IAT, 1.1), 'coolant hot': (W.ECT, .85), 'coolant cold': (W.ECT, 1.15)}
BOOST = (3300, 1.5); PLACES = (('10 g/s', (2000, .3)), ('28 g/s', (2800, .6)), ('boost before 40 g/s was driven', BOOST), ('43 g/s', (4000, .65)), ('boost after', BOOST))
OWN = {(2000, .3): 1.012, (2800, .6): 1., (4000, .65): 1.055, BOOST: 1.023}       # air of the model against the ECU's own load sum at each place, so that right sensors give trims near 0 everywhere


class Car(FL.Fuel):
    wrong = dead = None
    def inputs(s, st):
        d = super().inputs(st)
        if s.wrong and s.wrong[0] in d: d[s.wrong[0]] = round(d[s.wrong[0]] * s.wrong[1])
        return d
    def go_wrong(s, w, at):
        if w and w[0] == 'MAF': s.err = w[1]
        elif w:
            s.wrong = w
            if w[0] in (W.BATT, W.IAT, W.ECT): s.good[w[0]] = round(s.good[w[0]] * w[1])
        s.go(*at)
    def exhaust(s):
        full = s.f(0x7D84); pw = s.f(0x7D94)
        if s.dead and pw > 200: pw = full - s.dead
        g = s.true * s.rpm / 60; s.pipe.append(OWN[int(s.rpm), s.true] * s.true * 4916 * s.f(0x7BC4) * s.flex / pw if pw > 200 else 1.3)
        while len(s.pipe) > 60 + 1500 / g: s.out = s.pipe.popleft(); s.lam += (s.out - s.lam) / 60
        s.hold(0x653C, 4, FL.bits(max(.7, min(2., s.lam))))


def dead_time(rom, v):
    """us at battery voltage v, straight between the cells; the three pressure rows are alike in this file"""
    X, T = [6.5, 9., 11.5, 14., 16.5], LAT.read(rom); assert T[0] == T[1] == T[2]; i = max(0, min(3, sum(x <= v for x in X) - 1)); return 1000 * (T[0][i] + (T[0][i + 1] - T[0][i]) * (v - X[i]) / (X[i + 1] - X[i]))


def run(k):
    c = Car(NEW, *PLACES[1][1]); c.run(14000); c.flex *= 1 / c.f(0x7310) / c.out; c.run(20000); c.dead = dead_time(c.rom, c.f(0x4130)); out = {'dead time, table and ECU': (c.dead, c.f(0x7D84) - c.f(0x7D94))}; c.go_wrong(CASES[k], PLACES[0][1]); A = []
    for n, at in PLACES:
        c.go(*at); A = []; c.run(6000 if at == BOOST else 60000, lambda cc, t: A.append((*cc.trims(), cc.lam, 1 / cc.f(0x7310), cc.f(0x7E90), cc.f(0x63F8), cc.b(0x7448), cc.f(0x5C98))) if cc.t % 50 == 0 else None)
        B = A[-20:] if at == BOOST else A[-200:]; out[n] = [round(sum(x[i] for x in B) / len(B), 4) for i in range(8)]; out[n + ' after 5 s'] = [round(x, 4) for x in A[99][:3]]
    out['reads'] = [round(c.f(a), 2) for a in (0x6350, 0x6364, 0x4130, 0x620C)]; out['learned'] = c.learned(); out['codes'] = sorted({x for _, x in c.said()}); return k, out


def checks(R):
    b = R['right']; d = lambda k, n, i: R[k][n][i] - b[n][i]; mix = lambda k, n: 100 * (R[k][n][2] / b[n][2] - 1); ok = []; CRUISE = ('10 g/s', '28 g/s', '43 g/s'); B1, B2 = 'boost before 40 g/s was driven', 'boost after'
    for k in R:
        print('   %-18s ' % k + ' | '.join('%s: AFC %+.1f AFL %+.1f mixture %+.1f %% timing %+.1f' % (n, d(k, n, 0), d(k, n, 1), mix(k, n), d(k, n, 4)) for n in (*CRUISE, B1, B2)))
    say = lambda n, g, t: (ok.append(bool(g)), print(n, 'PASS' if g else 'FAIL', t)); sumof = lambda k: [round(d(k, n, 0) + d(k, n, 1), 1) for n in CRUISE]; air = [k for k in R if 'airflow' in k]
    say('C1', all(abs(mix(k, n)) < .1 for k in R for n in CRUISE), 'cruise, closed loop: the true mixture is the same within 0.1 % with every wrong sensor')
    say('C2', all(abs(100 * (R[k][n + ' after 5 s'][2] / b[n + ' after 5 s'][2] - 1)) < .15 for k in R for n in CRUISE), 'and that is so 5 s after a change of place')
    say('T1', all(max(sumof(k)) - min(sumof(k)) < .6 for k in air), 'airflow wrong: AFC + AFL move by the same in all three ranges: ' + str({k: sumof(k) for k in air}))
    say('T2', abs(sumof('battery 0.5 V low')[0]) > 1.5 * abs(sumof('battery 0.5 V low')[2]), 'battery reading wrong: most at low airflow: ' + str({k: sumof(k) for k in R if 'battery' in k}))
    say('T3', all(abs(x) < 1.3 for k in R if k.split()[0] in ('pressure', 'intake', 'coolant') for x in sumof(k)), 'pressure, intake air and coolant wrong: trims move by 1.2 % at most')
    say('B1', all(abs(mix(k, B1)) > 2 for k in air) and abs(mix('airflow 5 % low', B1)) > 5, 'boost before the top range has learned: all of the airflow error is in the mixture: ' + str({k: round(mix(k, B1), 1) for k in air}))
    say('B2', all(abs(mix(k, B2)) < 2.1 for k in R), 'boost after 60 s at 43 g/s: what is left: ' + str({k: round(mix(k, B2), 1) for k in air}))
    say('N1', all(R[k]['codes'] == b['codes'] for k in R), 'no code that is not there with right sensors'); print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return all(ok)


if __name__ == '__main__':
    if sys.argv[1:2] == ['read']: sys.exit(not checks({l.split(' {', 1)[0]: json.loads('{' + l.split(' {', 1)[1]) for l in open(sys.argv[2]) if ' {' in l}))
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 5; K = sys.argv[2:] or list(CASES); R = {}
    with get_context('fork').Pool(n) as p:
        for k, o in p.imap_unordered(run, K, 1): R[k] = o; print(k, json.dumps(o), flush=True)
    if len(R) == len(CASES): sys.exit(not checks(R))
