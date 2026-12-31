#!/usr/bin/env python3
"""Row 282: a sensor that drops out for a moment and comes back.  Whole program, 20.19e, warm engine, 65 s of steady driving, drop-out, 3 s after.  About 3 minutes."""
import os, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_car as W
SENS = {'MAP': W.MAP, 'MAF': W.MAF, 'coolant': W.ECT, 'intake air': W.IAT, 'plate 1': W.PLATE1, 'plate 2': W.PLATE2, 'pedal 1': W.PEDAL1, 'pedal 2': W.PEDAL2, 'knock': W.KNOCK, 'battery': W.BATT}
F = {'plate': 0x62DC, 'load': 0x63F8, 'timing': 0x7E90, 'FBKC': 0x81F0, 'duty': 0x5C98, 'torque': 0x8558, 'inj us': 0x7D84}


def job(k):
    st, sn, ms, v = k; c = W.Car('20.19e', st, force={0x6354: 90.}); c.drive(65000); b = {n: c.f(a) for n, a in F.items()}; lo = dict(b); hi = dict(b); back = {}
    t0 = c.t; n = {'no fuel': 0, 'motor off': 0}; c.fault({SENS[sn]: v})

    def each(c, t):
        if t - t0 == ms: c.fault({})
        for x, a in F.items():
            y = c.f(a); lo[x] = min(lo[x], y); hi[x] = max(hi[x], y)
            if abs(y - b[x]) > max(.3, abs(b[x]) * .05): back[x] = t - t0
        n['no fuel'] += c.f(0x7D84) < 1500 and b['inj us'] > 1600; n['motor off'] += c.b(0x973A)
    c.drive(ms + 3000, each)
    return k, {x: (round(b[x], 1), round(lo[x], 1), round(hi[x], 1), back[x]) for x in back}, n, c.said(t0), c.e.bad


if __name__ == '__main__':
    fp, cr = 'full pedal', 'cruise'
    J = [(fp, s, ms, 0) for s in SENS for ms in (20, 400)] + [(fp, s, 100, 0) for s in ('MAP', 'MAF', 'plate 1', 'pedal 1')]
    J += [(fp, 'plate 1', 28, 0), (fp, 'plate 2', 28, 0), (fp, 'MAF', 100, 65535), (fp, 'MAP', 100, 65535), (cr, 'MAP', 20, 0), (cr, 'MAF', 400, 0), (cr, 'plate 1', 100, 0), (cr, 'pedal 1', 400, 0)]
    with Pool(min(10, os.cpu_count())) as p: R = {r[0]: r[1:] for r in p.map(job, J, chunksize=1)}
    print('state, sensor, ms, count | value: (before, lowest, highest, ms until within 5 %) | ms | codes')
    for k, r in R.items(): print(*k, '|', *r[:3])
    ok = []

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    g = lambda s, ms, v=0, st=fp: R[(st, s, ms, v)]
    report('L0', not any(r[3] for r in R.values()), 'every function ran')
    m = [g('MAP', x) for x in (20, 100, 400)]
    report('L1', all(not r[2] and r[1]['no fuel'] >= 15 and r[0]['inj us'][2] > 1.4 * r[0]['inj us'][0] and r[0]['inj us'][3] > 1000 for r in m),
           f"MAP drop-out, no code: no fuel for {[r[1]['no fuel'] for r in m]} ms, then up to {[round(r[0]['inj us'][2] / r[0]['inj us'][0], 2) for r in m]} times the fuel, back within 5 % after {[r[0]['inj us'][3] for r in m]} ms")
    m = [g('MAF', x) for x in (20, 100, 400)]
    report('L2', all(not r[2] and r[0]['inj us'][1] < .9 * r[0]['inj us'][0] and r[0]['timing'][2] > r[0]['timing'][0] + 2 for r in m),
           f"MAF drop-out, no code: injector time down to {[r[0]['inj us'][1] for r in m]} us from {m[0][0]['inj us'][0]}, timing up to {[r[0]['timing'][2] for r in m]} from {m[0][0]['timing'][0]}")
    report('L3', all(not g(s, 20)[2] and g(s, 28)[1]['motor off'] > 2900 for s in ('plate 1', 'plate 2')), 'plate sensor: 20 ms nothing, 28 ms = code, motor off and it stays off')
    report('L4', not g('pedal 1', 100)[2] and g('pedal 1', 100)[0]['torque'][1] < 60 and g('pedal 1', 400)[2] and g('pedal 1', 400)[0]['torque'][3] >= 3390, 'pedal sensor 1: 100 ms = torque dip, no code; 400 ms = code, stays')
    report('L5', all(not g(s, x)[2] and not g(s, 20)[0] for s in ('coolant', 'intake air') for x in (20, 400)) and all(not g('knock', x)[0] and not g('knock', x)[2] for x in (20, 400)), 'coolant, intake air: 20 ms nothing, 400 ms only timing; knock: nothing')
    report('L6', g('battery', 400)[0].keys() == {'inj us'}, f"battery reading: only the dead time, {g('battery', 400)[0]['inj us']}")
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
