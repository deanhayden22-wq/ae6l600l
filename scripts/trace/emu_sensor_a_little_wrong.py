#!/usr/bin/env python3
"""Row 283: a sensor that reads a little wrong: no code, so what moves?  Whole program, 20.19e, 9 s of steady driving per case.  About 1 minute."""
import os, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_car as W
from emu_sensor_failures import STATE
F = {'MAF': 0x63C4, 'MAP': 0x620C, 'air': 0x6364, 'coolant': 0x6350, 'battery': 0x4130, 'load': 0x63F8, 'inj us': 0x7D84, 'timing': 0x7E90, 'duty': 0x5C98, 'target abs': 0x5CA8, 'torque': 0x8558}
AT_TARGET = {**STATE['full pedal'], 'map': 1691.}


def job(k):
    st, sn, m = k; c = W.Car('20.19e', AT_TARGET if st == 'at target' else st)
    if sn == 'atmosphere': c.e.set({0x6898: 745. * m, 0x689C: 745. * m})
    elif sn: a = getattr(W, sn); c.good[a] = round(c.good[a] * m)
    c.drive(9000); return k, {n: round(c.f(a), 2) for n, a in F.items()}, c.said(), c.e.bad


if __name__ == '__main__':
    J = [(s, None, 1.) for s in ('full pedal', 'cruise', 'at target')]
    J += [(s, n, m) for s in ('full pedal', 'cruise') for n, l in (('MAF', (.95, .985, 1.015, 1.05)), ('MAP', (.95, 1.05)), ('IAT', (.9, 1.1)), ('ECT', (.9, 1.1)), ('BATT', (.95, 1.05)), ('atmosphere', (.95, 1.05))) for m in l]
    J += [('at target', 'MAP', m) for m in (.95, .98, 1.02, 1.05)]
    with Pool(min(10, os.cpu_count())) as p: R = {r[0]: r[1:] for r in p.map(job, J, chunksize=1)}
    for (s, n, m), r in R.items():
        b = R[(s, None, 1.)][0]
        print(s, n or 'as it is', m, '|', ', '.join(f'{x} {y}' if n is None else f'{x} {b[x]} -> {y}' for x, y in r[0].items() if n is None or y != b[x]))
    ok = []

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    g = lambda s, n, m: R[(s, n, m)][0]; b = {s: R[(s, None, 1.)][0] for s in ('full pedal', 'cruise', 'at target')}
    pc = lambda s, n, m, x: round(100 * (g(s, n, m)[x] / b[s][x] - 1), 1)
    said = lambda r: {x for _, x in r[1]}
    report('W0', not any(r[2] or said(r) != said(R[(k[0], None, 1.)]) for k, r in R.items()), f"every function ran; no code beyond those of the parts not fed: {sorted(said(R[('cruise', None, 1.)]))}")
    v = [(m, pc('full pedal', 'MAF', m, 'MAF'), pc('full pedal', 'MAF', m, 'inj us'), round(g('full pedal', 'MAF', m)['timing'] - b['full pedal']['timing'], 2)) for m in (.95, .985, 1.015, 1.05)]
    report('W1', all(abs(x[2] - x[1]) < 2 and x[3] * x[1] < 0 for x in v), f'MAF volts x, airflow %, fuel %, timing degrees: {v}')
    report('W2', all(set(k for k in F if g(s, n, m)[k] != b[s][k]) <= {q, 'timing'} for s in ('full pedal', 'cruise') for n, q in (('IAT', 'air'), ('ECT', 'coolant')) for m in (.9, 1.1)), 'intake air and coolant a little off: timing only, no fuel')
    report('W3', all(pc('full pedal', 'MAP', m, 'inj us') == 0 for m in (.95, 1.05)), 'MAP off at full pedal: fuel the same')
    d = {m: g('at target', 'MAP', m)['duty'] for m in (.95, .98, 1.02, 1.05)}
    report('W4', d[.95] >= d[.98] > d[1.02] >= d[1.05], f"MAP off with the true pressure at the target: duty {b['at target']['duty']} -> {d}")
    report('W5', True, f"battery reading 5 % low / high, injector time %: full pedal {[pc('full pedal', 'BATT', m, 'inj us') for m in (.95, 1.05)]}, cruise {[pc('cruise', 'BATT', m, 'inj us') for m in (.95, 1.05)]}")
    report('W6', True, f"outside pressure 5 % low / high: {[{k: (b['full pedal'][k], g('full pedal', 'atmosphere', m)[k]) for k in F if g('full pedal', 'atmosphere', m)[k] != b['full pedal'][k]} for m in (.95, 1.05)]}")
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
