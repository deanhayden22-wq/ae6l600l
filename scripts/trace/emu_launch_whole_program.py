#!/usr/bin/env python3
"""A launch in the whole program: pedal down at a standstill, engine speed that answers the fuel cut (item 466)."""
import os, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import log_replay as P


def row(rpm, psi, kmh, ped=100.):
    return {'RPM': rpm, 'MPH': kmh / 1.609344, 'ECT': 194., 'IAT': 86., 'MAF': .095 * (psi + 14.6) * rpm / 60 if ped > 50 else 5., 'Accelerator': ped, 'Throttle': ped, 'ATM(psi)': 14.6, 'mrp': psi if ped > 50 else -9.}


def drive(k):
    """plan: seconds, boost psi, km/h; engine speed: +2500 rpm/s with fuel, -2500 without, never under 900"""
    name, clutch, plan = k; rpm = 900.; F = {0x65D0: clutch, 0x65B4: clutch}
    R = P.Replay(name, row(rpm, 0., 0., 0.), force={**F, 0x65C0: 0, 0x6810: 1, 0x5FC0: 1}); e = R.e; out = []
    for n, (sec, psi, kmh) in enumerate(plan):
        for i in range(round(sec * 100)):
            m = e.b(0x7D80); rpm = max(900., min(7200., rpm + (-25. if m & 15 == 15 else 25.))); o = R.step(row(rpm, psi, kmh), ms=10, parts=1)
            out.append((n, rpm, e.b(0x7D80), o['Timing'], o['FFB'], o['RQTQ'], o['Trgt_Boost'], o['wgdc']))
    return k, out, dict(e.bad)


BOUNCE = ((3., 3., 0.), (1.2, 12., 0.), (1., 5., 0.), (1.6, 5., 12.))
J = [('20.19c', 1, BOUNCE), ('20.19e', 1, BOUNCE), ('20.19e', 0, BOUNCE), ('stock', 1, BOUNCE)]
if __name__ == '__main__':
    with Pool(min(4, os.cpu_count())) as p: res = p.map(drive, J, chunksize=1)
    R = {k[:2]: o for k, o, _ in res}; bad = 0

    def report(n, ok, t):
        global bad; bad += not ok; print(n, 'PASS' if ok else 'FAIL', t, flush=True)
    part = lambda k, n: [x for x in R[k] if x[0] == n]; T = [('20.19c', 1), ('20.19e', 1), ('20.19e', 0)]
    report('W0', not any(b for *_, b in res), 'every function of every list ran')
    hold = {k: [x[1] for x in part(k, 0)[150:]] for k in T}
    report('W1', all(3950 <= min(v) and max(v) <= 4025 for v in hold.values()), f'3 psi, standing: engine speed settles at {({k: (min(v), max(v)) for k, v in hold.items()})} (rom, clutch switch)')
    masks = {x[2] for k in T for x in R[k]}; report('W2', masks == {0, 255}, f'cut values seen in [7D80]: {masks}: all four injectors or none')
    low = {k: (min(x[1] for x in part(k, 1)), {x[2] for x in part(k, 1)[5:]}) for k in T}
    report('W3', all(v[0] < 1600 and v[1] == {255} for v in low.values()), f'12 psi put in and held: the cut never lets go, engine speed falls to {[v[0] for v in low.values()]}')
    report('W4', all({x[2] for x in part(k, 2)[5:60]} == {0} for k in T), 'boost back to 5 psi: fuel returns within 50 ms')
    first = {k: next((x[1] for x in part(k, 3) if x[2]), None) for k in T}
    report('W5', all(v and v >= 6675 for v in first.values()), f'12 km/h: no cut at 4000; first cut at {first}')
    s = next((x[1] for x in R['stock', 1] if x[2]), 0); report('W6', s > 6600, f'stock, standing: first cut at {s} rpm')
    a = part(('20.19e', 1), 0)[150:]; f = lambda i: (round(min(x[i] for x in a), 1), round(max(x[i] for x in a), 1))
    report('W7', f(3)[1] - f(3)[0] < 1, f'while it bounces (20.19e, 3 psi): timing {f(3)}, mixture {f(4)}, torque request {f(5)}, boost target {f(6)}, duty {f(7)}')
    print('ALL PASS 8' if not bad else f'FAILED {bad}'); sys.exit(bool(bad))
