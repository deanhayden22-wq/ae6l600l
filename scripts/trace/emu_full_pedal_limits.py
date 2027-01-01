#!/usr/bin/env python3
"""Full pedal: which number sets torque request, boost target, duty, fuel and timing, by rpm and gear (item 465).
Two states at each rpm: boost at its target, and boost 5 psi short of it.  One table at a time is moved in a copy of the ROM;
the outputs that move with it are the ones it sets."""
import os, struct, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_editor_limits as M, log_replay as P, defs
D = defs.load()
RPM = [2000., 2400., 2800., 3200., 3600., 4000., 4400., 4800., 5200., 5600., 6000., 6200., 6400., 6600., 6800.]
SPEED = {2: 14., 3: 20., 4: 27., 5: 35.}                    # km/h per 1000 rpm, about; only the 1st-gear compensation looks at speed


def cells(rom, name, f):
    t = D.get(name); w = t.byte_length // t.n_cells; c = {1: 'B', 2: '>H'}[w]
    for a in range(t.address, t.address + t.byte_length, w):
        rom[a:a + w] = struct.pack(c, max(0, min(256 ** w - 1, round(f(struct.unpack(c, rom[a:a + w])[0])))))


up = lambda *names, k=1.02, add=0: (lambda r: [cells(r, n, lambda v: v * k + add) for n in names])
CHANGE = {
    'base': lambda r: None,
    'Torque Limit A': lambda r: cells(r, 'Requested Torque Limit A (Per Gear/Engine Speed)', lambda v: 64000),
    'Sport map': up('Requested Torque (Accelerator Pedal) SI-DRIVE Sport'),
    'Target Boost': up('Target Boost_', k=1.01),
    'Initial WGDC': up('Initial Wastegate Duty_', k=.96),
    'Max WGDC': up('Max Wastegate Duty_', k=.9),
    'OL fuel map': up('Primary Open Loop Fueling (KCA Alternate Mode)', k=1, add=3),
    'Base Timing': up('Base Timing Primary Cruise', 'Base Timing Primary Non-Cruise', k=1, add=3),
    'Knock Advance': up('Knock Correction Advance Max Cruise', 'Knock Correction Advance Max Non-Cruise', k=1, add=3),
}
OUT = {'RQTQ': .5, 'Trgt_Boost': .05, 'wgdc': .7, 'FFB': .03, 'Timing': .3}


def row(gear, rpm, psi): return {'RPM': rpm, 'MPH': SPEED[gear] * rpm / 1609.344, 'ECT': 194., 'IAT': 86., 'MAF': .095 * (psi + 14.6) * rpm / 60, 'Accelerator': 100., 'Throttle': 100., 'ATM(psi)': 14.6, 'mrp': psi}


def job(k):
    name, gear, what = k; rom = bytearray(M.ROMS[name]); CHANGE[what](rom); out = {}
    R = P.Replay(name, row(gear, 2000., 5.), rom=bytes(rom), warm=33000, force={0x6810: gear, 0x5FC0: gear}); psi = 5.
    for rpm in RPM:
        for short in (5., 0.):
            for i in range(25):
                o = R.step(row(gear, rpm, max(0., psi))); psi = o['Trgt_Boost'] - short
            out[rpm, short] = {q: round(o[q], 2) for q in OUT} | {'cut': R.e.b(0x7D80), 'limit': round(R.e.f(0x5CC4), 1), 'load': round(o['load'], 2)}
    return k, out, dict(R.e.bad)


if __name__ == '__main__':
    N = ('20.19c', '20.19e'); J = [(n, g, w) for n in N for g in SPEED for w in CHANGE if g in (3, 4) or w == 'base']
    with Pool(min(10, os.cpu_count())) as p: res = p.map(job, J, chunksize=1)
    R = {k: v for k, v, _ in res}; bad = 0
    who = lambda n, g, k, q: [w for w in CHANGE if abs(R[n, g, w][k][q] - R[n, g, 'base'][k][q]) > OUT[q]]

    def report(n, ok, t):
        global bad; bad += not ok; print(n, 'PASS' if ok else 'FAIL', t, flush=True)
    lines = []
    for n in N:
        for g in (3, 4):
            lines += ['', f'### {n}, {"2nd and 3rd" if g == 3 else "4th and 5th"} gear', '', '| rpm | torque request | boost target, psi | duty at target | duty 5 psi short | mixture, AFR | timing | request set by | duty 5 psi short set by |', '|---|---|---|---|---|---|---|---|---|']
            for rpm in RPM:
                a, s = R[n, g, 'base'][rpm, 0.], R[n, g, 'base'][rpm, 5.]; w = [x for x in who(n, g, (rpm, 5.), 'wgdc') if 'WGDC' in x]; q = who(n, g, (rpm, 0.), 'RQTQ')
                held = 'cap 80' if s['limit'] > 79.9 and s['wgdc'] > 79.9 else 'Max WGDC' if s['wgdc'] > s['limit'] - .15 else 'Initial WGDC + boost error'
                lines.append(f"| {rpm:.0f} | {a['RQTQ']:.0f} | {a['Trgt_Boost']:.1f} | {a['wgdc']:.0f} | {s['wgdc']:.0f} | {a['FFB']:.1f} | {a['Timing']:.0f} | {'fuel cut' if a['cut'] else ' = '.join(q) or 'Sport map = Limit A'} | {held} |")
    print('\n'.join(lines))
    b = lambda n, g, r, s=0.: R[n, g, 'base'][r, s]
    report('F1', not any(x for *_, x in res), 'every function of every list ran')
    report('F2', all(b(n, 2, r, s) == b(n, 3, r, s) and b(n, 4, r, s) == b(n, 5, r, s) for n in N for r in RPM for s in (0., 5.)), 'gear 2 as 3, gear 5 as 4')
    report('F3', all('Sport map' in who(n, 3, (r, 0.), 'RQTQ') and who(n, 4, (r, 0.), 'RQTQ') == ['Torque Limit A'] for n in N for r in RPM if r <= 6000), 'up to 6000 rpm the Sport map sets the request in 3rd, "Requested Torque Limit A" in 4th')
    report('F4', all(b(n, g, r)['cut'] == (255 if r >= 6800 else 0) for n in N for g in SPEED for r in RPM), 'fuel cut only at 6800 rpm of the points tried')
    report('F6', all(who(n, g, (r, 0.), 'FFB')[-1:] == ['OL fuel map'] and {'Base Timing', 'Knock Advance'} <= set(who(n, g, (r, 0.), 'Timing')) and 'Target Boost' in who(n, g, (r, 0.), 'Trgt_Boost') for n in N for g in (3, 4) for r in RPM), 'everywhere: mixture from the open-loop map, timing from base timing + knock advance, target from Target Boost_')
    report('F5', b('20.19c', 3, 6200.)['RQTQ'] < 230 and b('20.19e', 3, 6200.)['RQTQ'] > 340, f"6200 rpm, 3rd: request {b('20.19c', 3, 6200.)['RQTQ']} / {b('20.19e', 3, 6200.)['RQTQ']}, boost target {b('20.19c', 3, 6200.)['Trgt_Boost']} / {b('20.19e', 3, 6200.)['Trgt_Boost']} psi (20.19c / 20.19e)")
    print('ALL PASS 6' if not bad else f'FAILED {bad}'); sys.exit(bool(bad))
