#!/usr/bin/env python3
"""Row 280: one sensor input at 0 V or 5 V at a time, the whole program running (20.19e, 20.19c, stock): which code, after how long, and what changes.
Converter words are what the program is given; the throttle plate follows the motor target.  About 1 minute."""
import os, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import fast_emu as Q, log_replay as P, emu_editor_limits as M
# not testable without the real parts: the ECU's checks of its own chips, its converter and its call order
OWN = [0x2A6A0, 0x29EC6, 0x717A8, 0x27D66, 0x825E0, 0x8F864, 0x7FE5C, 0x8641C, 0x86394]
V = lambda v: min(65535, round(v / 5 * 65536))
HEALTHY = {**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x402C: 0xB333, 0x405E: 0x3000, 0x4060: 0x8000 + 0x2400}
STATE = {'cruise': dict(rpm=2800., pedal=1.15, map=600., maf=1.75, speed=90.), 'full pedal': dict(rpm=3500., pedal=3.3, map=1500., maf=3.3, speed=110.)}
SENSOR = {'MAP': 0x4040, 'MAF': 0x4042, 'coolant': 0x405E, 'intake air': 0x4060, 'plate 1': 0x4024, 'plate 2': 0x4028, 'pedal 1': 0x4036, 'pedal 2': 0x4038,
          'knock': 0x4062, 'tumble R': 0x403A, 'tumble L': 0x4046, 'air pump pressure': 0x402E}
F = {'plate target': 0x8CE0, 'plate': 0x62DC, 'pedal': 0x64D8, 'load': 0x63F8, 'MAF used': 0x63C4, 'MAP used': 0x620C, 'coolant used': 0x6350, 'air used': 0x6364,
     'timing': 0x7E90, 'FBKC': 0x81F0, 'duty': 0x5C98, 'target psi': 0x5CA4, 'torque': 0x8558, 'inj us': 0x7D84,
     'knock advance': 0x8260, 'knock sum': 0x81EC, 'valve 1': 0x6458, 'valve 2': 0x645C}
B = {'motor off': 0x973A, 'limp': 0x973B, 'cut': 0x7D80, 'MAP flag': 0x9707}
FAIL_AT, END = 6500, 10500


class Valves:
    """two working tumble valves: 1.5 s from stop to stop, sensor 39.9 shut and 88.6 open (the ROM's own start values), motor lines healthy"""
    def __init__(s, p=50.): s.p = p

    def step(s, E):
        for a in (0x5C7C, 0x5C7E, 0x5C80, 0x5C82): E.put(a, 2, 0)
        s.p = max(0., min(100., s.p + {1: 1, 2: -1}.get(E.b(0x5C87), 0) / 15))
        c = round((39.9 + 48.7 * s.p / 100) / 159.72 * 65536)
        return {0x403A: c, 0x4046: c}


def job(k):
    name, state, sensor, volts = k
    rom = M.ROMS[name]; s = STATE[state]; mm = s['map']
    import struct
    g = lambda a: struct.unpack('>f', rom[a:a + 4])[0]
    raw = {**HEALTHY, 0x4036: V(s['pedal']), 0x4038: V(s['pedal']), 0x4040: round((mm - g(0xD8ADC)) / g(0xD8AD8) / 5 * 65536), 0x4042: V(s['maf'])}
    fail = {SENSOR[sensor]: V(volts)} if sensor else {}
    E = Q.Fast(rom, force={**P.NORMAL, 0x6624: s['rpm'], 0x679C: s['rpm'], 0x65FC: s['speed'], 0x6600: s['speed'], 0x6810: 4, 0x5FC0: 4, 0x6898: 745., 0x689C: 745.,
                           0x65A9: 1, 0x65A2: 0}, raw=raw, codes=None, sensors=True, fine=True)
    E.free(0x7CF9, 0x7CFA, 0x7CFB, 0x7CFC, 0x7CFD)                                        # the throttle-fault fuel cuts may act
    for a in OWN: E.c.stub[a >> 1] = 1
    for a in (0x2570, 0x2564, 0x2566, 0x2568, 0x256A, 0x256E, 0x2540, 0x2E2A, 0x2E3E, 0x2EB0, 0x2F1C, 0x2F1E): E.put(a, 2, 0x00FF)   # kept results of those checks: good
    E.call(0x20F32)                                                  # learned valve ends: start values, as after a battery change
    valve = Valves(); pos = [20.]; ev = {}; before = {}

    def each(E, t):
        if t == FAIL_AT: before.update({n: E.f(c) for n, c in F.items()}); E.count(fail)
        goal = E.f(0x2150) if E.b(0x973A) else E.f(0x8CE0)     # both on the scale of [44B4]; motor off: the spring's rest position
        pos[0] += max(-2., min(2., (goal - pos[0]) * .2))      # at most 2 degrees per ms
        w = {0x4024: max(0, min(65535, round(pos[0] / 125 * 65536)))}      # both plate sensors read the same opening
        w[0x4028] = max(0, min(65535, round((w[0x4024] / 65536 * 125 + 31.25) / 156.25 * 65536)))
        w.update(valve.step(E))
        if t >= FAIL_AT: w.update({a: v for a, v in fail.items() if a in w})
        E.count(w)
        if t > FAIL_AT:
            for n, c in B.items():
                if E.b(c) and n not in ev: ev[n] = t - FAIL_AT
            if E.f(0x5C98) == 0: ev['ms at duty 0'] = ev.get('ms at duty 0', 0) + 1
            ev['lowest FBKC'] = min(ev.get('lowest FBKC', 0.), round(E.f(0x81F0), 1))
    E.run(END, each=each, rpm=s['rpm'])
    return k, before, {n: E.f(c) for n, c in F.items()}, [(t - FAIL_AT, n) for t, n in E.said if t >= FAIL_AT], [n for t, n in E.said if t < FAIL_AT], ev, E.bad


def on(rom, code): return any(rom[0x9A770 + i] and Q.W.code_name(rom, i) == code for i in range(196))


if __name__ == '__main__':
    J = [(n, st, s, v) for n in ('20.19e', '20.19c', 'stock') for st in STATE for s, v in [(None, 0)] + [(s, v) for s in SENSOR for v in (0, 5)]]
    with Pool(min(10, os.cpu_count())) as p: res = p.map(job, J, chunksize=1)
    base = {r[0][:2]: r for r in res if r[0][2] is None}; R = {}; ok = []
    for k, a, b, said, early, ev, bad in res:
        z = base[k[:2]]; old = [y[1] for y in z[3]] + z[4]
        new = [x for x in said if x[1] not in old]
        ch = {n: (z[2][n], v) for n, v in b.items() if abs(v - z[2][n]) > max(.3, abs(z[2][n]) * .02)}
        R[k] = (new, ch, {n: t for n, t in ev.items() if n not in z[5] or t != z[5][n]}, b)
        if k[2] is None: print(k[:2], 'healthy:', {n: round(v, 1) for n, v in b.items()}); continue
        print(*k[:2], k[2], f'{k[3]} V:', ', '.join(f'{c}{"" if on(M.ROMS[k[0]], c) else " (off)"} {t} ms' for t, c in new), '|', ', '.join(f'{n} {x:.1f} -> {y:.1f}' for n, (x, y) in ch.items()), '|', R[k][2])

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    report('F0', not any(r[6] for r in res) and not any('P2119' in r[4] for r in res), 'every function ran; no throttle code with healthy inputs')
    WANT = {'MAP': 'P0107 P0108', 'MAF': 'P0102 P0103', 'coolant': 'P0117 P0118', 'intake air': 'P0112 P0113', 'plate 1': 'P0122 P0123', 'plate 2': 'P0222 P0223',
            'pedal 1': 'P2122 P2123', 'pedal 2': 'P2127 P2128', 'knock': 'P0327 P0328', 'tumble R': 'P2016 P2017', 'tumble L': 'P2021 P2022', 'air pump pressure': 'P2432 P2433'}
    report('F1', all(v[0][0][1] == WANT[k[2]].split()[k[3] == 5] for k, v in R.items() if k[2]), 'each input at 0 V and at 5 V reports its own code first')
    full = lambda s, n='20.19e': [R[(n, 'full pedal', s, v)] for v in (0, 5)]
    B3 = ('20.19e', '20.19c', 'stock')
    report('F2', all(x[3]['duty'] == 0 and x[2]['ms at duty 0'] > 1500 for n in B3 for x in full('MAP', n)), 'wastegate duty 0 for good after a MAP sensor fault')
    t = [x for n in B3 for s in ('tumble R', 'tumble L') for x in full(s, n)]
    report('F2b', all(x[3]['duty'] > 0 and x[2].get('ms at duty 0', 0) < 200 for x in t), f"tumble valve sensor at full pedal, motors healthy: duty 0 for {sorted({x[2].get('ms at duty 0', 0) for x in t})} ms, then back; lowest FBKC {sorted({x[2]['lowest FBKC'] for x in t if 'lowest FBKC' in x[2]} | {0.})}")
    report('F3', all(x[2].get('motor off') == 24 and x[3]['inj us'] == 0 for n in B3 for s in ('plate 1', 'plate 2') for x in full(s, n)), 'one bad plate sensor: motor off after 24 ms, fuel cut at 3500 rpm')
    report('F4', all(abs(x[3]['pedal'] - 15) < .1 and 'motor off' not in x[2] for n in B3 for s in ('pedal 1', 'pedal 2') for x in full(s, n)), 'one bad pedal sensor: pedal held at 15 %, motor stays on')
    report('F5', all(x[3]['FBKC'] == -5 for n in B3 for x in full('knock', n)), 'knock sensor: FBKC -5.0')
    report('F6', all(abs(x[3]['coolant used'] - 70) < .1 for x in full('coolant')) and all(abs(x[3]['air used'] - 20) < .1 for x in full('intake air')), 'coolant 70 C, intake air 20 C')
    x = R[('20.19e', 'cruise', 'MAF', 0)]
    report('F7', all(x[3]['load'] > .5 and x[3]['load'] == y[3]['load'] for y in [R[('20.19e', 'cruise', 'MAF', 5)]]), f"MAF fault: load worked out from pressure: {x[3]['load']:.2f} at 600 mmHg, the same for 0 V and 5 V")
    h = base[('20.19e', 'full pedal')][2]
    report('F8', all(x[3]['knock sum'] == -5 and abs(x[3]['knock advance'] - h['knock advance']) < .01 for x in full('knock')) and h['knock sum'] > 5,
           f"with such a fault the knock sum [81EC] is -5.0 alone, though [8260] still says {h['knock advance']:.2f}; healthy sum {h['knock sum']:.2f}")
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
