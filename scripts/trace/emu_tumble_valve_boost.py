#!/usr/bin/env python3
"""Row 281: which tumble valve faults take the boost away, and what a car without the valves must have.  Whole program: 4 s of cruise, then full
pedal in 4th at 3500 rpm.  About 1 minute."""
import os, struct, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import fast_emu as Q, log_replay as P, emu_editor_limits as M
from emu_sensor_failures import OWN, STATE, HEALTHY, V, Valves
CODES = ['P2004', 'P2005', 'P2006', 'P2007', 'P2008', 'P2009', 'P2011', 'P2012', 'P2016', 'P2017', 'P2021', 'P2022']
F = {'duty': 0x5C98, 'FBKC': 0x81F0, 'knock sum': 0x81EC, 'valve 1': 0x6458, 'valve 2': 0x645C, 'timing': 0x7E90}
B = {'both shut': 0x647C, 'motor code': 0x9715, 'stuck shut': 0x9716, 'stuck open': 0x9717, 'sensor code': 0x9719, 'boost off': 0x9718}
FULL, END = 9000, 16000


def job(k):
    """(rom, code stored by hand or None, 12 codes switched off, valve 'works' or its fixed position, sensor 'ok' or its volts, motor line 'ok' or 'bad')"""
    name, code, off, valve, sensor, line = k
    rom = M.ROMS[name]; slot = {Q.W.code_name(rom, i): i for i in range(196)}
    if off:
        rom = bytearray(rom)
        for c in CODES: rom[0x9A770 + slot[c]] = 0
        rom = bytes(rom)
    g = lambda a: struct.unpack('>f', rom[a:a + 4])[0]
    mm = lambda p: round((p - g(0xD8ADC)) / g(0xD8AD8) / 5 * 65536)
    counts = lambda s: {0x4036: V(s['pedal']), 0x4038: V(s['pedal']), 0x4040: mm(s['map']), 0x4042: V(s['maf'])}
    cells = lambda s: {0x6624: s['rpm'], 0x679C: s['rpm'], 0x65FC: s['speed'], 0x6600: s['speed']}
    c, f = STATE['cruise'], STATE['full pedal']
    E = Q.Fast(rom, force={**P.NORMAL, **cells(c), 0x6810: 4, 0x5FC0: 4, 0x6898: 745., 0x689C: 745., 0x65A9: 1, 0x65A2: 0}, raw={**HEALTHY, **counts(c)}, codes=None, sensors=True)
    for a in OWN: E.c.stub[a >> 1] = 1
    E.call(0x20F32)
    v = Valves(50. if valve == 'works' else valve); n = {'duty 0 ms': 0, 'lowest FBKC': 0.}

    def each(E, t):
        if valve != 'works': E.put(0x5C87, 1, 0)                # nothing moves it
        keep = [E.u16(a) for a in (0x5C7C, 0x5C7E, 0x5C80, 0x5C82)]
        w = v.step(E)
        if line == 'bad':
            for a, x in zip((0x5C7C, 0x5C7E, 0x5C80, 0x5C82), keep): E.put(a, 2, x)
        if sensor != 'ok': w = {a: V(sensor) for a in w}
        E.count(w)
        if t == FULL: E.set(cells(f)); E.count(counts(f))
        if code and t >= 4000 and t % 8 == 0: E.call(0x9ED90, regs={4: slot[code]})
        if t > FULL + 1000:
            n['duty 0 ms'] += E.f(0x5C98) == 0; n['lowest FBKC'] = min(n['lowest FBKC'], round(E.f(0x81F0), 1))
    E.run(END, each=each, rpm=3000.)
    return k, {x: round(E.f(a), 2) for x, a in F.items()}, {x: E.b(a) for x, a in B.items()}, n, sorted({x for _, x in E.said if x in CODES}), E.bad


if __name__ == '__main__':
    J = [(n, c, False, 'works', 'ok', 'ok') for n in ('20.19e', '20.19c', 'stock') for c in [None] + CODES]
    J += [('20.19e', None, off, v, s, l) for off in (False, True) for v, s, l in
          [('works', 0., 'ok'), ('works', 5., 'ok'), (0., 'ok', 'bad'), (100., 'ok', 'bad'), (0., 0., 'bad'), (0., 5., 'bad'), (0., 2.5, 'bad'), (100., 'ok', 'ok'), (0., 'ok', 'ok')]]
    with Pool(min(10, os.cpu_count())) as p: res = p.map(job, J, chunksize=1)
    R = {r[0]: r for r in res}; ok = []
    for r in res: print(*r[0], '|', *r[1:4], *r[4])

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    lost = lambda r: r[3]['duty 0 ms'] == 6000 and r[1]['FBKC'] == -5
    fine = lambda r: r[3]['duty 0 ms'] == 0 and r[1]['FBKC'] == 0
    N = ('20.19e', '20.19c', 'stock'); by = lambda n, c: R[(n, c, False, 'works', 'ok', 'ok')]
    report('V0', not any(r[5] for r in res) and all(fine(by(n, None)) and not by(n, None)[4] for n in N), 'healthy valves: no code, boost normal')
    report('V1', all(lost(by(n, c)) for n in N for c in ('P2006', 'P2007', 'P2008', 'P2009', 'P2011', 'P2012')), 'stuck shut (P2006/7) and motor codes (P2008/9/11/12): wastegate duty 0 and FBKC -5.0 for the whole pull')
    report('V2', all(fine(by(n, c)) for n in N for c in ('P2004', 'P2005', 'P2016', 'P2017', 'P2021', 'P2022')), 'stuck open (P2004/5) and sensor codes (P2016/17/21/22): boost normal')
    e = lambda off, v, s, l: R[('20.19e', None, off, v, s, l)]
    report('V3', lost(e(False, 0., 'ok', 'bad')) and fine(e(False, 100., 'ok', 'bad')) and fine(e(False, 0., 2.5, 'bad')), 'motor line fault: boost lost with the valves reading shut, not with them reading open')
    report('V4', lost(e(False, 0., 0., 'bad')) and lost(e(False, 0., 5., 'bad')), 'motor and sensor both unplugged: boost lost')
    report('V5', all(fine(r) for k, r in R.items() if k[2]), 'the 12 codes switched off: boost normal in all nine cases')
    report('V6', e(True, 0., 0., 'bad')[2]['both shut'] == 1 and not any(e(True, 0., x, 'bad')[2]['both shut'] for x in (2.5, 5.)), 'codes off, sensor wire at 0 V: read as shut for ever; at 2.5 or 5 V as open')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
