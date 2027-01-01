#!/usr/bin/env python3
"""Row 228: what depends on the manifold pressure sensor, and which limit comes first when boost climbs past 20 psi."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
import emu_sensor_range_codes as R
import defs
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda rom, a: struct.unpack('>f', rom[a:a+4])[0]
F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))
PSI = .0193368
mmhg = lambda rom, raw: raw * 5 / 65536 * g(rom, 0xD8AD8) + g(rom, 0xD8ADC)
raw_of = lambda rom, p: round((p - g(rom, 0xD8ADC)) / g(rom, 0xD8AD8) / 5 * 65536)
def cut_passes(rom, press, flag_from=None, n=200, rpm=4400., atm=745.):
    e = mk(rom); e.write(A(0x7CE8), 4, 0); st = {'f': 0}; e.stub(0x297D0, fn=lambda m: m.R.__setitem__(0, st['f'])); e.stub(0x3D2FC, r0=0)
    F(e, 0x6898, atm); F(e, 0x620C, press); F(e, 0x6624, rpm); e.write(A(0x7CE9), 1, 0)
    for p in range(n):
        if flag_from is not None and (p + 1) * .032 > flag_from: st['f'] = 1
        e.steps = 0; e.call(0x3BD38, max_steps=6000)
        if e.read(A(0x7CE8), 1): return round((p + 1) * .032, 2)
    return None
if __name__ == '__main__':
    s = {}
    for n, rom in BINS.items():
        e = mk(rom); r = []
        for raw in (13107, 39322, 58642, 65535):
            e.write(A(0x4040), 2, raw); e.write(A(0x4300), 2, raw); e.steps = 0; e.call(0xA59C, max_steps=2000); r.append((round(raw * 5 / 65536, 2), round(G(e, 0x42FC) * PSI, 2)))
        s[n] = r
    report('V1', len({str(v) for v in s.values()}) == 1 and all(abs(p - mmhg(C, v * 65536 / 5) * PSI) < .05 for v, p in s['20.19c']), f'sensor volts to psi absolute, same in all three: {s["20.19c"]}')
    p8 = {n: R.pressure(rom, 58642, 60) for n, rom in BINS.items()}; under = {n: R.pressure(rom, 58641, 60)[0] for n, rom in BINS.items()}
    report('V2', all(v[0] == 'P0108' for v in p8.values()) and not any(under.values()), f'fault limit (code, seconds, psi absolute): {p8}; one count lower: none')
    lim = {n: max(max(r) for r in defs.load().get('Boost Limit (Fuel Cut)_').read_raw(rom)) for n, rom in BINS.items()}
    alone = {n: (cut_passes(rom, lim[n] + 30.), cut_passes(rom, lim[n] - 30.)) for n, rom in BINS.items()}
    report('V3', all(v[0] and v[1] is None for v in alone.values()), f'boost-limit fuel cut alone, seconds with pressure 30 mmHg over and under its top cell {lim}: {alone}')
    both = {}
    for n, rom in BINS.items():
        press = 2100.; t = R.pressure(rom, raw_of(rom, press), 60)[1]; both[n] = (t, cut_passes(rom, press, flag_from=t))
    report('V4', both['stock'][1] and both['20.19c'][1] is None and both['20.19e'][1] is None, f'both together at 2100 mmHg = {2100*PSI:.1f} psi absolute (seconds to P0108, seconds to the fuel cut): {both}')
    tb = {n: max(max(r) for r in defs.load().get('Target Boost_').read_raw(rom)) for n, rom in BINS.items()}; p108 = mmhg(C, 58642)
    report('V5', tb['stock'] < p108 and tb['20.19c'] > p108 and tb['20.19e'] < p108, f'highest boost target cell mmHg {tb}, fault limit {p108:.0f}; in psi over 745 mmHg outside: { {n: round((v-745)*PSI, 1) for n, v in tb.items()} } against {(p108-745)*PSI:.1f}')
    sat = {}
    for name, f in (('OBD 0x0B', 0xA871E), ('SSM 0x00D', 0x5D31E), ('SSM 0x024', 0x5D4BC)):
        out = None
        for psi in range(140, 420):
            e = mk(C); p = psi / 10 / PSI; F(e, 0x42FC, p); F(e, 0x620C, p); F(e, 0x6898, 745.); F(e, 0x689C, 745.); e.call(f, max_steps=2000)
            v = e.read(A(0xAF77), 1) if f == 0xA871E else e.R[0] & 255
            if v == 255: out = psi / 10; break
        sat[name] = out
    report('V6', all(sat.values()), f'one-byte reports stop rising at (psi absolute): {sat}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
