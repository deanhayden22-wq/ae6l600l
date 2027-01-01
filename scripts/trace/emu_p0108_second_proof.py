#!/usr/bin/env python3
"""Row 266: a step of the pressure sensor's converter count; does P0108 or the boost-limit fuel cut come first?  Every task list running
(whole_ecu.py).  About 10 minutes: seven runs side by side."""
import os, struct, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_ecu as W, emu_editor_limits as M
RUN = {0x6624: 4400., 0x679C: 4400., 0x6350: 90., 0x6354: 90., 0x4144: 90., 0x6364: 30., 0x65FC: 80., 0x64D8: 100., 0x62DC: 84., 0x63C4: 200.,
       0x6898: 745., 0x689C: 745., 0x4130: 14., 0x6810: 3, 0x5FC0: 3, 0x65BD: 1, 0x65C0: 0, 0x65F6: 0, 0x415C: 0, 0x726C: 0, 0x6254: 0,
       0x65C1: 0, 0x65AD: 0, 0x8E98: 0, 0x7CF4: 0, 0x7CF9: 0, 0x7CFA: 0, 0x7CFB: 0, 0x7CFC: 0, 0x7CFD: 0}
PRE = 320


def job(k):
    """(rom, pressure after the step in mmHg absolute, ms after the step, P0108 on) -> events in ms after the step"""
    name, mm, ms, p0108 = k
    rom = M.ROMS[name]; g = lambda a: struct.unpack('>f', rom[a:a + 4])[0]
    count = lambda p: round((p - g(0xD8ADC)) / g(0xD8AD8) / 5 * 65536)
    e = W.Ecu(rom, force=RUN, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: count(1500.)}, codes={'P0108', 'P0244'} if p0108 else {'P0244'})
    ev = {}

    def look(e, t):
        t -= PRE
        if t == 0: ev['duty before'] = round(e.f(0x5C98), 1)
        if t > 0:
            for n, on in (('P0108', e.b(0x9707) == 1), ('cut', e.b(0x7CE8) == 1), ('duty 0', e.f(0x5C98) == 0), ('injectors off', e.e.read(W.A(0x7D80), 2) == 0xFFFF)):
                if on: ev.setdefault(n, t)
    e.run(PRE, look); e.count({0x4040: count(mm)}); e.run(ms, look); ev['cut at the end'] = e.b(0x7CE8)
    return k, ev, round(e.f(0x620C)), e.bad


if __name__ == '__main__':
    J = [('20.19c', 2100., 2150, True), ('20.19e', 2100., 2150, True), ('stock', 2100., 2200, True), ('20.19c', 2100., 2150, False),
         ('20.19c', 1892., 700, True), ('20.19c', 1880., 700, True), ('stock', 1700., 2150, True)]
    with Pool(min(7, os.cpu_count())) as p: res = p.map(job, J, chunksize=1)
    R = {k: (v, m) for k, v, m, _ in res}; ok = []
    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    report('H0', not any(b for *_, b in res), 'every function of every list ran')
    for n in ('20.19c', '20.19e'):
        v, m = R[(n, 2100., 2150, True)]
        report('H1', 450 < v.get('P0108', 0) < 650 and 'cut' not in v and 'injectors off' not in v and v['P0108'] <= v['duty 0'] <= v['P0108'] + 64, f'{n}, step to 2100 mmHg: {v}; pressure used at the end {m}')
    v, _ = R[('20.19c', 2100., 2150, False)]
    report('H2', 1950 < v.get('cut', 0) < 2100 and 'injectors off' in v and 'P0108' not in v, f'20.19c with P0108 switched off: {v}')
    v, _ = R[('stock', 2100., 2200, True)]
    report('H3', 1950 < v.get('cut', 0) < 2100 and v.get('P0108', 9999) >= v['cut'] and v['cut at the end'] == 0, f'stock, 2100 mmHg: {v}')
    v, _ = R[('stock', 1700., 2150, True)]
    report('H4', 1950 < v.get('cut', 0) < 2100 and 'P0108' not in v and v['cut at the end'] == 1, f'stock, 1700 mmHg: {v}')
    a, b = R[('20.19c', 1892., 700, True)][0], R[('20.19c', 1880., 700, True)][0]
    report('H5', 'P0108' in a and 'P0108' not in b, f'20.19c, 1892 mmHg: {a}; 1880 mmHg: {b}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
