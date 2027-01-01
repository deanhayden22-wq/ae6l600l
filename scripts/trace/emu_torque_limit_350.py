#!/usr/bin/env python3
"""Row 267: pedal, rpm and gear in; requested torque, boost target and wastegate duty out, with every task list running (whole_ecu.py)."""
import os, struct, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_ecu as W, emu_editor_limits as M


def forced(rpm, gear, pedal):
    return {0x6624: rpm, 0x679C: rpm, 0x6350: 90., 0x6354: 90., 0x4144: 90., 0x6364: 30., 0x65FC: 80., 0x64D8: pedal, 0x62DC: 84., 0x63C4: 200.,
            0x6898: 745., 0x689C: 745., 0x4130: 14., 0x6810: gear, 0x5FC0: gear, 0x65BD: 1, 0x65C0: 0, 0x65F6: 0, 0x415C: 0, 0x726C: 0, 0x6254: 0,
            0x65C1: 0, 0x65AD: 0, 0x8E98: 0, 0x7CF4: 0, 0x7CF9: 0, 0x7CFA: 0, 0x7CFB: 0, 0x7CFC: 0, 0x7CFD: 0}


def job(k):
    name, gear, rpm, pedal, limit500 = k
    rom = bytearray(M.ROMS[name])
    if limit500:                                     # in this copy only: "Requested Torque Limit A" 500 in all gears, as in stock
        for i in range(96): rom[0xF9788 + 2 * i:0xF978A + 2 * i] = (64000).to_bytes(2, 'big')
    g = lambda a: struct.unpack('>f', rom[a:a + 4])[0]
    e = W.Ecu(bytes(rom), force=forced(rpm, gear, pedal), raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: round((1500 - g(0xD8ADC)) / g(0xD8AD8) / 5 * 65536)}, codes=set())
    e.run(130, rpm=rpm)
    return k, (round(e.f(0x8558), 1), round(e.f(0x5CA8)), round(e.f(0x5C98), 1)), e.bad


if __name__ == '__main__':
    J = [(n, g, 4400., 100., False) for n in ('20.19c', '20.19e', 'stock') for g in (3, 4)] + [('20.19c', 6, 4400., 100., False), ('20.19c', 4, 4400., 100., True), ('20.19c', 3, 4400., 50., False), ('20.19c', 4, 4400., 50., False)]
    with Pool(min(5, os.cpu_count())) as p: res = p.map(job, J, chunksize=1)
    R = {k: v for k, v, _ in res}; ok = []
    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    v = lambda n, g, ped=100., l=False: R[(n, g, 4400., ped, l)]
    report('G0', not any(b for *_, b in res), 'every function of every list ran')
    report('G1', v('20.19c', 3)[:2] == (372.2, 1898) and v('20.19c', 4)[:2] == (350., 1794) == v('20.19c', 6)[:2] and v('20.19c', 4)[2] < v('20.19c', 3)[2],
           f'20.19c, full pedal, 4400 rpm: torque request, boost target mmHg absolute, duty %: 3rd {v("20.19c", 3)}, 4th {v("20.19c", 4)}, 6th {v("20.19c", 6)}')
    report('G2', v('20.19c', 4, l=True) == v('20.19c', 3), f'the same ROM with the limit at 500: 4th {v("20.19c", 4, l=True)}, as 3rd')
    report('G3', v('stock', 3) == v('stock', 4), f'stock: 3rd and 4th {v("stock", 4)}')
    report('G4', v('20.19e', 3)[1] == v('20.19e', 4)[1] and v('20.19e', 4)[2] < v('20.19e', 3)[2], f'20.19e: 3rd {v("20.19e", 3)}, 4th {v("20.19e", 4)}: same target, less duty')
    report('G5', v('20.19c', 3, 50.) == v('20.19c', 4, 50.), f'20.19c at half pedal: 3rd and 4th {v("20.19c", 4, 50.)}: under the limit, no difference')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
