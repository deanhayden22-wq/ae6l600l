#!/usr/bin/env python3
"""Plan row 926, item 1126: one-byte cells that act only during a start or in the second after an overrun cut.

Found by:  python3 scripts/trace/every_flag_byte.py 9 start 'after a cut'   (without the cells of item 1118, which act in steady driving too).
Here each of them is held again in a start at 20 C (3 s, small engine model), now with the codes set and the throttle motor flag [973A], to sort faults from switches.
   start_only_flags.py"""
import json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_idle_whole_program as I
CUT = {0x6155: 1, 0x641C: 1, 0x647C: 0, 0x7445: 1, 0x9136: 1, 0xABD1: 1}
START = {**{a: 0 for a in (0x5DF0, 0x5DF1, 0x6AA4, 0x6AA5, 0x6AA6, 0x7440, 0x7446, 0x7FDC, 0x8970, 0x8971, 0x8A0E)},
         **{a: 1 for a in (0x641C, 0x65F0, 0x65F1, 0x6790, 0x6AB4, 0x6ABC, 0x6C47, 0x7445, 0x7452, 0x7C9D, 0x7CF0, 0x7F80, 0x7FF3, 0x87E4, 0x8914, 0x8D54, 0x8E44, 0x8E46, 0x90BD, 0x958C, 0x973A, 0x9775, *range(0xA30C, 0xA326),
                           0xA340, 0xA370, 0xA380, 0xA391, 0xA44C, 0xA5B6, 0xA5B7, 0xA5E0, 0xAB79, 0xAB8C, 0xAB8D, 0xAB9F, 0xABA0, 0xABA1)}}


def one(j):
    a, v = j; c = I.Idle('20.19c', 900., start=20.); t0 = c.t
    if a: c.e.c.flen[a] = 1; c.e.c.fval[a] = v; c.e.put(a, 1, v)
    off = [0]
    def each(cc, t): off[0] += cc.b(0x973A)
    c.run(3000, each); return a, v, sorted({x[1] for x in c.said(t0)}), off[0], round(c.true), round(c.f(0x8CE0), 1), round(c.f(0x7D94)), round(c.f(0x7E90), 1)


if __name__ == '__main__':
    L = {r['address'][6:]: r['name'] for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}
    with get_context('fork').Pool(9) as p: R = p.map(one, [(0, 0), *START.items()], 1)
    seq = []; pc = 0x7E368; D = I.W.M.ROMS['20.19c']
    while pc < 0x7E3D4:      # bsr, then the store of the answer of the test before in its delay slot
        w = int.from_bytes(D[pc:pc + 2], 'big'); seq.append(('call', pc + 4 + 2 * ((w & 0xFFF) - (0x1000 if w & 0x800 else 0))) if w >> 12 == 11 else ('store', 0xA2A0 + (w & 255)) if w >> 8 == 0xC0 else None); pc += 2
    T = [x for k in seq if k for x in [k]]; calls = [x for k, x in T if k == 'call']; st = [x for k, x in T if k == 'store']; print('self-test parts and their result cells (0x07E368 to 0x07E3D0):', ', '.join('%06X > %04X' % x for x in zip(calls, st)))
    base = R[0]; print('untouched: codes', base[2], '| motor off ms', base[3], '| rpm', base[4], 'plate', base[5], 'pulse', base[6], 'timing', base[7]); F, O, Q = [], [], []
    for r in R[1:]: (F if r[3] > base[3] + 100 else O if set(r[2]) - set(base[2]) else Q).append(r)
    for t, g in (('THROTTLE MOTOR OFF', F), ('ANOTHER CODE', O), ('NO CODE, NO LIMP MODE', Q)):
        print('\n%s: %d cells' % (t, len(g)))
        for r in g: print('  %04X=%d %-42s codes %s motor off %d ms | rpm %d plate %.1f pulse %d timing %.1f' % (r[0], r[1], L.get('%04X' % r[0], '-')[:42], sorted(set(r[2]) - set(base[2])), *r[3:]))
