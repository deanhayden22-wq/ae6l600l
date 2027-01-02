#!/usr/bin/env python3
"""Plan row 1720: the limit pairs of the knock corrections that go through the helper 0x0BE800 as (upper number, upper - lower), run in the real routines, one by one.

  The value goes up through both numbers and down again; told: where the flag comes on and where it goes off.  As they are, then only the lower number raised over the upper, then only the upper lowered under the lower."""
import os, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T
import files_19g
R = {n: open(f'rom/AE5L600L 20g rev {n}.bin', 'rb').read() for n in ('20.19c', '20.19f')}; files_19g.put(R)
# name: routine, address of the lower number (the upper one follows), flag byte, argument the value arrives in, the other argument, step
P = {'Feedback Correction rpm': (0x4578C, 0xD2DAC, 0x824B, 4, 0., 5.), 'Rough Correction rpm': (0x45F9A, 0xD2EBC, 0x8287, 4, 2., 5.), 'Rough Correction load': (0x45F9A, 0xD2ECC, 0x8289, 5, 3000., .005),
     'Fine Correction rpm': (0x46A4A, 0xD2F6C, 0x82AD, 4, 2., 5.), 'Fine Correction load': (0x46A4A, 0xD2F7C, 0x82AF, 5, 3000., .005)}
F = lambda b, a: struct.unpack_from('>f', b, a)[0]


def sweep(img, k, lo, hi):
    """(comes on at, goes off at)"""
    fn, a, flag, q, other, st = P[k]; b = bytearray(img); struct.pack_into('>ff', b, a, lo, hi); e = T.machine(bytes(b)); e.init[:] = b'\x01' * len(e.init); e.write(0xFFFF0000 + flag, 1, 0); o = [None, None]; n = round((max(lo, hi) + 20 * st - min(lo, hi) + 20 * st) / st); v = [min(lo, hi) - 20 * st + i * st for i in range(n + 1)]; was = 0
    for i, x in enumerate(v + v[::-1]):
        e.steps = 0; e.call(fn, fregs={q: x + st / 2, 9 - q: other}); f = e.read(0xFFFF0000 + flag, 1)
        if f != was: o[0 if f else 1] = round(x + (st if f else 0), 3); was = f
    return tuple(o)


if __name__ == '__main__':
    ok = []
    for n, img in R.items():
        for k, (fn, a, *_, st) in P.items():
            lo, hi = F(img, a), F(img, a + 4); w = hi - lo; A = sweep(img, k, lo, hi); B = sweep(img, k, hi + w, hi); C = sweep(img, k, lo, lo - w); t = lambda x, y: x is not None and abs(x - y) <= 1.01 * st
            g = t(A[0], hi) and t(A[1], lo) and t(B[0], hi) and t(B[1], hi) and t(C[0], lo - w) and t(C[1], lo - w); ok.append(g)
            print('PASS' if g else 'FAIL', n, f'{k}: lower {lo:g}, upper {hi:g}: on at {A[0]}, off at {A[1]} | lower raised to {hi + w:g}: on {B[0]}, off {B[1]} | upper lowered to {lo - w:g}: on {C[0]}, off {C[1]}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
