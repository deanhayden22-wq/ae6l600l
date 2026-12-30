#!/usr/bin/env python3
"""Row 160: what sets P0500."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
def run(rom, a, b, bad, n=200, t67=5000, ready=1, neton=0):
    """n passes of 256 ms with wheel speeds a, b (km/h) and the notice bit [5F96]."""
    e = mk(rom); got = []
    e.stub(0x9ED90, r0=0, fn=lambda m: got.append(('SET', m.R[4]))); e.stub(0x9EDEC, r0=0, fn=lambda m: got.append(('ok', m.R[4])))
    e.stub(0x584C8, r0=ready); e.stub(0x582D2, r0=1)
    e.write(A(0xAC64), 4, 0); e.write(A(0x61F4), 1, 0x80 if neton else 0); e.write(A(0x67EC), 2, t67)
    e.write(A(0x5F96), 1, bad); e.write(A(0x5FA4), 4, T.f2b(a)); e.write(A(0x5FA8), 4, T.f2b(b))
    for k in range(n):
        e.call(0x9123C, max_steps=10**9)
        if got: return got[0], k + 1
    return ('none', 0), n
OK = []
def report(n, ok, t): OK.append(ok); print(n, ' PASS ' if ok else ' FAIL ', t)
if __name__ == '__main__':
    a = run(C, 408., 408., 0)
    report('V1', a == (('SET', 5), 11), f'both wheel speeds at or above 300 km/h, notice bit 0: record 5 (P0500) after {a[1]} passes = {a[1]*.256:.2f} s')
    r = [run(C, 408., 80., 0)[0][0], run(C, 80., 408., 0)[0][0], run(C, 299., 80., 0)[0][0], run(C, 408., 408., 1)[0][0]]
    report('V2', r == ['SET', 'SET', 'ok', 'none'], f'one bad speed is enough; 299 km/h passes; with the notice bit set no code comes {r}')
    r = [run(C, 80., 80., 0)[0], run(C, 0., 0., 0)[0]]
    report('V3', r == [('ok', 5), ('none', 0)], f'driving passes, standing still says nothing {r}')
    lim = int.from_bytes(C[0xD8A9A:0xD8A9C], 'big')
    r = [run(C, 408., 408., 0, t67=lim - 1)[0][0], run(C, 408., 408., 0, neton=1)[0][0]]
    report('V4', r == ['none', 'none'], f'not tested before {lim * 8 / 1000} s after cranking, or with bit 7 of [61F4] {r}')
    report('V5', all(run(R, 408., 408., 0) == a for R in BINS.values()), 'same in stock, 20.19c and 20.19e')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK))
