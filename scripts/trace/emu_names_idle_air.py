#!/usr/bin/env python3
"""Row 222: the "boost_..." cells are the pull-away idle air 0x054852; which other idle cells had wrong names."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(b=(), f=(), R=C, w=()):
    e = mk(R)
    for a, v in b: e.write(A(a), 1, v)
    for a, v in w: e.write(A(a), 2, v)
    for a, v in f: e.write(A(a), 4, T.f2b(v))
    return e
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 3)
def pull(sag, speed=0., n=80, pedal=0, neutral=0, R=C, map_kpa=None, sel=1):
    """n crank steps of steady 1500 rpm, then rpm falls by `sag` a step for 12 steps; returns the largest [8B5C]."""
    e = rig(((0x65C5, sel), (0x64F5, pedal), (0x65C0, neutral), (0x8BD0, 0), (0x8BCC, 0)), ((0x65FC, speed), (0x6624, 1500.), (0x6640, 1500.), (0x6644, 0.)), R)
    if map_kpa: 
        for a in (0x620C, 0x5C98, 0x5CA4): e.write(A(a), 4, T.f2b(map_kpa))
    o = 0.; v = []
    for k in range(n):
        r = 1500. - max(0, k - n + 12) * sag
        e.write(A(0x6624), 4, T.f2b(r)); e.write(A(0x6640), 4, T.f2b(r)); e.write(A(0x6644), 4, T.f2b(-sag if k > n - 12 else 0.))
        e.steps = 0; e.call(0x54852, max_steps=9000); o = max(o, G(e, 0x8B5C)); v.append((G(e, 0x8B50), G(e, 0x8B54), G(e, 0x8B58), G(e, 0x8BB4), e.read(A(0x8BCC), 1)))
    return o, v
if __name__ == '__main__':
    sp = ((0x54852, 0x54A98), (0xD6184, 0xD6188), (0xD670C, 0xD6728), (0xAEFE4, 0xAF008))
    report('I1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    r = {s: pull(s)[0] for s in (0., 10., 30., 60., 90.)}
    report('I2', r[0.] == 0 and r[60.] > 0, f'[8B5C] by rpm lost per crank step while standing, in gear, pedal pressed: {r}')
    q = {'pedal released': pull(60., pedal=1)[0], 'neutral': pull(60., neutral=1)[0], '20 km/h': pull(60., speed=20.)[0], 'byte [65C5] 0': pull(60., sel=0)[0]}
    report('I3', not any(q.values()), f'nothing with {q}')
    m = {p: pull(60., map_kpa=p)[0] for p in (0., 760., 1900.)}
    report('I4', len(set(m.values())) == 1, f'pressure, target boost and duty cells set to three values: {m}')
    print('   last steps ([8B50] line, [8B54], [8B58] rpm under it, [8BB4], steps):', pull(60.)[1][-4:])
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
