#!/usr/bin/env python3
"""Row 219: open-loop RAM cells whose names were guesses, and the exhaust temperature estimate among them."""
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
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 4)
def egt(rpm, load, start=360., retard=0., n=1500, R=C, rich=.2, stop=None):
    e = rig(f=((0x6624, rpm), (0x63F8, load), (0x79A4, start), (0x79A8, start), (0x7F48, retard), (0x798C, rich)), R=R); e.write(A(0x79F8), 4, 0xAD998)
    for k in range(1, n + 1):
        e.steps = 0; e.call(0x36848, max_steps=9000)
        if stop and G(e, 0x79A4) >= stop: break
    return G(e, 0x79AC), G(e, 0x79A4), G(e, 0x79A8), k
if __name__ == '__main__':
    sp = ((0x36848, 0x36962), (0x36AB2, 0x36DDA), (0x37B74, 0x37C52), (0x37E70, 0x37F00), (0x457F4, 0x4581A), (0xAC5F8, 0xAC620), (0xAD960, 0xAD9EC))
    report('O1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    t = {n: {rpm_load: egt(*rpm_load, R=R)[:3] for rpm_load in ((800., .3), (2400., .5), (3600., 2.1), (6000., 2.3))} for n, R in BINS.items()}
    v = list(t.values()); report('O2', all(x == v[0] for x in v) and all(abs(a[0] - a[1]) < 21 for a in v[0].values()), f'(rpm, load) -> table value [79AC], first lag [79A4], second lag [79A8] after 192 s, enrichment on: {v[0]}')
    r = {rich: egt(6000., 2.3, rich=rich)[0] for rich in (0., .2)}; k = {d: egt(6000., 2.3, retard=float(d), n=1)[0] for d in (0, 5, 12)}
    report('O3', r[0.] > r[.2] and k[12] > k[5] > k[0], f'6000 rpm, load 2.3: without / with enrichment {r}; timing held back by 0, 5, 12 degrees {k}')
    a = egt(6000., 2.3, start=700., rich=0., stop=930.)
    report('O4', a[3] < 1500, f'from 700, no enrichment, 6000 rpm: reaches 930 after {a[3]} calls = {a[3] * .128:.1f} s')
    m = set()
    for R in BINS.values():
        for ect in (-20., 20., 90.):
            for flags in ((0, 0), (1, 0), (0, 1)):
                e = rig(((0x726C, flags[0]), (0x7C68, flags[1]), (0x7ADC, 1)), ((0x6350, ect), (0x6624, 2500.), (0x7AC0, 1.)), R)
                for s in (0x297C0, 0x297A0, 0x297B0): e.stub(s, r0=0)
                e.call(0x37B74, max_steps=9000); m.add(G(e, 0x7AB4))
    report('O5', m == {1.}, f'"afl_multiplier_output" [7AB4] over 27 cases: {m}')
    out = {}
    for at in (0, 1):
        for ect in (-30., 0., 80.):
            e = rig(((0x7A0C, at),), ((0x6350, ect), (0x7A08, 0.))); e.call(0x36B48); out[(at, ect)] = G(e, 0x7A08)
    e = rig(((0x65C5, 1), (0x65C0, 0), (0x7A12, 1)), ((0x6624, 500.), (0x65FC, 0.)), w=((0x67EC, 60000), (0x7A0E, 60000))); e.call(0x36AB2)
    report('O6', out[(0, -30.)] == 0 and out[(1, -30.)] > .2 and e.read(A(0x7A0C), 1) == 0, f'[7A08] by (trigger [7A0C], coolant): {out}; the trigger stays {e.read(A(0x7A0C), 1)} on this car (byte [65C5] = 1)')
    d = []
    for x in (900., 1200., 9999.): e = rig(((0x8253, 9),), ((0x79A8, x),)); e.call(0x457F4); d.append(e.read(A(0x8253), 1))
    report('O7', d == [0, 0, 0], f'the knock side test [8253] on [79A8] = 900, 1200, 9999: {d} (limit 10000)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
