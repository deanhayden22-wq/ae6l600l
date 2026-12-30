#!/usr/bin/env python3
"""Row 212: small open cells of the fuel, idle and knock code."""
import re, struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(b=(), f=(), w=()):
    e = mk(C)
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    for p, v in b: e.write(A(p), 1, v)
    for p, v in w: e.write(A(p), 2, v)
    for p, v in f: e.write(A(p), 4, T.f2b(v))
    return e
F = lambda e, p: T.b2f(e.read(A(p), 4))
def kind(first, second, old=0):
    e = rig(((0x726C, 1), (0x315E, first), (0x3160, second), (0x72A1, old))); e.call(0x2F6E0); return e.read(A(0x72A1), 1)
def rise(pump_on, measured, rest, n=200):
    e = rig(((0x8E46, pump_on), (0x726D, 0)), ((0x4108, measured), (0x2200, rest), (0x2208, rest), (0x6624, 1500)), ((0x2F80, 0),))
    e.stub(0x299F0, r0=0); e.stub(0x2F8EA, r0=0); e.stub(0xBDBCC, r0=0)
    for p in (0x655C, 0x6560, 0x6564, 0x6568, 0x656C, 0x6570, 0x6574, 0x6578, 0x657C, 0x6580, 0x6584, 0x6588, 0x658C, 0x6590): e.write(A(p), 4, T.f2b(measured))
    for _ in range(n): e.steps = 0; e.call(0x21FE0, max_steps=5000)
    return round(F(e, 0x6574), 1)
def cooled(stop, start):
    e = rig(((0x8E5B, 1), (0x8E5C, 0), (0x8E61, 0), (0x8E48, 0), (0x8E49, 0), (0x8E98, 0)), ((0x6350, start), (0x8E38, start), (0x3654, stop)))
    e.stub(0x2F8F4, r0=1); e.stub(0x22F92, r0=0); e.call(0x597D4); return e.read(A(0x8E48), 1), e.read(A(0x8E49), 1)
def flow(off_s, old=500., step=.25, first=1):
    e = rig(((0xAF3B, 1), (0x7A74, 0 if first else 1)), ((0x3194, old), (0x8EAC, off_s), (0x7A54, step))); e.stub(0xBDBCC, fn=lambda m: m.write(m.R[4], 4, T.f2b(m.fr(4))))
    e.call(0x3740C); return round(F(e, 0x3194), 3)
def probe(rpm, load, mode=0):
    e = rig(((0x822D, mode), (0x8236, 0), (0x81BA, 1)), ((0x6624, rpm), (0x63F8, load), (0x6364, 20), (0x620C, 1500))); e.call(0x450AE, max_steps=5000); return [e.read(A(p), 1) for p in (0x822E, 0x822F, 0x8230)]
if __name__ == '__main__':
    sp = ((0x2F6E0, 0x2F718), (0x597D4, 0x59862), (0x21FE0, 0x22210), (0x3740C, 0x37492), (0x450AE, 0x4530A), (0x9155E, 0x91856))
    report('C1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} routines the same in the three bins')
    k = {(a, b): kind(a, b) for a in range(4) for b in range(4)}
    report('C2', set(k.values()) == {0, 1, 2}, f'start kind [72A1] by ([315E], [3160]): {k}; the value 3 that 0x01F734 and others test for is never written')
    lit = {hex(p): [hex(m.start()) for m in re.finditer(re.escape((0xFFFF0000 | p).to_bytes(4, "big")), C)] for p in (0x72A3, 0x727C, 0x7284)}
    e = rig(((0x72A3, 90),), ((0x727C, 55.),)); [e.stub(x, r0=0) for x in ()]; e.call(0x2F2D8, max_steps=20000); v = F(e, 0x7278)
    e = rig(((0x72A3, 0),), ((0x727C, 55.),)); e.call(0x2F2D8, max_steps=20000); v0 = F(e, 0x7278)
    report('C3', v == 55. and v0 != 55., f'places that hold the address: {lit}; with byte [72A3] = 90 the fixed angle [727C] is used ({v}), with 0 it is not ({v0}); a bench switch without a writer')
    r = {'pump on, 860 of 760': rise(1, 860, 760), 'pump on, no rise': rise(1, 760, 760), 'pump off': rise(0, 760, 760)}
    report('C4', list(r.values()) == [100., 0., 0.], f'[6574] = measured pressure rise of the air pump, mmHg: {r}')
    c = {(80, 40): cooled(80, 40), (80, 54): cooled(80, 54), (80, 60): cooled(80, 60)}
    report('C5', c == {(80, 40): (1, 1), (80, 54): (1, 1), (80, 60): (0, 0)}, f'[8E48], [8E49] = 1 when the coolant fell 25 C or more since the last stop: {c}')
    f = {'off 10 min': flow(600), 'off 12 min': flow(720), 'later passes': flow(720, first=0)}
    report('C6', f == {'off 10 min': 500.25, 'off 12 min': 0., 'later passes': 500.25}, f'vapour drawn in since the last long stop [3194]: {f}; it starts at 0 again after 720 s off')
    p = [probe(r, l) for r in range(500, 8501, 500) for l in (.2, 1, 2, 3, 3.85)]
    report('C7', all(x == [0, 0, 0] for x in p), f'[822E], [822F], [8230] stay 0 in {len(p)} cases with the probe mode at 0 (item 157)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
