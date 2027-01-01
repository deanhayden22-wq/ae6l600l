#!/usr/bin/env python3
"""Row 220: cells of the cold-start enrichment, the rear-sensor flag and the fuel cuts whose names were guesses."""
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
def dev(warm, limit, cl, ect, t=0., ol=0., part=0., R=C):
    e = rig(((0x782C, warm), (0x7448, cl)), ((0x7800, limit), (0x6354, ect), (0x77D8, t), (0x77DC, part), (0x798C, ol)), R)
    e.call(0x3952C, max_steps=9000); return G(e, 0x7BA8)
def pump(start, ect, secs, on=1, foot=1, n=60, R=C, have=0.):
    e = rig(((0x8E7E, on), (0x8E69, 0), (0x85D7, 1 - foot), (0x7C18, 0), (0x7BEC, 0)), ((0x6350, ect), (0x8E38, start), (0x77C8, 1.), (0x6574, 120.), (0x68D0, 120.), (0x7BE4, have), (0x63C4, 8.), (0x68D8, 5.)), R, ((0x67EC, int(secs * 125)),))
    o = []
    for _ in range(n): e.steps = 0; e.call(0x39F42, max_steps=9000); o.append(G(e, 0x7BE4))
    return o
if __name__ == '__main__':
    sp = ((0x3952C, 0x3972C), (0x39F42, 0x3A196), (0xAC774, 0xAC7B0), (0xCC3EC, 0xCC3FC), (0xCC45C, 0xCC498))
    report('C1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    v = {(w, l, p, ol): dev(w, l, 0, 80., part=p, ol=ol, R=R) for R in BINS.values() for w in (0, 1) for l in (.8, 1.) for p in (0., .1, -.02, -.1) for ol in (0., .1)}
    nz = {k: z for k, z in v.items() if z}
    report('C2', max(v.values()) <= .031 and nz and all(k[3] == 0 and k[2] < 0 and k[0] == 0 for k in nz), f'[7BA8] by (warm-up limit on, limit, target part, open-loop enrichment): only {nz}')
    a = {(s, t): pump(s, s + 5, t)[-1] for s in (0., 20., 40., 60.) for t in (5., 20.)}
    report('C3', a[(20., 5.)] > .2 and a[(20., 20.)] == 0 and a[(0., 5.)] == 0, f'[7BE4] with the pump on, by (coolant at start, seconds): {a}')
    r = pump(20., 25., 5.)[:8]; d = pump(20., 25., 5., on=0, have=.3)[:4]; l = pump(20., 25., 5., on=0, foot=0, have=.3)[:4]
    report('C4', r[0] == .03 and d[0] == .28 and l[0] == .27, f'grows {r}; pump off, pedal pressed {d}; pedal released {l}')
    o = []
    for v2 in (0., .3, .7):
        e = rig(((0x7BB0, 0), (0x7448, 0), (0x7453, 0)), ((0x43FC, v2),)); e.stub(0x29888, r0=0); e.stub(0x1FD7C, r0=2); e.stub(0x21D9A, r0=2)
        for _ in range(300): e.steps = 0; e.call(0x39668, max_steps=9000)
        o.append((v2, e.read(A(0x7BB0), 1), e.read(A(0x7BB2), 2), G(e, 0x7BB4)))
    report('C5', all(x[3] == round(x[0], 4) for x in o), f'(rear sensor V, [7BB0], count [7BB2], copy [7BB4]) after 300 calls: {o}')
    o = []
    for ign in (0, 0, 1): 
        if not o: e = rig(((0x7CBC, 0),)); e.stub(0x3D2FC, r0=0)
        e.write(A(0x65BD), 1, ign); e.call(0x3B7C4); o.append(e.read(A(0x7CBC), 1))
    report('C6', o == [0, 1, 0], f'ignition-off cut [7CBC] over key 0, 0, 1: {o}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
