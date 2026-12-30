#!/usr/bin/env python3
"""Row 221: knock and timing cells: what each really holds, and which are worth a log channel."""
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
def B(e, a): return e.read(A(a), 1)
def det(volt, base=100., spread=10., cyl=1, R=C, rpm=3000., passes=4000):
    e = rig(((0x81AC, cyl), (0x81B2 + cyl, 0), (0x81D4 + cyl, 0)), ((0x6624, rpm), (0x63F8, 1.5), (0x4304, volt), (0x80FC, .0625), (0x8100, .05), (0x8104, .02), (0x813C, base)), R, ((0x67EC, passes),))
    for c in range(4): e.write(A(0x817C + 4 * c), 4, T.f2b(base)); e.write(A(0x816C + 4 * c), 4, T.f2b(spread)); e.write(A(0x819C + 4 * c), 4, T.f2b(0.))
    e.call(0x43782, max_steps=9000)
    return dict(S=G(e, 0x8138), base=G(e, 0x8148), spread=G(e, 0x8150), A=G(e, 0x8154), B=G(e, 0x8158), knock=B(e, 0x81BA), strong=B(e, 0x81BB))
if __name__ == '__main__':
    k = {v: det(v) for v in (.02, .08, .1, .3)}
    report('K0', [x['knock'] for x in k.values()] == [0, 0, 1, 1] and all((x['S'] >= x['A']) == x['knock'] for x in k.values()), f'baseline 100, spread 10; by sensor volts: signal [8138], baseline [8148], threshold [8154], knock [81BA]: { {v: (x["S"], x["base"], x["A"], x["knock"]) for v, x in k.items()} }')
    m = [det(5., b, R=R) for R in BINS.values() for b in (0., 100., 250.)]
    report('K1', all(d['B'] == 1000. and d['S'] < 500 and d['strong'] == 0 for d in m), f'second threshold [8158] and the highest signal [8138]: {sorted({(d["B"], d["S"]) for d in m})}; [81BB] stays 0')
    r = {}
    for n, R in BINS.items():
        for pt in ((1600., 1.), (1600., 1.3), (3200., 1.8), (5600., 2.3)):
            e = rig(f=((0x6624, pt[0]), (0x63F8, pt[1]), (0x6350, 90.)), R=R); e.stub(0x2F8EA, r0=0); e.call(0x44188, max_steps=9000)
            r.setdefault(pt, set()).add(tuple(G(e, a) for a in (0x81DC, 0x81E0, 0x81E4, 0x81E8)))
    report('K2', all(len(v) == 1 and all(x[:3] == (0, 0, 0) for x in v) for v in r.values()), f'[81DC] [81E0] [81E4] [81E8] by (rpm, load): { {k: list(v)[0] for k, v in r.items()} }')
    w = {}
    for rpm, load in ((1000., 1.), (2500., .5), (2500., 1.5), (3500., 1.5), (7000., 2.)):
        e = rig(f=((0x6624, rpm), (0x63F8, load))); e.call(0x467AE, max_steps=9000); e.steps = 0; e.call(0x461D2, fregs={4: rpm, 5: load}, max_steps=9000)
        w[(rpm, load)] = tuple(B(e, a) for a in (0x82AD, 0x82AE, 0x82AF, 0x82B0, 0x829E, 0x82A8, 0x82A9, 0x8298))
    report('K3', all(v[4] == (v[:4] == (1, 1, 1, 1)) for v in w.values()), f'(rpm, load) -> window bytes [82AD..82B0], window [829E], rpm band, load band, cell [8298]: {w}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
