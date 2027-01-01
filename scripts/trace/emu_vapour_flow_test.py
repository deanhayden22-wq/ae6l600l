"""Row 164: the vapour flow test P0441 (0x0853B6 / 0x0853D6): what it moves, and whether it does anything in the tune.  Item 357."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

REC = 157
R = C[0x9A834 + 20 * REC:][:20]
SLOT, MASK = R[2], R[3]


def fr(e, a):
    return T.b2f(e.read(A(a), 4))


def listed(rom):
    out = []
    for f in (0x9E96C, 0x9EB62):
        e = quiet(mk(rom))
        for a in range(0xADAC, 0xADAC + 90):
            e.write(A(a), 1, 0)
        e.write(A(0x36F4), 2, 0x00FF)
        e.call(f, max_steps=10**9)
        out.append(int(bool(e.read(A(0xADAC + SLOT), 1) & MASK)))
    return out


def drive(rom, bit, passive, pull, seconds=150):
    """Steady 100 km/h cruise.  passive = tank reading moves with normal purge; pull = tank pressure falls when the test opens the valve."""
    e = quiet(mk(rom))
    for a in range(0xA53C, 0xA574):
        e.write(A(a), 1, 0)
    for a in range(0xADAC, 0xADAC + 90):
        e.write(A(a), 1, 0)
    e.write(A(0xADAC + SLOT), 1, MASK if bit else 0)
    e.write(A(0x36F4), 2, 0x00FF)
    e.stub(0x584D2, r0=1)
    e.stub(0x22F92, r0=0)
    e.stub(0x21D9A, r0=2)
    e.stub(0x21DAE, r0=2)
    e.stub(0x58318, r0=0)
    e.stub(0x58404, r0=0)
    said = []
    e.stub(0x9ED90, fn=lambda m: said.append('fail'))
    e.stub(0x9EDEC, fn=lambda m: said.append('pass'))
    e.call(0x8522C, max_steps=10**9)
    e.call(0x8523E, max_steps=10**9)
    for a, v in {0x61FC: 300., 0x620C: 300., 0x6624: 2500., 0x6898: 760., 0x65FC: 100., 0x653C: 1., 0x76D4: 1., 0x7A44: 0., 0x7D68: .05, 0x682C: 20.,
                 0x7E68: 0., 0x637C: 30.}.items():
        fw(e, a, v)
    for a, v in ((0x6A22, 60000), (0x67EE, 60000), (0x67EC, 60000)):
        e.write(A(a), 2, v)
    e.write(A(0x7451), 1, 1)
    log, tank = [], 0.
    for p in range(int(seconds / .032)):
        on = (p // 300) % 2
        fw(e, 0x69F0, .5 if on else 0.)
        fw(e, 0x69F4, .7 if on else 0.)
        e.write(A(0x4032), 2, 30000 - (4000 if on and passive else 0))
        e.call(0x853B6, max_steps=10**9)
        if p % 4 == 0:
            duty = fr(e, 0xA53C)
            tank += ((-20. * duty if pull else 0.) - tank) * .1
            fw(e, 0x7E68, tank)
            e.call(0x853D6, max_steps=10**9)
        log.append((round(p * .032, 2), e.read(A(0xA568), 1), e.read(A(0xA56A), 1), e.read(A(0xA56B), 1), round(fr(e, 0xA53C), 3)))
        if said:
            break
    first = lambda k: next((x[0] for x in log if x[k]), None)
    return dict(ask=first(1), run=first(2), valve=first(3), top=max(x[4] for x in log), said=(log[-1][0], said[0]) if said else None)


if __name__ == '__main__':
    lst = {n: listed(r) for n, r in BINS.items()}
    own = [i for i in range(195) if C[0x9A834 + 20 * i + 2:0x9A834 + 20 * i + 4] == bytes((SLOT, MASK))]
    report('P1', lst == {'stock': [1, 1], '20.19c': [0, 0], '20.19e': [0, 0]} and own == [REC], f'P0441 on the "still to test" list after clear codes / key-on: {lst}; no other code shares its bit')
    d = {(n, b, k): drive(BINS[n], b, *k) for n in ('stock', '20.19c') for b in (0, 1) for k in ((1, 0), (0, 1), (0, 0))}
    q = d[('stock', 1, (1, 0))]
    report('P2', q['said'][1] == 'pass' and q['valve'] is None, f'stock, tank reading moves with normal purging: passes without touching anything {q}')
    q = d[('stock', 1, (0, 1))]
    report('P3', q['said'][1] == 'pass' and q['top'] > .2, f'stock, it does not move: the test opens the vapour valve itself and passes at 5 mmHg of fall {q}')
    q = d[('stock', 1, (0, 0))]
    report('P4', q['said'][1] == 'fail', f'stock, still nothing after 30 s of opening: P0441 {q}')
    report('P5', all(v['ask'] is None and v['run'] is None and v['top'] == 0 and v['said'] is None for k, v in d.items() if k[1] == 0),
           'without the list entry (always so in the tune) nothing is asked, no valve moves, no result')
    report('P6', all(d[('stock', 1, k)] == d[('20.19c', 1, k)] for k in ((1, 0), (0, 1), (0, 0))), 'with the entry forced on, 20.19c behaves exactly like stock')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
