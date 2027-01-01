"""Row 175: P0452 / P0453 (tank pressure sensor), the leak test's drive counts, and one step of the key-off timer self-test.  Item 366."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

NAME = {0x93: 'P0453', 0x94: 'P0452'}


def u8(e, a, v):
    e.write(A(a), 2, (v << 8) | (0xFF - v))


def car(rom=C):
    e = quiet(mk(rom))
    for a in range(0xAD20, 0xAD44):
        e.write(A(a), 1, 0)
    for a in range(0x35D4, 0x35DC, 2):
        u8(e, a, 0)
    e.write(A(0x8E98), 1, 0)
    e.said, e.k = [], 0
    e.stub(0x9ED90, fn=lambda m: e.said.append((e.k, 'set', NAME.get(m.R[4] & 255))))
    e.stub(0x9EDEC, fn=lambda m: e.said.append((e.k, 'good', NAME.get(m.R[4] & 255))))
    return e


def sensor(volt, live=1, off=0, passes=40, rom=C):
    """live = normal running gate, off = the gate used while the ECU runs after key-off."""
    e = car(rom)
    e.stub(0x584C8, r0=live)
    e.stub(0x584FA, r0=off)
    e.write(A(0x4032), 2, int(volt / 5 * 65536))
    for e.k in range(1, passes + 1):
        e.call(0x96218 if live else 0x9622E, max_steps=10**9)
    first = {}
    for k, w, c in e.said:
        first.setdefault((w, c), k)
    return first, e


def bad(volt, **k):
    return sorted(c for w, c in sensor(volt, **k)[0] if w == 'set')


def edge(lo, hi, code):
    for _ in range(14):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if (code in bad(m, passes=20)) == (code in bad(lo, passes=20)) else (lo, m)
    return round(hi, 3)


if __name__ == '__main__':
    report('K1', bad(.3) == ['P0452'] and bad(4.8) == ['P0453'] and bad(2.5) == [], f"0.3 V gives P0452, 4.8 V P0453, 2.5 V none; edges {edge(.3, 2.5, 'P0452')} V and {edge(2.5, 4.8, 'P0453')} V")
    f, _ = sensor(.3)
    report('K2', f[('set', 'P0452')] == 17, f"the code comes on pass {f[('set', 'P0452')]} of the 64 ms task, 1.1 s")
    r = {n: (R[0x9A770 + 147], R[0x9A770 + 148]) for n, R in BINS.items()}
    report('K3', r == {'stock': (1, 1), '20.19c': (0, 0), '20.19e': (0, 0)}, f'switched on (P0453, P0452): {r}')
    f, e = sensor(.3, live=0, off=1)
    n0 = len(e.said)
    e.stub(0x584C8, r0=0)
    e.call(0x96218, max_steps=10**9)
    report('K4', n0 == 0 and [x[1:] for x in e.said if x[1] == 'set'] == [('set', 'P0452')], 'a fault seen during the parked leak test is kept and reported at the next key-on')

    def drives(done, enough, already):
        e = quiet(mk(C))
        e.write(A(0x35DC), 4, 0x0004FFFB)
        e.write(A(0x35E0), 4, 0x0003FFFC)
        e.write(A(0xACE4), 1, done)
        e.write(A(0xA59E), 1, enough)
        e.write(A(0xA5A3), 1, 0)
        e.write(A(0xAD2E), 2, 0x0101 if already else 0)
        e.stub(0x582AC, r0=0)
        for _ in range(3):
            e.call(0x965A0, max_steps=10**9)
        return e.read(A(0x35E0), 2), e.read(A(0x35DC), 2), e.read(A(0xAD2C), 2)
    q = {k: drives(*k) for k in ((0, 0, 0), (1, 0, 0), (0, 1, 0), (1, 1, 0), (1, 1, 1))}
    print('  ', q)
    report('K5', [v[:2] for v in q.values()] == [(3, 4), (4, 4), (3, 5), (4, 5), (3, 4)], 'leak test counters: done and possible drives go up once each per drive')

    def wake(step, secs):
        """One reading of the outside key-off timer chip at a fixed moment after it was started."""
        e = quiet(mk(C))
        for a in range(0xAD28, 0xAD44):
            e.write(A(a), 1, 0)
        for a in range(0x35FC, 0x3650, 2):
            u8(e, a, 0)
        fw(e, 0x4130, 12.5)
        e.stub(0x5CC9A, r0=1)
        e.stub(0x5CC48, fr0=secs)
        e.stub(0x973B0, r0=0)
        e.write(A(0x8EC7), 1, 4)
        e.write(A(0x8EC4), 2, step)
        e.call(0x971A6, max_steps=10**9)
        return e.read(A(0xAD3C), 1), e.read(A(0xAD3D), 1), e.read(A(0xAD3B), 1), e.read(A(0xAD3E), 1), e.read(A(0x3600), 1)
    TICK = T.b2f(0x4002F1A9)
    w = {(s, t): wake(s, t) for s in (102, 204, 307, 409, 614) for t in (0., TICK, 4.)}
    # flags: [AD3C] early fault, [AD3D] late good, [AD3B] early good, [AD3E] late fault, [3600] kept fault
    early_bad = all(w[t, v] == (1, 0, 0, 0, 1) for t in (102, 204, 307, 409) for v in (TICK, 4.))
    early_ok = all(w[t, 0.] == (0, 0, int(t == 409), 0, 0) for t in (102, 204, 307, 409))
    late = w[614, TICK] == (0, 1, 0, 0, 0) and w[614, 0.] == w[614, 4.] == (0, 0, 0, 1, 1)
    report('K6', early_bad and early_ok and late, 'key-off timer chip: it must still read under 2.046 s at 0.41 to 1.64 s and exactly 2.046 s at 2.46 s, else its fault flag is set')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
