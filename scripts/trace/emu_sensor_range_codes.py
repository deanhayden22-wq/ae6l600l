"""Row 165: manifold pressure and coolant sensor range codes, and the air pump pressure sensor code.  Item 358."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

VOLT = 5. / 65536
NAME = lambda i: 'P%04X' % int.from_bytes(C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6], 'big')


def car(rom):
    e = quiet(mk(rom))
    for a in range(0xA580, 0xA590):
        e.write(A(a), 1, 0)
    for a in (0xABC4, 0xABC5):
        e.write(A(a), 1, 0)
    e.stub(0x584BE, r0=1)
    e.stub(0x582D2, r0=1)
    e.said = []
    e.stub(0x9ED90, fn=lambda m: e.said.append(NAME(m.R[4] & 255)))
    e.stub(0x9EDEC, r0=0)
    return e


def pressure(rom, raw, passes=200):
    """Filter step every 4 ms is replaced by the settled reading; returns (code, seconds, psi absolute)."""
    e = car(rom)
    e.write(A(0x4040), 2, raw)
    e.write(A(0x4300), 2, raw)
    for _ in range(50):
        e.call(0xA59C, max_steps=10**9)
    psi = T.b2f(e.read(A(0x42FC), 4)) * .0193368
    for p in range(passes):
        e.call(0x85F8C, max_steps=10**9)
        if e.said:
            return e.said[0], round((p + 1) * .064, 2), round(psi, 2)
    return None, None, round(psi, 2)


def coolant(rom, raw):
    e = car(rom)
    e.write(A(0x4148), 2, raw)
    for p in range(200):
        e.call(0x8FC10, max_steps=10**9)
        if e.said:
            return e.said[0], round((p + 1) * .064, 2)
    return None, None


def edge(f, rom, lo, hi):
    """First raw value in (lo, hi] with a different code from lo."""
    a = f(rom, lo)[0]
    while hi - lo > 1:
        m = (lo + hi) // 2
        if f(rom, m)[0] == a:
            lo = m
        else:
            hi = m
    return hi


def pump_sensor(gap, moving=0.):
    """Engine stopped, key on: pump pressure sensor reads gap mmHg above manifold pressure; moving = drift of the manifold reading since key-on."""
    e = car(BINS['stock'])
    for a in range(0xADAC, 0xADAC + 90):
        e.write(A(a), 1, 0)
        e.write(A(a - 90), 1, 0)
    for a, v in ((0x6624, 0.), (0x65FC, 0.), (0x42FC, 760. + moving), (0xA584, 760.), (0x655C, 760. + gap)):
        fw(e, a, v)
    e.write(A(0x2F80), 2, 200)
    e.write(A(0x8E46), 1, 0)
    e.write(A(0x8E98), 1, 0)
    e.write(A(0xA58B), 1, 1)
    for p in range(40):
        e.call(0x860A4, max_steps=10**9)
        if e.said:
            return e.said[0]
    return None


if __name__ == '__main__':
    r = {}
    for n, R in BINS.items():
        hi, lo = edge(pressure, R, 30000, 65535), edge(pressure, R, 0, 30000)
        ch, cl = edge(coolant, R, 30000, 65535), edge(coolant, R, 0, 30000)
        r[n] = dict(high=(round(hi * VOLT, 2),) + pressure(R, hi), low=(round(lo * VOLT, 2),) + pressure(R, lo - 1), full=pressure(R, 65535)[2],
                    cold=(round(ch * VOLT, 2),) + coolant(R, ch), hot=(round(cl * VOLT, 2),) + coolant(R, cl - 1))
        print('  ', n, r[n])
    c, s = r['20.19c'], r['stock']
    report('S1', c['high'] == (4.47, 'P0108', .58, 36.48) and c == r['20.19e'], 'P0108: manifold pressure reading of 36.48 psi absolute or more for 9 checks, 0.58 s')
    report('S2', s['high'] == (4.47, 'P0108', 2.05, 36.48), 'stock has the same limit but waits 2.05 s')
    report('S3', c['low'][:3] == (.82, 'P0107', .58) and c['low'][3] < 1, 'P0107: under 0.82 V, close to a full vacuum')
    report('S4', all(v['cold'] == (4.7, 'P0118', .58) and v['hot'] == (.46, 'P0117', .58) for v in r.values()), 'coolant: P0118 at 4.70 V and up, P0117 under 0.46 V, 0.58 s, same in all')
    e = car(C)
    e.write(A(0x4040), 2, 60000)
    e.write(A(0x4300), 2, 60000)
    said = 0
    for p in range(80):
        if p % 8 == 7:
            e.write(A(0x4300), 2, 50000)
        else:
            e.write(A(0x4300), 2, 60000)
        e.call(0x85F8C, max_steps=10**9)
        said += bool(e.said)
    report('S5', not said, 'one lower reading before the 9th check starts the count again: spikes under 0.5 s never set P0108')
    q = {g: pump_sensor(g) for g in (0., 150., 250., -250.)}
    q['drift'] = pump_sensor(250., 20.)
    report('S6', q == {0.: None, 150.: None, 250.: 'P2431', -250.: 'P2431', 'drift': None}, f'P2431 (stock only): pump pressure sensor 200 mmHg away from manifold pressure with the engine stopped {q}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
