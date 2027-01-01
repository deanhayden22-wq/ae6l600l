"""Row 171: from a duty value to the switching times of the valve outputs (wastegate, vapour valve).  Item 364."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

#        set duty, period load, handler, block, compare, control byte, low mask, period word
WG = dict(set=0x5C2E, load=0x5BF8, isr=0xEE5C, blk=0x4404, cmp=0xF4E2, tcnt=0xF4E0, ctl=0xF4EB, sh=0, per=0xC009E)
SPARE = dict(set=0x5686, load=0x5650, isr=0xEFA4, blk=0x4410, cmp=0xF4E4, tcnt=0xF4E0, ctl=0xF4EB, sh=4, per=0xC0082)
PURGE = dict(set=0x652E, load=0x64F8, isr=0xECC2, blk=0x441C, cmp=0xF4C4, tcnt=0xF4C0, ctl=0xF4CB, sh=4, per=0xC00A0)


def ports(e):
    """Lets the emulated code write timer registers: a write updates the mapped value."""
    ram_write = e.write

    def write(a, n, v):
        if (a & 0xFFFFFFFF) in e.mmios:
            e.mmios[a & 0xFFFFFFFF] = v & ((1 << (8 * n)) - 1)
        else:
            ram_write(a, n, v)
    e.write = write


def times(o, duty, n=24, rom=C, late=0):
    """Runs the compare interrupt n times; returns the list of (action, counts until the next match)."""
    e = quiet(mk(rom))
    e.stub(0xE6E4, r0=0)
    P = lambda a: 0xFFFF0000 + a
    for a in (0xF480, 0xF482, o['cmp'], o['tcnt'], o['ctl']):
        e.mmio(P(a), 0)
    ports(e)
    for a in range(o['blk'], o['blk'] + 12):
        e.write(A(a), 1, 0)
    e.write(A(o['blk'] + 9), 1, 1)
    e.mmio(P(o['cmp']), 1000)
    e.mmio(P(o['ctl']), 0)
    e.write(A(o['blk']), 2, int.from_bytes(rom[o['per']:o['per'] + 2], 'big'))
    e.call(o['set'], fregs={4: duty})
    out = []
    for k in range(n):
        now = e.read(P(o['cmp']), 2)
        e.mmio(P(o['tcnt']), (now + late) & 0xFFFF)
        e.call(o['isr'], max_steps=10**9)
        nxt = e.read(P(o['cmp']), 2)
        out.append((e.read(P(o['ctl']), 1) >> o['sh'] & 3, (nxt - now) & 0xFFFF))
    return out


def share(ev):
    """Output-high share over the last two matches (one period when the output switches)."""
    (a1, _), (a2, d2), (_, d3) = ev[-3:]
    hi = {1: 0, 2: 1}
    if a2 not in hi:
        return None
    return (hi[a1] * d2 + hi[a2] * d3) / (d2 + d3)


if __name__ == '__main__':
    P = {n: int.from_bytes(R[0xC009E:0xC00A0], 'big') for n, R in BINS.items()}
    hz = {n: round(250000 / p, 2) for n, p in P.items()}
    report('D1', hz == {'stock': 15.27, '20.19c': 25.0, '20.19e': 25.0}, f'wastegate valve frequency {hz} Hz (250 kHz timer, item 218)')
    err = max(abs(share(times(WG, d / 100)) - d / 100) for d in range(2, 99))
    report('D2', err <= 2.1e-4, f'2 to 98 % duty: the on-time is right within {err * 100:.3f} % of a period')
    lim = {}
    for n, R in BINS.items():
        lo = next(k for k in range(0, 1000) if times(WG, k / 1e4, 8, R)[-1][1] != P[n])
        hi = next(k for k in range(9999, 9000, -1) if times(WG, k / 1e4, 8, R)[-1][1] != P[n])
        lim[n] = (lo / 100, hi / 100)
    report('D3', all(0.7 < a < 1.3 and 98.6 < b < 99.3 for a, b in lim.values()), f'lowest and highest duty that still switches, percent: {lim}; outside it the output stays off or on')
    n = [d for _, d in times(WG, .5, 12, late=400)]
    report('D4', all(d == 5000 for d in n[2:]), 'an interrupt 1.6 ms late does not move the edges at 50 %')
    v = share(times(PURGE, .3))
    report('D5', abs(v - .3) < 2e-4 and int.from_bytes(C[0xC00A0:0xC00A2], 'big') == 25000, f'vapour valve: same method, 25000 counts = 10 Hz, 30 % asked gives {v * 100:.2f} %')
    r = []
    for f in (0., .5, 1.):
        e = quiet(mk(C))
        e.stub(0x5686, fn=lambda m: r.append(m.fr(4)))
        e.call(0x13830, fregs={4: f})
    report('D6', r == [0., 0., 0.], 'the third output (block [4410], 20 Hz) is always told 0')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
