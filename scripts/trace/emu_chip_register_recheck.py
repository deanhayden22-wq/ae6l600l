"""Row 172: the chip's own registers: set at start-up, checked and put back while running, and the timers kept in step.  Item 365."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw
from emu_output_duty_drivers import ports

PARTS = (0xAFB0, 0xB050, 0xB080, 0xB1DA, 0xB2C6, 0xB3E4, 0xB650, 0xB736, 0xB85A)


class Ports(dict):
    """Every register from 0xFFFFD000 up exists; unwritten ones read 0."""

    def __contains__(self, a):
        return 0xFFFFD000 <= a <= 0xFFFFFFFF


def car(rom=C):
    e = quiet(mk(rom))
    m = Ports()
    m.__class__.__missing__ = lambda s, a: 0
    e.mmios = m
    ports(e)
    e.said = []
    e.stub(0x10800, fn=lambda x: e.said.append((x.R[4] & 0xFFFF, x.R[5] & 0xFFFFFFFF)))
    e.stub(0xFBA4, fn=lambda x: e.said.append('halt'))
    return e


def recheck(e):
    e.said.clear()
    for f in PARTS:
        e.call(f, max_steps=10**9)
    return list(e.said)


def timers(off=None, rom=C):
    """The step check of eight timers against the main one; off = (index, counts away)."""
    e = car(rom)
    main = 0x00345678
    e.mmios[0xFFFFF430] = main
    for i in range(8):
        a = int.from_bytes(rom[0x11AC4 + 8 * i:0x11AC8 + 8 * i], 'big')
        v = main >> rom[0x11AC8 + 8 * i]
        if off and off[0] == i:
            v += off[1]
        e.mmios[a] = v & 0xFFFF
    e.call(0xB8A8, max_steps=10**9)
    return e.said


def flips(rom=C):
    """Flips one bit of each register in turn; returns the ones put back and the ones not."""
    e = car(rom)
    recheck(e)
    first = dict(e.mmios)
    back, left, told = [], [], []
    for a in sorted(first):
        old = first[a]
        e.mmios[a] = old ^ 1
        s = recheck(e)
        (back if e.mmios[a] == old else left).append(a)
        if (0x5000, a) in s:
            told.append(a)
        e.mmios.clear()
        e.mmios.update(first)
    return back, left, told


if __name__ == '__main__':
    e = car()
    recheck(e)
    again = recheck(e)
    report('K1', all(x[0] == 0x5000 for x in again) and len(again) <= 1, f'a second pass with nothing changed reports {len(again)} register (the watchdog byte, a port fake of this test)')
    back, left, told = flips()
    report('K2', len(back) > 50 and all(0xFFFFD000 <= a < 0xFFFFE000 for a in left), f'{len(back)} registers are put back after one flipped bit; the {len(left)} not put back are all network chip words, where only some bits are looked at')
    silent = [a & 0xFFFF for a in back if a not in told]
    report('K3', silent == [0xEC12, 0xF404, 0xF406, 0xF408, 0xF40A], f'{len(told)} of them are also reported (event 0x5000); the four clock dividers and the watchdog word are rewritten every pass without a comparison')
    report('K4', timers() == [], 'eight timers in step with the main one: nothing happens')
    r = [timers((i, d)) for i in range(8) for d in (14, -14)]
    q = [timers((i, d)) for i in range(8) for d in (16, -16)]
    report('K5', not any(r) and all('halt' in x for x in q), 'any one timer more than 14 counts away (56 us at 250 kHz) stops the program, so the watchdog restarts the ECU')
    same = all(R[a:b] == C[a:b] for R in BINS.values() for a, b in ((0xAD98, 0xBA80), (0x11AC4, 0x11B04)))
    report('K6', same, 'same bytes in stock, 20.19c and 20.19e')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
