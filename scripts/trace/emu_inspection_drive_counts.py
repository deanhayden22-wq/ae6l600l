"""Row 166: the once-a-second block 0x0870F4: drive counters for the inspection "in-use" numbers.  Item 359."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

NAME = [('P%04X' % int.from_bytes(C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6], 'big')) for i in range(195)]


def count(e, a):
    return e.read(A(a), 2)


def start(rom=C):
    e = quiet(mk(rom))
    for a in range(0xA59D, 0xA5B4):
        e.write(A(a), 1, 0)
    for a in range(0xAD52, 0xADAC):
        e.write(A(a), 1, 0)
    for a in range(0x399E, 0x3A52, 2):
        e.write(A(a), 2, 0x00FF)
    e.write(A(0x36F4), 2, 0x00FF)
    e.write(A(0xAF3B), 1, 0)
    e.write(A(0x65F6), 1, 0)
    for a in (0x2F20, 0x2F24):
        e.write(A(a), 4, 0x0000FFFF)
    e.stub(0x22F92, fn=lambda m: m.R.__setitem__(0, m.read(A(0x65F6), 1)))
    return e


def go(e, secs, kmh=0., pedal_up=1, cold=20., air=760., start_temp=20.):
    fw(e, 0x6898, air)
    fw(e, 0x682C, cold)
    fw(e, 0x65FC, kmh)
    fw(e, 0x6354, start_temp)
    e.write(A(0x64F5), 1, pedal_up)
    e.write(A(0xAF3B), 1, 1)
    for _ in range(int(secs / 1.024) + 1):
        e.call(0x870F4, max_steps=10**9)


def drive(idle=40, fast=310, slow=300, **k):
    e = start()
    go(e, idle, **k)
    go(e, fast, kmh=80., pedal_up=0, **k)
    go(e, slow, kmh=30., pedal_up=0, **k)
    return count(e, 0x2F20), count(e, 0x2F24), e.read(A(0xA59D), 1), e.read(A(0xA59E), 1)


if __name__ == '__main__':
    r = {'full': drive(), 'short': drive(slow=100), 'no idle': drive(idle=0, slow=350), 'slow only': drive(fast=100, slow=600), 'frost': drive(cold=-10.),
         'mountain': drive(air=550.), 'warm start': drive(start_temp=60.)}
    print('  ', r)
    report('D1', r['full'] == (1, 1, 1, 1), 'a drive of 10 min with 5 min over 40 km/h and 30 s of idle counts once')
    report('D2', all(r[k][0] == 1 and r[k][1] == 0 for k in ('short', 'no idle', 'slow only', 'frost', 'mountain')), 'too short, no 30 s idle, too slow, under -6.7 C, or air under 563 mmHg: start counted, drive not')
    report('D3', r['warm start'][1] == 1 and r['warm start'][3] == 0, 'a warm start counts as a drive but not as a cold-start drive')
    hold = {}
    for i in range(195):
        if C[0x9A834 + 20 * i] != 0:
            continue
        e = start()
        rec = C[0x9A834 + 20 * i:][:20]
        e.write(A(0xAD52 + rec[2]), 1, rec[3])
        e.call(0x870F4, max_steps=10**9)
        if not e.read(A(0xA5AF), 1):
            hold[i] = NAME[i]
    print('  ', sorted(hold.values()))
    report('D4', {'P0500', 'P0117', 'P0118', 'P2122'} <= set(hold.values()) and len(hold) < 40, f'{len(hold)} codes hold the drive counter while they fail')
    e = start()
    e.write(A(0x36F4), 2, 0xFF00)
    go(e, 700)
    report('D5', (count(e, 0x2F20), count(e, 0x2F24)) == (0, 0), 'nothing is counted in the service test mode')
    e = quiet(mk(C))
    keep = []
    for flag in (1, 0):
        for a in (0x2F20, 0x2F24):
            e.write(A(a), 4, 0x0007FFF8)
        e.write(A(0xA59C), 1, flag)
        e.call(0x87094)
        keep.append((count(e, 0x2F20), count(e, 0x2F24)))
    report('D6', keep == [(7, 7), (0, 0)], f'memory-lost defaults: [A59C] = 1 keeps both counters, 0 clears them {keep}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
