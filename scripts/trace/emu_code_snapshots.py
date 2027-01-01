#!/usr/bin/env python3
"""Row 157: the snapshot (freeze frame) kept with a stored code: contents, moment, priority."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_storing import *
OK.clear()
SRC = dict(rpm=(0x6624, 3000.), coolant=(0x4144, 90.), afc=(0x76D4, 1.05), afl=(0x7878, -.03), map_mmhg=(0x42FC, 1000.), speed=(0x6600, 80.), timing=(0x7E90, 20.), iat=(0x4128, 25.), maf=(0x63B4, 50.), volts=(0x4130, 14.))
def conditions(c, **k):
    for n, (a, v) in SRC.items(): c.e.write(A(a), 4, T.f2b(k.get(n, v)))
    for a, v in ((0x63C4, k.get('maf', 50.)), (0x6364, 25.), (0x6898, 760.), (0x61FC, 1000.), (0x689C, 760.)): c.e.write(A(a), 4, T.f2b(v))
    call(c.e, 0xA67E2)
def snap(c):
    b = lambda a: c.e.read(A(a), 1); w = lambda a: c.e.read(A(a), 2)
    return dict(code='P%04X' % w(0x3758) if w(0x3758) else None, rpm=w(0x375C)/4, coolant=b(0x371E)-40, afc=round((b(0x3720)-128)/128, 2), afl=round((b(0x3722)-128)/128, 2), map_kpa=b(0x3728), speed=b(0x372A), timing=b(0x372C)/2-64, iat=b(0x372E)-40, maf=w(0x3760)/100, volts=w(0x376C)/1000)
def seq(*steps):
    """each step: (code, drives, rpm)"""
    c = Car(); out = []
    for code, n, rpm in steps:
        for d in range(n):
            c.start(); conditions(c, rpm=rpm+d); c.test(code, True); s = snap(c); c.end()
        out.append((s['code'], s['rpm']))
    return c, out
if __name__ == '__main__':
    c = Car(); c.start(); conditions(c); c.test('P0103', True); s = snap(c)
    report('N1', s == dict(code='P0103', rpm=3000., coolant=90, afc=.05, afl=-.03, map_kpa=133, speed=80, timing=20., iat=25, maf=50., volts=14.), f'snapshot decoded with the usual scan-tool scales: {s}')
    c = Car(); r = []
    for rpm in (2000., 3500.):
        c.start(); conditions(c, rpm=rpm); c.test('P0101', True); r.append((snap(c)['code'], snap(c)['rpm'])); c.end()
    report('N2', r == [(None, 0.), ('P0101', 3500.)], f'two-drive code: nothing after the first failure, taken in the second drive {r}')
    a = seq(('P0103', 1, 2000.), ('P0123', 1, 3000.))[1]
    report('N3', a[1] == ('P0103', 2000.), f'a second ordinary code does not replace it {a}')
    a = seq(('P0103', 1, 2000.), ('P0171', 2, 3000.), ('P0123', 1, 4000.), ('P0172', 2, 5000.))[1]
    report('N4', a[1] == ('P0171', 3001.) and a[2] == a[3] == a[1], f'a mixture code replaces an ordinary one and then stays {a}')
    c, a = seq(('P0103', 1, 2000.))
    for _ in range(40): c.drive('P0103', 'g')
    report('N5', snap(c)['code'] is None and snap(c)['rpm'] == 0, 'erased together with the healed code after 40 warm-ups')
    c = Car(); c.start(); conditions(c, coolant=90., volts=14.); c.e.stub(0x5CC9A, r0=1)
    for x in (0x35C4, 0x35C8, 0x35CC, 0x35D0, 0x35D4, 0x35D8, 0x34E0, 0x34E2, 0x34E4, 0x34E6, 0x2EEC, 0x2EF0, 0x2EB2): c.e.write(A(x), 2, 0x00FF)
    call(c.e, 0xA3BEC); z = c.e.read(A(0x3834), 1); c.e.write(A(0x34E0), 2, 0x01FE); call(c.e, 0xA3BEC); conditions(c, coolant=30., volts=12.)
    c.test('P2401', True); s = snap(c)
    report('N6', z == 0 and (s['code'], s['coolant'], s['volts'], s['rpm']) == ('P2401', 90, 14., 0.), f'tank leak code found with the engine off: values kept at the moment the test failed (0x0A3BEC), no rpm {s}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK))
