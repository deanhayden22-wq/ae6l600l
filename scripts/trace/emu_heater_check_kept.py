"""Row 168: rear oxygen sensor heater code P0141 and the kept results of the rear sensor tests.  Item 361."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw


def heater(line=1, duty=10., hot=90., ohms=40., other=60., secs=15, passes=200):
    e = quiet(mk(C))
    for a in range(0xA428, 0xA42C):
        e.write(A(a), 1, 0)
    e.stub(0x584C8, r0=1)
    e.stub(0xCA72, r0=0)
    e.stub(0x582E0, r0=0)
    e.said = []
    e.stub(0x9ED90, fn=lambda m: e.said.append(('set', m.R[4] & 255)))
    e.stub(0x9EDEC, fn=lambda m: e.said.append(('good', m.R[4] & 255)))
    for a, v in ((0x8D7C, duty), (0x6350, hot), (0x40C8, ohms), (0x5C28, other)):
        fw(e, a, v)
    e.write(A(0x67EC), 2, passes)
    e.write(A(0x444C), 1, line)
    for i in range(int(secs / .004)):
        e.call(0x82018, max_steps=10**9)
        if e.said and e.said[-1][0] == 'set':
            return round(i * .004, 1)
    return 'good' if e.said else None


def key_on(check, cells, bad):
    e = quiet(mk(C))
    for a, n in cells:
        e.write(A(a), n, 0x0000FFFF if n == 4 else 0x01FE)
    if bad:
        e.write(A(bad), 1, 0x55)
    e.call(check)
    return e.R[0] & 255


if __name__ == '__main__':
    r = heater()
    report('H1', r == 10., f'P0141 after {r} s: heater asked for under 30 % and the chip reports its fault bit')
    q = {'bit clear': heater(0), 'duty 40 %': heater(duty=40.), 'coolant 60 C': heater(hot=60.), 'front sensor 60 ohm': heater(ohms=60.), '[5C28] 80': heater(other=80.), '0.8 s after start': heater(passes=100)}
    report('H2', q['bit clear'] == 'good' and all(v is None for k, v in q.items() if k != 'bit clear'), f'bit clear = good; no verdict at all otherwise {q}')
    i = 26
    en = {n: R[0x9A770 + i] for n, R in BINS.items()}
    report('H3', en == {'stock': 1, '20.19c': 0, '20.19e': 0}, f'P0141 switched on {en}')
    sets = ((0x81F74, ((0x2E8C, 4), (0x2E94, 2)), 'heater'), (0x821C4, ((0x2E98, 4), (0x2EA0, 4), (0x2EA8, 2), (0x2EAC, 2)), 'heater line'))
    out = {n: (key_on(f, c, None), [key_on(f, c, a) for a, _ in c]) for f, c, n in sets}
    report('H4', all(v[0] == 0 and all(v[1]) for v in out.values()), f'key-on checks: good copy 0, any damaged value 1 {out}')
    e = quiet(mk(C))
    seen = []
    for flag in (1, 0):
        e.write(A(0x2E40), 4, 0x0007FFF8)
        e.write(A(0x2E44), 4, 0x0007FFF8)
        e.write(A(0xA59C), 1, flag)
        e.call(0x80AFA)
        seen.append((e.read(A(0x2E40), 2), e.read(A(0x2E44), 2)))
    report('H5', seen == [(7, 7), (0, 0)], f'defaults: the two drive counters stay when [A59C] = 1 {seen}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
