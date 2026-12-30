"""Row 176: the air pump tests, second part: does any result change the pump, the valves or fuel, and which fault gives which code.  Item 367."""
import os
import sys
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from emu_air_pump_tests import Start, report, GOOD
from emu_torque_self_tests import BINS

SECOND = (0x89830, 0x89AB6, 0x89D28, 0x8A028, 0x8A27C, 0x8A4BC, 0x8A682, 0x8A8AC, 0x8AA8A, 0x8ABC4, 0x8AD02, 0x8ADF6, 0x8B00E, 0x8B11E,
          0x8B53C, 0x8B55C, 0x8B58C, 0x8B5AA, 0x8B8BE, 0x8BA7C)


class Valves(Start):
    """Air line pressure that depends on the valves: shutting them raises it.  stuck = {valve: position it really has}.  The numbers are mine."""
    stuck, levels, pulse = {}, (240., 320., 480.), 1.

    def really_open(s):
        return s.stuck.get(1, s.g(0x8E7F)) + s.stuck.get(2, s.g(0x8E80))

    @property
    def rise(s):
        return s.levels[2 - s.really_open()]

    @rise.setter
    def rise(s, v):
        pass

    def call(s, f, *a, **k):
        """Before each 32 ms pass: the 4 ms and 8 ms halves of the test, with exhaust pulses in the line while a valve is really open."""
        if f == 0x8862C and 0 < s.t * .032 < 16:
            n = s.really_open()
            s.f(0x95EC, (.01, .3 * s.pulse, .6 * s.pulse)[n])
            for i in range(8):
                super().call(0x885D6)
                if i % 2:
                    s.w(0x402E, 30000 + (-1) ** (i // 2) * int((4, 1500, 3000)[n] * s.pulse))
                    super().call(0x88600)
        return super().call(f, *a, **k)


def job(k):
    skip, stuck = k.pop('skip', 0), k.pop('stuck', None)
    gone = k.pop('gone', 0)
    if stuck is None:
        s = Start(**k)
    else:
        s = Valves(**k)
        s.stuck = stuck
        if gone:
            s.levels, s.pulse = (0., 0., 0.), 0.
    if skip:
        for f in SECOND:
            s.e.stub(f, r0=0)
    out, codes = s.run(25)
    return out, codes


if __name__ == '__main__':
    k = {'good': dict(stuck={}), 'good, second part skipped': dict(stuck={}, skip=1), 'no pump, no valves (blocked off)': dict(stuck={}, gone=1),
         'valve 1 stuck open': dict(stuck={1: 1}), 'valve 2 stuck open': dict(stuck={2: 1}), 'both stuck open': dict(stuck={1: 1, 2: 1}),
         'valve 1 stuck shut': dict(stuck={1: 0}), 'valve 2 stuck shut': dict(stuck={2: 0}), 'both stuck shut': dict(stuck={1: 0, 2: 0})}
    with Pool(6) as p:
        r = dict(zip(k, p.map(job, k.values(), chunksize=1)))
    for n, v in r.items():
        print('  ', n, v[1], v[0][2:])
    codes = {n: v[1] for n, v in r.items()}
    back = {n: next(e[0] for e in v[0] if e[0] > 4.5 and e[2] == e[3] == 1) for n, v in r.items()}
    report('B1', back['good'] == 6.5 and back['good, second part skipped'] == 15.5, f'the second part ends the valve steps early: valves both open again at {back["good"]} s, without it {back["good, second part skipped"]} s')
    report('B2', all(v[0][-2:] == r['good'][0][-2:] for v in r.values()), 'the pump phase itself always ends at the same second')
    report('B4', codes['good'] == [] and codes['valve 1 stuck shut'] == ['P2441'] and codes['valve 2 stuck shut'] == ['P2443'] and codes['both stuck shut'] == ['P2441', 'P2443'], 'stuck shut: P2441, P2443')
    report('B5', codes['valve 1 stuck open'] == ['P0411', 'P2440'] and codes['valve 2 stuck open'] == ['P0411', 'P2442'], 'stuck open: P2440, P2442, each with P0411')
    print('   blocked off:', codes['no pump, no valves (blocked off)'], 'both open again at', back['no pump, no valves (blocked off)'])
    en = {n: [R[0x9A770 + i] for i in (106, 107, 108, 109, 119, 120, 121, 122)] for n, R in BINS.items()}
    report('B3', en['stock'] == [1] * 8 and en['20.19c'] == en['20.19e'] == [1] + [0] * 7, f'codes on (P2011, P2444, P0411, P0410, P2443, P2442, P2441, P2440): {en}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
