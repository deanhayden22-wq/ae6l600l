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
    stuck, levels = {}, (240., 320., 480.)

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
        if f == 0x8862C:
            n = s.really_open()
            s.f(0x95EC, (.01, .3, .6)[n])
            for i in range(8):
                super().call(0x885D6)
                if i % 2:
                    s.w(0x402E, 30000 + (-1) ** (i // 2) * (4, 1500, 3000)[n])
                    super().call(0x88600)
        return super().call(f, *a, **k)


def job(k):
    skip, stuck = k.pop('skip', 0), k.pop('stuck', None)
    if stuck is None:
        s = Start(**k)
    else:
        s = Valves(**k)
        s.stuck = stuck
    if skip:
        for f in SECOND:
            s.e.stub(f, r0=0)
    out, codes = s.run(30)
    return out, codes


if __name__ == '__main__':
    k = {'good': dict(stuck={}), 'good, second part skipped': dict(stuck={}, skip=1), 'no pump pressure': dict(rise=0.),
         'valve 1 stuck open': dict(stuck={1: 1}), 'valve 2 stuck open': dict(stuck={2: 1}), 'both stuck open': dict(stuck={1: 1, 2: 1}),
         'valve 1 stuck shut': dict(stuck={1: 0}), 'valve 2 stuck shut': dict(stuck={2: 0}), 'both stuck shut': dict(stuck={1: 0, 2: 0})}
    with Pool(6) as p:
        r = dict(zip(k, p.map(job, k.values(), chunksize=1)))
    for n, v in r.items():
        print('  ', n, v[1], v[0][2:])
    en = {n: [R[0x9A770 + i] for i in (106, 107, 108, 109, 119, 120, 121, 122)] for n, R in BINS.items()}
    report('B3', en['stock'] == [1] * 8 and en['20.19c'] == en['20.19e'] == [1] + [0] * 7, f'codes on (P2011, P2444, P0411, P0410, P2443, P2442, P2441, P2440): {en}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
