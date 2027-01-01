"""Row 167: the secondary air pump tests 0x08862C, first part: what they do to the pump and valves at a cold start.  Item 360."""
import os
import sys
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
import emu_secondary_air_pump as P
from emu_secondary_air_pump import A, C

GOOD = []


def report(n, ok, text):
    GOOD.append(bool(ok))
    print(f'{n} {"PASS" if ok else "FAIL"} {text}', flush=True)


class Start(P.M):
    """The cold start of item 238 plus the test task of the 32 ms list, called before the pump control."""

    def __init__(s, test=1, allow=1, rise=240., drive=None):
        super().__init__()
        s.test, s.rise, s.drive, s.codes, s.seen = test, rise, drive, [], []
        s.line = 0.
        e = s.e
        for a in range(0xA5F0, 0xA830, 4):
            e.write(A(a), 4, 0)
        for a in range(0x2F64, 0x3060, 4):
            e.write(A(a), 4, 0x0000FFFF)
        for a in range(0xAD52, 0xAE06):
            e.write(A(a), 1, 0)
        e.stub(0x584BE, r0=1)
        e.stub(0x582D2, r0=allow)
        e.stub(0x3AB20, r0=0)
        e.stub(0x58318, r0=0)
        e.stub(0x9EDEC, r0=0)
        e.stub(0x9ED90, fn=lambda m: s.codes.append('P%04X' % int.from_bytes(C[0x9A838 + 20 * (m.R[4] & 255):][:2], 'big')))
        for a, v in ((0x6898, 760.), (0x6624, 200.), (0x6570, 760.), (0x63B0, 13.8), (0x62DC, 2.), (0x63F8, .3), (0x95EC, 30.)):
            s.f(a, v)
        s.w(0x365C, 2000)
        s.w(0x67EE, 0)
        s.call(0x88520)
        e.write(A(0x2F80), 4, (30000 << 16) | (65535 - 30000))

    def f(s, a, v):
        s.e.write(A(a), 4, T.f2b(v))

    def run(s, secs):
        for _ in range(int(secs / .032)):
            t = round((s.t - 31) * .032, 1)
            s.line += .1 * ((s.rise if s.g(0x8E46) else 0.) - s.line)      # builds up in about 0.5 s
            s.f(0x6570, 760. + s.line)
            s.f(0x6624, 1400. if t > 0 else 200.)
            if s.drive is not None and t >= s.drive:
                s.f(0x65FC, 30.)
            if s.test:
                s.call(0x8862C)
            super().go(.0321)
            y = (s.g(0x8E46), s.g(0x8E7F), s.g(0x8E80), s.g(0x8E7E))
            if not s.seen or s.seen[-1][1:] != y:
                s.seen.append((t,) + y)
        return s.seen, sorted(set(s.codes))


def job(k):
    return Start(**k).run(30)


if __name__ == '__main__':
    k = {'no test': dict(test=0), 'test': {}, 'held by a stored code': dict(allow=0), 'no pressure rise': dict(rise=0.), 'drive off at 5 s': dict(drive=5.), 'drive off at 5 s, no test': dict(drive=5., test=0)}
    with Pool(6) as p:
        r = dict(zip(k, p.map(job, k.values(), chunksize=1)))
    for n, v in r.items():
        print('  ', n, v)
    valves = lambda n: [(e[0], e[2], e[3]) for e in r[n][0] if e[0] > 0]
    report('A1', valves('no test') == [(20.0, 0, 0), (22.6, 0, 0)], 'without the test both valves stay open for 20 s')
    report('A2', [e[1:] for e in valves('test')] == [(0, 1), (0, 0), (1, 0), (1, 1), (0, 0), (0, 0)] and valves('test')[0][0] == 3.5 and valves('test')[3][0] == 12.5, f'with it the valves shut in turn from 3.5 to 12.5 s {valves("test")}')
    report('A3', valves('test')[-2:] == valves('no test')[-2:], 'the pump phase ends at the same second either way')
    report('A4', r['held by a stored code'] == r['no test'], 'a stored code of the test list holds the test off')
    report('A5', 'P0410' in r['no pressure rise'][1] and r['test'][1] == [], f'no pressure rise with the pump on: {r["no pressure rise"][1]}; good pressure: {r["test"][1]}')
    report('A6', r['drive off at 5 s'][0][-1][0] <= r['drive off at 5 s, no test'][0][-1][0] + .1, 'driving off ends it as before, the test does not hold the pump on')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
