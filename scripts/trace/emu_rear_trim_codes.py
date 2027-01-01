"""Row 170: P2096 / P2097, the rear oxygen sensor's trim centre [318C] past its limits.  Item 363."""
import os
import sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

NAME = {70: 'P2096', 77: 'P2097'}


def run(centre, ready=1, secs=20., then=None, allowed=1):
    """Returns the events (seconds, set / good, code)."""
    e = quiet(mk(C))
    for a in range(0xA820, 0xA840):
        e.write(A(a), 1, 0)
    for a in (0x3078, 0x307A):
        e.write(A(a), 2, 0x00FF)
    for a in range(0x399E, 0x3A52, 2):
        e.write(A(a), 2, 0x00FF)
    for a in range(0x3B06, 0x3BBA, 2):
        e.write(A(a), 2, 0x00FF)
    e.stub(0x582D2, r0=allowed)
    e.stub(0x584BE, r0=1)
    e.said, n = [], [0]
    e.stub(0x9ED90, fn=lambda m: e.said.append((round(n[0] * .256, 1), 'set', NAME.get(m.R[4] & 255))))
    e.stub(0x9EDEC, fn=lambda m: e.said.append((round(n[0] * .256, 1), 'good', NAME.get(m.R[4] & 255))))
    e.write(A(0x8E98), 1, 0)
    e.write(A(0x7950), 1, ready)
    fw(e, 0x6624, 2500.)
    fw(e, 0x6350, 90.)
    for k in range(int(secs / .256)):
        n[0] = k + 1
        fw(e, 0x318C, centre)
        e.call(0x8C3F4, max_steps=10**9)
    first = {}
    for t, w, c in e.said:
        first.setdefault((w, c), t)
    return first


def job(k):
    return run(**k)


if __name__ == '__main__':
    k = {}
    for v in (-.032, -.026, -.024, -.022, -.02, 0., .02, .027, .029, .04, .045):
        k[v] = dict(centre=v)
    k['not ready'] = dict(centre=.04, ready=0)
    k['held'] = dict(centre=.04, allowed=0)
    with ProcessPoolExecutor(6) as p:
        r = dict(zip(k, p.map(job, k.values())))
    for n, v in r.items():
        print('  ', n, v)
    s = {n: sorted(c for w, c in v if w == 'set') for n, v in r.items()}
    report('R1', all(s[v] == ['P2097'] for v in (.029, .04, .045)) and not any(s[v] for v in (0., .02, .027)), 'P2097 when the trim centre is +0.028 lambda or more')
    report('R2', all(s[v] == ['P2096'] for v in (-.032, -.026)) and not any(s[v] for v in (-.022, -.02)), 'P2096 when it is under -0.024')
    t = {v for n, x in r.items() for (w, c), v in x.items() if w == 'set'}
    report('R3', len(t) == 1, f'time from ready to the code: {t} s')
    report('R4', not s['not ready'] and not s['held'], 'nothing while [7950] is 0 or another stored code of list 6 holds it')
    en = {n: (R[0x9A770 + 70], R[0x9A770 + 77]) for n, R in BINS.items()}
    report('R5', en == {'stock': (1, 1), '20.19c': (0, 0), '20.19e': (0, 0)}, f'switched on (P2096, P2097) {en}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
