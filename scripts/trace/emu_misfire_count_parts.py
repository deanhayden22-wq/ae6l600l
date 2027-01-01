"""Row 169: the misfire counting parts read only by emulation so far.  Item 362."""
import os
import sys
from itertools import product
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk
from emu_catalyst_test_start import quiet, report, GOOD, fw

COUNT = {1: 0x9FD1, 2: 0x9FD2, 3: 0x9FD3, 4: 0x9FD4}


def counted(window, now, cand, seen, other):
    """Which cylinder's live count goes up for this window, with the bits of [A186], [A170], [A173], [A171]."""
    e = quiet(mk(C))
    for a in range(0x9FA8, 0x9FE0):
        e.write(A(a), 1, 0)
    e.stub(0x76032, r0=0)
    e.stub(0x583D2, r0=0)
    e.write(A(0x9FC6), 1, window)
    for a, v in ((0xA186, now), (0xA170, cand), (0xA173, seen), (0xA171, other), (0xA177, 0), (0xA188, 0)):
        e.write(A(a), 1, v)
    e.call(0x792A2)
    return [c for c, a in COUNT.items() if e.read(A(a), 1)], e.read(A(0x9FA8), 2), e.read(A(0xA188), 1)


if __name__ == '__main__':
    r = {w: counted(w, 0xFF, 0, 0, 0) for w in range(4)}
    report('C1', {w: v[0] for w, v in r.items()} == {0: [4], 1: [1], 2: [3], 3: [2]}, f'crank window -> cylinder {{w: v[0] for w, v in r.items()}}: windows run in firing order 1, 3, 2, 4'.replace('{w: v[0] for w, v in r.items()}', str({w: v[0] for w, v in r.items()})))
    bit = {0: 3, 1: 0, 2: 1, 3: 2}
    ok, n = True, 0
    for w, now, cand, seen, other in product(range(4), (0, 1), (0, 1), (0, 1), (0, 1)):
        b = bit[w]
        got = bool(counted(w, now << b, cand << b, seen << (b + 4), other << (b + 4))[0])
        want = bool(now or (cand and not (seen and other)))
        ok &= got == want
        n += 1
    report('C2', ok, f'a window counts when its bit in [A186] is set, or its bit in [A170] is set and not both high bits in [A173] and [A171]; {n} combinations')
    report('C3', all(v[1] == 1 for v in r.values()), 'every counted window also adds one to the total [9FA8]')
    e = quiet(mk(C))
    e.write(A(0x9FAC), 2, 5)
    seen = []
    for k in range(28):
        e.write(A(0x9FC6), 1, k % 4)
        e.call(0x7A708)
        seen.append(e.read(A(0x9FAC), 2))
    report('C4', seen[1] == 4 and seen[17] == 0 and seen[-1] == 0, 'countdown [9FAC] goes down once per 4 windows (two turns) and stops at 0')
    e = quiet(mk(C))
    e.stub(0x3AB20, r0=0)
    e.stub(0x7757C, r0=0)
    e.write(A(0x9FAC), 2, 0)
    e.call(0x74A82)
    w = e.read(A(0x9FAC), 2)
    report('C5', w == int.from_bytes(C[0xC48B4:0xC48B6], 'big') and e.read(A(0xA157), 1) == C[0xC4772], f'start-up loads [9FAC] = {w} two-turn steps and the test values [A157..A15A]')
    same = all(R[a:b] == C[a:b] for R in BINS.values() for a, b in ((0x74A82, 0x7515E), (0x75C4A, 0x76032), (0x792A2, 0x79558), (0xC4750, 0xC4780), (0xC48A0, 0xC48C0)))
    report('C6', same, 'code and constants of these parts are the same in stock, 20.19c and 20.19e')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
