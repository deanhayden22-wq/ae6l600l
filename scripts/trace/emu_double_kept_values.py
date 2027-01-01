#!/usr/bin/env python3
"""Corrections item 302: the 43 double-kept values that 0x08641C sums (pair 3 to the second chip, P0604).

  I1  same code in stock, 20.19c and 20.19e
  P1  the pairs, found by changing one RAM cell at a time: 43 values, 43 inverted copies
  W1  the start-up functions and then the 11 periodic writers, 200 random states: every pair in step
  W2  the start-up functions alone: which pairs are not yet in step
  T1  one value changed without its copy: calls until P0604; both changed: never; while [AF3D] = 1: never
  R1  the power-on RAM test result also gives P0604
  L1  [2F1C] and [2F1E] are P0604
  K1  the launch patch and the SSM read patch write none of the 86 cells
"""
import os, random, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import multiprocessing as mp
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

PAIRS = [(0x20F4, 0x6264), (0x64C0, 0x6510), (0x21D4, 0x6514), (0x64B0, 0x651C), (0x64A8, 0x6518), (0x64D8, 0x6524), (0x64DC, 0x6528), (0x64B8, 0x6520),
         (0x6624, 0x67AC), (0x6794, 0x67B0), (0x679C, 0x67B4), (0x67A4, 0x67B8), (0x842C, 0x8468), (0x8438, 0x8464), (0x8448, 0x8470), (0x8444, 0x8474),
         (0x8440, 0x846C), (0x85B8, 0x8680), (0x85BC, 0x8684), (0x85EC, 0x8688), (0x85F4, 0x868C), (0x85FC, 0x8690), (0x85DC, 0x8694), (0x8574, 0x8698),
         (0x8564, 0x869C), (0x856C, 0x86A0), (0x85E4, 0x86A4), (0x855C, 0x86A8), (0x8558, 0x86AC), (0x8550, 0x86B0), (0x8584, 0x86B4), (0x85C0, 0x86B8),
         (0x85C4, 0x86BC), (0x8554, 0x867C), (0x8570, 0x86C0), (0x8798, 0x87D4), (0x8CE0, 0x8CE4), (0x9758, 0x6AA8), (0x975C, 0x6AAC), (0x6155, 0x6173),
         (0x5D86, 0x5DF2), (0x9768, 0x6AB0), (0x2508, 0x6AB1)]
BYTE = {0x6155, 0x5D86, 0x9768, 0x2508}
INIT = [0x2121C, 0x4F26C, 0x4F574, 0x4FDB8, 0x7052C, 0x142CC, 0x1A090, 0x1DC14, 0x238EA]
LIVE = [0x21094, 0x4F1E8, 0x4F2FC, 0x4FD4C, 0x56AA4, 0x1436E, 0x1A0E0, 0x705BC, 0x232A6, 0x23286, 0x23762]
ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def width(v):
    return 1 if v in BYTE else 4


def out_of_step(e):
    r = []
    for v, i in PAIRS:
        n = width(v)
        if e.read(A(v), n) ^ e.read(A(i), n) != (1 << 8 * n) - 1:
            r.append(f'{v:04X}')
    return r


def zero(img=C):
    e = mk(img)
    for a in range(0x2000, 0xBF00):
        e.write(A(a), 1, 0)
    return e


def found():
    """cells whose change moves the first sum, and those that move the second"""
    e = zero()
    rd, o = [], e.read

    def r(a, n):
        if 0xFFFF2000 <= a < 0xFFFFA000 and (a & 0xFFFF, n) not in rd:
            rd.append((a & 0xFFFF, n))
        return o(a, n)
    e.read = r
    call(e, 0x8641C)
    e.read = o

    def sums(cell=None):
        for a, n in rd:
            e.write(A(a), n, 1 if (a, n) == cell else 0)
        call(e, 0x8641C)
        return e.read(A(0xA595), 1), e.read(A(0xA596), 1)
    b = sums()
    s = {c: sums(c) for c in rd}
    return [c[0] for c in rd if s[c][0] != b[0]], [c[0] for c in rd if s[c][1] != b[1]]


def state(seed):
    r = random.Random(seed)
    e = mk(C)
    for a in range(0x4000, 0xA000, 4):
        e.write(A(a), 4, T.f2b(r.choice([0., 1., r.uniform(0, 7000), r.uniform(0, 100), r.uniform(0, 1)])))
    for f in INIT:
        call(e, f)
    first = out_of_step(e)
    for f in LIVE:
        call(e, f)
    return first, out_of_step(e)


def in_step():
    e = zero()
    for v, i in PAIRS:
        e.write(A(i), width(v), (1 << 8 * width(v)) - 1)
    return e


def until(change, af3d=0, n=60):
    e = in_step()
    change(e)
    e.write(A(0xAF3D), 1, af3d)
    e.write(A(0x2F1C), 2, 0x00FF)
    e.write(A(0x2F1E), 2, 0x00FF)
    for k in range(1, n + 1):
        call(e, 0x8641C)
        if e.read(A(0x2F1E), 1) == 1:
            return k
    return None


def main():
    report('I1', all(b[0x86310:0x87078] == C[0x86310:0x87078] and b[0xC481E:0xC4822] == C[0xC481E:0xC4822] for b in BINS.values()), '0x086310..0x087077 and its two limits are the same bytes in stock, 20.19c and 20.19e')
    v, i = found()
    report('P1', v == [p[0] for p in PAIRS] and i == [p[1] for p in PAIRS], f'{len(v)} cells move the first sum, {len(i)} the second')
    with mp.get_context('fork').Pool(8) as p:
        r = p.map(state, range(200))
    late = sorted({c for a, _ in r for c in a})
    report('W1', all(b == [] for _, b in r), f'out of step after the periodic writers, 200 states: {sorted({c for _, b in r for c in b})}')
    report('W2', late == ['6624', '6794', '679C', '67A4', '8CE0'], f'not yet in step after my nine start-up functions alone: {late}')
    one = lambda e: e.write(A(0x6624), 4, T.f2b(3001.))
    blind = until(lambda e: e.write(A(0x6624), 4, T.f2b(3000.)))

    def two(e):
        one(e)
        e.write(A(0x67AC), 4, T.f2b(3001.) ^ 0xFFFFFFFF)
    t = (until(lambda e: None), until(one), until(two), until(one, 1))
    report('T1', t == (None, 16, None, None) and blind is None, f'calls until [2F1E] = 1: in step {t[0]}, rpm changed alone to 3001 {t[1]} (to 3000, whose bytes add up to 0: {blind}), rpm and copy {t[2]}, alone with [AF3D] = 1 {t[3]}')

    def ram(a, b):
        e = zero()
        e.write(A(0x5B89), 1, a)
        e.write(A(0x5B88), 1, b)
        call(e, 0x86394)
        return e.read(A(0x2F1C), 1)
    q = (ram(0, 0), ram(1, 0), ram(0, 1))
    report('R1', q == (0, 1, 1), f'[2F1C] for RAM test results ([5B89], [5B88]) = 00, 10, 01: {q}')

    def codes(cell):
        e = zero()
        e.write(A(cell), 1, 1)
        s = []
        e.stub(0x9ED90, fn=lambda m: s.append(m.R[4] & 0xFF))
        e.stub(0x9EDEC, r0=0)
        call(e, 0x707A8)
        return ['P' + C[0x9A834 + 20 * k + 4:0x9A834 + 20 * k + 6].hex().upper() for k in s]
    l = codes(0x2F1C), codes(0x2F1E)
    report('L1', l == (['P0604'], ['P0604']), f'{l}')
    cells = {c + k for p in PAIRS for c in p for k in range(width(p[0]))}
    lit = {}
    for n, lo, hi in (('launch', 0xF1000, 0xF1058), ('SSM', 0x9A3C2, 0x9A474)):
        lit[n] = [w & 0xFFFF for w in (int.from_bytes(C[a:a + 4], 'big') for a in range((lo + 3) & ~3, hi - 3, 4)) if w >> 16 == 0xFFFF]
    stores = [C[a:a + 2].hex() for a in range(0xF1000, 0xF1038, 2) if (C[a] >> 4 == 2 and C[a + 1] & 15 in (0, 1, 2, 4, 5, 6)) or C[a] >> 4 == 1 or C[a] in (0x80, 0x81, 0xC0, 0xC1, 0xC2) or (C[a] >> 4 == 0 and C[a + 1] & 15 in (4, 5, 6))
              or (C[a] >> 4 == 15 and C[a + 1] & 15 in (7, 10, 11))]
    report('K1', stores == [] and not cells & set(lit['SSM']), f'launch patch: {len(stores)} store instructions; RAM addresses in its data {[hex(x) for x in lit["launch"]]}; SSM patch: {[hex(x) for x in lit["SSM"]]}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
