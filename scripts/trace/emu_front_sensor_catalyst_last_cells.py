#!/usr/bin/env python3
"""Item 883 (plan row 683): the last unnamed RAM cells of the front sensor, cam rest and catalyst tests.  Each writer runs on 300 random states; every write to a cell is compared
   with the kind its label claims.  count = old value + 1 (stops at the top) or 0; flag = 1 or 0; copy = the source cell; zero = 0."""
import os, random, sys
from multiprocessing import Pool
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as TP
import sh2e_emu as EM
SEEDS, STEPS = 300, 6000
ROWS = """
9321 1 count 0000 0 066A0C
9322 1 count 0000 0 066ABC
932F 1 flag 0000 0 066D5E
9330 1 flag 0000 0 066D5E
9331 1 flag 0000 0 066E2E
9332 1 flag 0000 0 066E2E
937C 4 value 0000 1 06819E
9384 4 value 0000 1 0685C0
9390 4 value 0000 1 0680C0
9394 4 value 0000 0 06874C
939C 4 value 0000 0 0686CA
93D4 4 value 0000 1 068F62
940C 4 value 0000 1 069C80
9410 4 value 0000 1 069C80
941C 4 value 0000 1 069EDE
9420 4 value 0000 1 069EDE
9424 4 value 0000 1 069EDE
9428 4 value 0000 1 069EDE
942C 4 value 0000 1 069EDE
9430 4 value 0000 1 069EDE
9434 4 value 0000 1 069EDE
9438 4 value 0000 1 069EDE
943C 4 value 0000 1 06A0B0
9440 4 value 0000 1 06A0B0
9444 4 value 0000 1 06A0B0
9448 4 value 0000 1 06A0B0
944C 4 value 0000 1 06A0B0
9450 4 value 0000 1 06A0B0
9454 4 value 0000 1 06A0B0
9458 4 value 0000 1 06A0B0
945C 2 count 0000 1 0680C0
946A 2 count 0000 1 068972
946C 2 count 0000 1 068972
9472 2 copy 946C 1 068972
9474 2 copy 946C 1 068972
9476 2 value 0000 1 068E7E,068F62
9478 2 zero 0000 1 068F62
947A 2 copy 9476 1 068F62
947C 2 copy 9482 1 068F62
947E 2 value 0000 1 068E7E,068F62
9480 2 count 0000 1 068E7E,068F62
9482 2 value 0000 1 068E7E,068F62
9484 2 count 0000 1 068E7E,068F62
9488 2 count 0000 1 069A56
948A 2 count 0000 1 069EDE
948C 2 value 0000 1 069EDE
948E 2 count 0000 1 06A0B0
9490 2 value 0000 1 06A0B0
94A4 1 count 0000 1 069A56,069D38
94A8 1 flag 0000 0 06AFD4
94A9 1 flag 0000 0 06AFD4
94AA 1 flag 0000 0 067D18
94AB 1 value 0000 0 067D18
94AC 1 flag 0000 1 06819E
94AD 1 value 0000 0 06847E
94AE 1 flag 0000 1 068D92
94AF 1 flag 0000 1 068CAC
951C 2 value 0000 0 067D18
951E 2 count 0000 0 067D18
9520 2 count 0000 0 067D18
952A 2 value 0000 0 0693EC
952E 2 value 0000 0 0693EC
9530 2 count 0000 0 0693EC
9532 2 count 0000 0 0693EC
9545 1 count 0000 1 06B4CE
9546 1 count 0000 0 06B5CC
9547 1 count 0000 0 06B5CC
956C 2 count 0000 1 06C00A
956E 2 count 0000 1 06C00A
9570 2 count 0000 1 06C00A
9572 2 count 0000 1 06C00A
9574 2 count 0000 1 06C2A8
9576 2 count 0000 1 06C2A8
9650 4 value 0000 1 06EDC6
9658 4 value 0000 0 06E876
965C 4 value 0000 0 06E876
9660 4 value 0000 1 06EDC6
9670 4 value 0000 1 06EDC6
9678 2 count 0000 1 06EDC6
9680 1 flag 0000 0 06EBBE
968C 2 count 0000 1 06EA58
968E 2 count 0000 1 06EA58
9690 2 count 0000 0 06EBBE
9692 2 count 0000 0 06EC64
9694 2 count 0000 0 06EC64
96AD 1 count 0000 0 06F356
97BC 1 flag 0000 1 071D14
97DE 1 count 0000 1 071F48
97DF 1 count 0000 1 072108
9808 4 value 0000 0 074054
9810 4 value 0000 0 07411E
9838 4 value 0000 0 073BF0
9844 2 value 0000 0 0742C4
984F 1 flag 0000 0 0742C4
98D8 2 count 0000 1 0731C4,073BF0
98DA 2 count 0000 1 0731C4,073BF0
98DE 2 count 0000 0 07396E
98E0 2 count 0000 1 0731C4,0742C4
98E2 1 count 0000 1 0731C4,074054
98E3 1 count 0000 1 0731C4,07411E
98E4 1 count 0000 1 0731C4,073BF0
98EC 1 flag 0000 1 0731C4,07396E
98EF 1 zero 0000 1 0731C4
98F0 1 zero 0000 1 0731C4
98F4 1 flag 0000 1 074A54,076032
992C 4 zero 0000 1 076164
"""
X = [(int(a, 16), int(s), k, int(c, 16), int(o), [int(f, 16) for f in w.split(',') if f]) for a, s, k, c, o, w in (x.split(' ') for x in ROWS.strip().splitlines())]


def job(fn):
    want = {a: (s, k, c) for a, s, k, c, o, w in X if fn in w}; seen, bad = {}, []

    class M(TP.P):
        def write(s, a, n, v):
            c = a & 0xFFFF
            if c in want and (a & 0xFFFFFFFF) < TP.STACK:
                sz, k, src = want[c]; top = (1 << 8 * n) - 1; old, v2 = int(s.read(a, n)) & top, int(v) & top
                good = n == sz and {'count': v2 in (0, min(old + 1, top)), 'flag': v2 < 2, 'zero': v2 == 0, 'value': True, 'copy': src and v2 == int(s.read(0xFFFF0000 | src, n)) & top}[k]
                seen[c] = seen.get(c, 0) + 1
                if not good and len(bad) < 5: bad.append((f'{c:04X}', k, old, v2, f'{s.pc:06X}'))
            super().write(a, n, v)
    for seed in range(SEEDS):
        m = M(TP.C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, fn); r = random.Random(seed)
        for i in range(4): m.R[4 + i] = r.choice((0, 0, 1, 1, 2, 3)); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
        for i in range(8, 15): m.R[i] = 0
        m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, fn; n = 0
        try:
            while m.pc != EM.RETURN_MAGIC and n < STEPS:
                n += 1
                if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                m.step()
        except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return seen, bad


if __name__ == '__main__':
    seen, bad = {}, []
    with Pool(5) as p:
        for s, b in p.imap_unordered(job, sorted({f for x in X for f in x[5]})):
            bad += b
            for c, n in s.items(): seen[c] = seen.get(c, 0) + n
    print('PASS ' if not bad else 'FAIL ', f'O1  {sum(seen.values())} writes to {len(seen)} of {len(X)} cells, {len(bad)} unlike the label', bad[:5])
    miss = [f'{x[0]:04X}' for x in X if x[4] != (x[0] in seen)]
    print('PASS ' if not miss else 'FAIL ', f'O2  {len(X) - len(seen)} cells were not written in these runs; their labels rest on the bytes', miss[:5])
    ok = not (bad or miss); print(f'\n{sum(seen.values())} writes.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
