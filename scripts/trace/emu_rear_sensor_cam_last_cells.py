#!/usr/bin/env python3
"""Item 884 (plan row 684): the last unnamed RAM cells of the rear sensor, tumble valve and cam tests.  Each writer runs on 300 random states; every write to a cell is compared
   with the kind its label claims.  count = old value + 1 (stops at the top) or 0; flag = 1 or 0; copy = the source cell; zero = 0."""
import os, random, sys
from multiprocessing import Pool
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as TP
import sh2e_emu as EM
SEEDS, STEPS = 300, 6000
ROWS = """
A270 2 zero 0000 1 07D400,07D554,07DF6C
A278 2 zero 0000 1 07D400,07D554,07DF6C
A280 2 zero 0000 1 07D400,07D554,07DF6C
A288 2 zero 0000 1 07D400,07D554,07DF6C
A294 1 value 0000 1 07DC88
A3AC 2 count 0000 0 080852,0808C2
A3BC 2 count 0000 1 08054A
A3BE 2 count 0000 1 08054A
A3C0 2 count 0000 1 0806BC
A3C4 2 count 0000 0 0808C2
A3C6 2 count 0000 0 0808C2
A3C8 2 count 0000 0 0808C2
A3CA 2 count 0000 0 0808C2
A3CC 2 count 0000 0 0808C2
A3CE 2 count 0000 0 080876
A3E4 4 value 0000 1 081120,0818B0
A3F4 1 flag 0000 1 081120
A3F5 1 flag 0000 1 081120
A3F6 1 flag 0000 1 081468
A3F7 1 flag 0000 1 081468
A3F8 1 flag 0000 0 080C7C
A3F9 1 flag 0000 0 080C7C
A3FC 1 flag 0000 1 0810F6
A3FD 1 flag 0000 1 08143E
A3FE 1 flag 0000 1 081038
A3FF 1 flag 0000 1 08138A
A400 1 flag 0000 1 081120,0815B4,081766
A401 1 flag 0000 1 081120,0815B4,081626,081766
A402 1 flag 0000 1 081468,0815B4,081766
A403 1 flag 0000 1 081468,0815B4,081626,081766
A42C 2 count 0000 1 08232E
A42E 2 count 0000 1 08232E
A488 2 value 0000 0 08340C
A490 2 count 0000 1 082BA6
A495 1 value 0000 1 082CF4
A496 1 flag 0000 0 08340C
A497 1 flag 0000 1 08356C
A4C4 4 value 0000 1 083DF0
A4D0 2 value 0000 0 083C70
A4D5 1 value 0000 1 083F8E
A4D6 1 value 0000 1 083ADC
A4D7 1 flag 0000 0 083C70
A4D8 1 flag 0000 1 083EC0
A4DB 1 flag 0000 1 083C70
A4DC 1 flag 0000 1 083C70,083DF0
A4E8 4 copy A4C4 1 083DF0
A4F2 2 count 0000 1 083F8E
A4FF 1 copy A4D8 1 083F48
A500 1 flag 0000 1 083C70,083F48
A501 1 flag 0000 1 083C70
A50A 2 count 0000 1 0846BE
A50C 1 flag 0000 1 08447A
A50D 1 flag 0000 1 0846BE
A50E 1 flag 0000 1 08477C
A524 2 count 0000 1 084CD4
A526 1 flag 0000 0 084B1A
A823 1 flag 0000 1 08CBDA
A895 1 count 0000 0 08E2FC
A896 1 count 0000 0 08E364
A8DC 4 zero 0000 1 08E408
ABE4 1 value 0000 0 090156
ABE6 1 value 0000 0 090156
ABE7 1 value 0000 0 090156
ABE8 1 value 0000 0 090156
ABF5 1 count 0000 0 090272
AC1C 1 flag 0000 0 090EF2
AC1D 1 flag 0000 0 090EF2
AC1F 1 zero 0000 1 0906B2
AC20 1 zero 0000 1 0906B2
AC21 1 zero 0000 1 0906B2
AC3A 1 zero 0000 1 0906B2
AC3B 1 zero 0000 1 0906B2
AC3C 1 zero 0000 1 0906B2
AC3D 1 zero 0000 1 0906B2
AC4C 2 zero 0000 1 0906B2
AC4E 2 zero 0000 1 0906B2
AC5C 2 zero 0000 1 0906B2
AC5E 2 zero 0000 1 0906B2
AD65 1 value 0000 1 0A1CC0,0A5180
ADAA 1 value 0000 1 0A1CC0,0A5180
AF40 2 value 0000 1 0A1200
B234 1 value 0000 1 099590
B3F4 1 value 0000 0 09A3AC
B6F4 4 zero 0000 1 09DCCC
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
