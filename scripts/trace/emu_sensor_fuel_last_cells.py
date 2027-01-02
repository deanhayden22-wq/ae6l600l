#!/usr/bin/env python3
"""Item 882 (plan row 682): the last unnamed RAM cells of sensors, fuel, idle and timing.  Each writer runs on 300 random states; every write to a cell is compared
   with the kind its label claims.  count = old value + 1 (stops at the top) or 0; flag = 1 or 0; copy = the source cell; zero = 0."""
import os, random, sys
from multiprocessing import Pool
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as TP
import sh2e_emu as EM
SEEDS, STEPS = 300, 6000
ROWS = """
2016 1 copy 2004 1 02E45C
2028 1 copy 2004 1 02E050,02E1A2,02E45C
206C 1 value 0000 1 01076A,010B2A
219C 4 value 0000 1 01FA78,01FAFC
2340 4 value 0000 1 027C20,0280CC
2C00 2 value 0000 1 07C6A4,07C994
2C9C 2 value 0000 1 07C6A4,07C994
3060 4 value 0000 1 08C326,08C374,08C3D0,08CAB4
3068 4 value 0000 1 08C326,08C374,08C3D0,08CAB4
3070 4 value 0000 1 08C326,08C374,08C3D0,08CAB4
31E8 4 value 0000 1 03CCA4,03CF96
3478 4 value 0000 1 09139A,0914B6
3810 4 value 0000 1 09F952
4000 4 value 0000 0 010290,010398
40F7 1 value 0000 1 005004
41F4 1 zero 0000 1 0083B8,0084D8
41F5 1 zero 0000 1 0083B8,0084D8
4210 4 zero 0000 0 0083B8
429B 1 zero 0000 1 009860
429C 1 zero 0000 1 009860
43EC 1 count 0000 1 00C3DA
43F4 1 flag 0000 1 00C3DA
43F8 1 zero 0000 1 00BF80
4510 1 flag 0000 1 00D7BC,00D8D0,00D940
451C 1 value 0000 1 00D7BC,00D8D0,00D940
5BC4 4 value 0000 1 010E12
5BCC 4 value 0000 1 010F4C
5C18 4 value 0000 0 012B16
5C1C 4 value 0000 0 012B16
5C30 4 value 0000 0 012EBE
5C42 2 count 0000 1 013040
5C49 1 flag 0000 0 012B16
5C64 2 count 0000 0 012B16
5C6C 1 flag 0000 0 012B16
5C6D 1 flag 0000 0 012B16
5C6E 1 value 0000 0 012B16
62C4 4 copy 62B0 1 01EBE0
6556 1 flag 0000 1 021B64
6557 1 flag 0000 1 021B64
6558 1 flag 0000 1 021B64
6688 4 copy 6684 1 0238B2
66C0 4 copy 66BC 1 0238B2
6784 1 zero 0000 1 0239F2
67D0 4 copy 67CC 1 0232A6
6956 1 copy 6955 1 025D4A
6965 1 copy 6964 1 025D4A
6974 1 copy 6973 1 025D4A
6983 1 copy 6982 1 025D4A
6992 1 copy 6991 1 025D4A
69A1 1 copy 69A0 1 025D4A
6A68 4 value 0000 1 027C20
6A70 4 copy 6A6C 1 027E34
6AE4 1 count 0000 1 02A46C
6AF7 1 value 0000 1 02A46C
6B0D 1 flag 0000 1 02A1BC
725D 1 flag 0000 0 02E968
7465 1 flag 0000 1 031A6A
7466 1 flag 0000 1 031A6A
7469 1 copy 7C9A 1 031A6A
746C 4 value 0000 1 031A6A
7470 1 copy 7466 1 031A6A
7471 1 flag 0000 1 031A6A
7488 4 value 0000 0 031DB4
748C 4 value 0000 0 031F98
7490 4 value 0000 0 031F98
7494 4 value 0000 0 031F98
7498 4 value 0000 0 031F98
749C 4 value 0000 0 031F98
74A0 4 value 0000 0 031F98
74A4 4 value 0000 0 031F98
74A8 4 value 0000 0 032042
74AC 4 value 0000 0 032042
74B0 4 value 0000 0 032042
74B4 4 value 0000 0 032042
74B8 4 value 0000 0 0320AC
74C8 4 zero 0000 1 031C9C
74CC 4 value 0000 0 0320AC
7578 4 value 0000 0 032204
757C 4 value 0000 1 031C9C,032204
7624 4 value 0000 0 032204
7628 4 value 0000 0 032204
762C 4 value 0000 0 032204
7734 4 copy 7348 1 032AA8,032E28
77B7 1 flag 0000 0 032E28
77E0 4 value 0000 0 033D1C
78A7 1 count 0000 1 034DD6
78A8 1 count 0000 1 034DD6
78BC 4 value 0000 1 035340
78C0 4 value 0000 1 035340
78C4 4 value 0000 1 0353BC
78C8 4 value 0000 1 0353BC
78CC 4 value 0000 1 0353BC
78D0 4 value 0000 1 0353BC
78D4 4 value 0000 1 0353BC
78D8 4 value 0000 1 0353BC
78DC 4 value 0000 1 0353BC
78E0 4 value 0000 1 0353BC
78E4 4 value 0000 1 0355B8
78E8 4 value 0000 1 0355B8
78EC 4 value 0000 1 0355B8
78F0 4 value 0000 1 0355B8
78F4 4 value 0000 1 0355B8
78F8 4 value 0000 1 0355B8
78FC 4 value 0000 1 0355B8
7900 4 value 0000 1 0355B8
7908 4 value 0000 1 034F28,034F94,0355B8
790C 4 copy 318C 1 034F28
7930 4 value 0000 1 0355B8
7934 4 value 0000 1 0355B8
794A 2 count 0000 1 0359A4
794E 1 count 0000 1 0359A4
794F 1 count 0000 1 0359A4
7AE8 4 value 0000 0 03802E
7AF1 1 count 0000 0 038076
7DA9 1 flag 0000 1 03D856,03DB16
7DAA 1 value 0000 1 03D856,03DB16
7DAB 1 flag 0000 1 03D856,03DB16
7DAC 2 value 0000 1 03D856
7DAE 1 flag 0000 1 03D698,03D856
7DAF 1 zero 0000 1 03D856,03DB16
7DB0 4 value 0000 1 03D7F0
7DB4 1 zero 0000 1 03D7F0
8099 1 value 0000 1 042A78
81D4 1 copy 8DB0 1 043FE0
82C0 1 value 0000 1 0471E8,047468,04767C
82C1 1 value 0000 1 0471E8,047468
82C2 1 flag 0000 1 046CD0,0471E8
82C9 1 flag 0000 1 0471E8,047468
87FC 4 copy 87F8 1 050222
8824 4 copy 8800 1 050222
8898 4 value 0000 1 050222
88C0 4 value 0000 1 050222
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
