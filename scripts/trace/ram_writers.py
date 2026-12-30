#!/usr/bin/env python3
"""Which RAM cells does the ROM read but never write?  Two independent looks:
  static   scripts/mapping/function_census.reg_states: every load and store whose address is known from the registers (GBR, literal,
           displacement, @(r0,Rn)), plus and/or/xor/tst.b #imm,@(r0,gbr)
  running  every census function on many random states (table_probe.P); every byte it writes is recorded with the function that wrote it.
           That finds writes through a pointer argument, an index or a helper.  Several start pointers are tried for r4..r7: the RAM
           addresses that callers load as literals.
A cell in neither list is a LEAD for 'never written': the block copies, the chip's own DMA and the start-up loops are listed apart."""
import collections, json, os, random, sys
from multiprocessing import Pool
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
import function_census as fc, table_probe as TP
import sh2e_emu as EM
C = TP.C
FUN = json.load(open(os.path.join(R_, 'disassembly', 'maps', 'function_census.json')))['functions']
ENTRY = [int(f['entry'], 16) for f in FUN]
LO, HI = 0x2000, 0xBF00
SIZE = {0: 1, 1: 2, 2: 4}


def static(e):
    """[(cell, size, 'R'/'W', pc)] and, at every call, the RAM addresses in r4..r7"""
    st, out, args = fc.reg_states(C, e), [], []
    gb = {fc.single(s[(fc.u16(C, pc) >> 8) & 15]) for (pc, _), s in st.items() if fc.u16(C, pc) & 0xF0FF == 0x401E}
    g = next(iter(gb)) if len(gb) == 1 else None
    for (pc, _), s in st.items():
        w = fc.u16(C, pc)
        o, n, m, l = w >> 12, (w >> 8) & 15, (w >> 4) & 15, w & 15
        v = lambda r: fc.single(s[r])
        d = lambda b, x: None if b is None or x is None else (b + x) & 0xFFFFFFFF
        a = k = None
        z = 4
        if o == 2 and l < 3:
            a, k, z = v(n), 'W', SIZE[l]
        elif o == 2 and l in (4, 5, 6):
            a, k, z = d(v(n), -(1 << (l - 4))), 'W', SIZE[l - 4]
        elif o == 6 and l in (0, 1, 2, 4, 5, 6):
            a, k, z = v(m), 'R', SIZE[l & 3]
        elif o == 0 and l in (4, 5, 6):
            a, k, z = d(v(n), v(0)), 'W', SIZE[l - 4]
        elif o == 0 and l in (12, 13, 14):
            a, k, z = d(v(m), v(0)), 'R', SIZE[l - 12]
        elif o == 1:
            a, k = d(v(n), l * 4), 'W'
        elif o == 5:
            a, k = d(v(m), l * 4), 'R'
        elif o == 8 and n in (0, 1):
            a, k, z = d(v(m), l << n), 'W', SIZE[n]
        elif o == 8 and n in (4, 5):
            a, k, z = d(v(m), l << (n - 4)), 'R', SIZE[n - 4]
        elif o == 12 and n in (0, 1, 2):
            a, k, z = d(g, (w & 255) << n), 'W', SIZE[n]
        elif o == 12 and n in (4, 5, 6):
            a, k, z = d(g, (w & 255) << (n - 4)), 'R', SIZE[n - 4]
        elif o == 12 and n in (12, 13, 14, 15):
            a, k, z = d(g, v(0)), 'R' if n == 12 else 'W', 1
        elif o == 15 and l in (8, 9):
            a, k = v(m), 'R'
        elif o == 15 and l in (10, 11):
            a, k = d(v(n), -4 * (l == 11)), 'W'
        elif o == 15 and l == 6:
            a, k = d(v(m), v(0)), 'R'
        elif o == 15 and l == 7:
            a, k = d(v(n), v(0)), 'W'
        elif o == 4 and w & 0xF0FF == 0x401B:
            a, k, z = v(n), 'W', 1
        if a is not None and 0xFFFF0000 + LO <= a < 0xFFFF0000 + HI:
            out.append((a & 0xFFFF, z, k, pc))
        if o == 4 and w & 0xFF == 0x0B or o == 11:
            args += [(i, v(i)) for i in (4, 5, 6, 7) if v(i) is not None and 0xFFFF0000 + LO <= v(i) < 0xFFFF0000 + HI]
            t = v(n) if o == 4 else pc + 4 + ((w & 0xFFF) - (0x1000 if w & 0x800 else 0)) * 2
            args += [('to', t, tuple(v(i) for i in (4, 5, 6, 7)))] if t else []
    return e, out, args


def runs(job):
    """bytes written by function e: {cell: {pc of the writing instruction}}, five kept"""
    e, regs, seeds, steps = job
    got = {}

    class W(TP.P):
        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if 0xFFFF0000 + LO <= a < 0xFFFF0000 + HI and a < TP.STACK:
                for i in range(n):
                    g = got.setdefault((a + i) & 0xFFFF, set())
                    if len(g) < 5:
                        g.add(s.pc)
            super().write(a, n, v)
    for seed in range(seeds):
        for rg in regs or [None]:
            m = W(C)
            m.init[:] = b'\x01' * len(m.init)
            m.out = {}
            m.setup(seed, e)
            r = random.Random(seed)
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100))
                m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e
            n = 0
            try:
                while m.pc != EM.RETURN_MAGIC and n < steps:
                    n += 1
                    if m.pc in TP.OKCHK or m.pc in TP.STUB0:
                        m.R[0], m.pc = 0, m.pr
                        continue
                    m.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError):
                pass
    return e, got


def collect(seeds=16, steps=3000, workers=8):
    with Pool(workers) as p:
        st = p.map(static, ENTRY, chunksize=20)
        rd, wr, want = collections.defaultdict(set), collections.defaultdict(set), collections.defaultdict(set)
        for e, out, args in st:
            for a, z, k, pc in out:
                for i in range(z):
                    (rd if k == 'R' else wr)[a + i].add((e, pc))
            for x in args:
                if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]):
                    want[x[1]].add(x[2])
        jobs = []
        for e in ENTRY:
            rg = sorted(want.get(e, ()), key=str)
            jobs.append((e, rg[:120], seeds if not rg else max(2, seeds // 4), steps))
        run = collections.defaultdict(set)
        for e, got in p.imap_unordered(runs, jobs, chunksize=8):
            for a, g in got.items():
                run[a] |= {(e, pc) for pc in g}
    return rd, wr, run


if __name__ == '__main__':
    rd, wr, run = collect()
    json.dump([{f'{a:04X}': sorted(v) for a, v in d.items()} for d in (rd, wr, run)], open(sys.argv[1], 'w'))
    print(len(rd), 'bytes read,', len(wr), 'written (static),', len(run), 'written (running)', len(set(rd) - set(wr) - set(run)), 'read but never written')
