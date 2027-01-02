#!/usr/bin/env python3
"""Who reads a RAM cell, also through a pointer or a table of addresses: every routine is run on random states and each read is recorded.
   python3 scripts/trace/cell_readers.py 0xFFFF9844 [more cells]          prints reading routine and instruction
A cell without a line here was not read in these runs; that is a lead for 'no reader', not proof."""
import bisect, collections, os, random, sys
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_writers as RW
TP, EM, C = RW.TP, RW.EM, RW.C
END = {int(f['entry'], 16): int(f['end'], 16) for f in RW.FUN}; STARTS = sorted(END)


def owner(pc):
    i = bisect.bisect_right(STARTS, pc) - 1
    return STARTS[i] if i >= 0 and pc < END[STARTS[i]] else None


def at(pc):
    """the emulator steps a branch and its delay slot as one: give the address of the load itself"""
    w = C[pc] << 8 | C[pc + 1]
    return pc + 2 if w >> 12 in (0xA, 0xB) or w >> 8 in (0x8D, 0x8F) or w & 0xF0FF in (0x400B, 0x402B) or w in (0x000B, 0x002B) else pc


def look(job):
    e, regs, seeds, steps, want = job
    got = collections.defaultdict(set)

    class R(TP.P):
        def read(s, a, n):
            c = a & 0xFFFF
            if (a & 0xFFFFFFFF) >> 16 == 0xFFFF and any(c + i in want for i in range(n)):
                for i in range(n):
                    if c + i in want and len(got[c + i]) < 12: got[c + i].add((at(s.pc), n))
            return super().read(a, n)
    for seed in range(seeds):
        for rg in regs or [None]:
            m = R(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, e); r = random.Random(seed)
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100)); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e; n = 0
            try:
                while m.pc != EM.RETURN_MAGIC and n < steps:
                    n += 1
                    if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                    m.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return dict(got)


def readers(cells, seeds=12, steps=3000, workers=6):
    """{cell: {(pc, size)}} over all routines"""
    cells = frozenset(c & 0xFFFF for c in cells)
    with Pool(workers) as p:
        want = collections.defaultdict(set)
        for e, out, args in p.map(RW.static, RW.ENTRY, chunksize=20):
            for x in args:
                if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]): want[x[1]].add(x[2])
        jobs = [(e, sorted(want.get(e, ()), key=str)[:60], seeds if not want.get(e) else max(2, seeds // 4), steps, cells) for e in RW.ENTRY]
        res = collections.defaultdict(set)
        for got in p.imap_unordered(look, jobs, chunksize=8):
            for c, g in got.items(): res[c] |= g
    return res


POOL = {C[p + 2] << 8 | C[p + 3] for p in range(0, len(C) - 3, 4) if C[p] == C[p + 1] == 0xFF}      # RAM addresses the ROM holds as a number
WIDTH = {'u8': 1, 's8': 1, 'u16': 2, 's16': 2, 'f32': 4, 's32': 4, 'long': 4}


def sure(c, comment, got):
    """split the reading instructions: (same width as the label says and the ROM holds the address, all others)"""
    w = comment.split(':')[0].split(' '); z = {WIDTH.get(w[0]), 2 * WIDTH.get(w[0], 9) if w[1:] == ['pair'] else 0}
    a = {pc for pc, n in got if c in POOL and n in z and owner(pc)}
    return a, {pc for pc, n in got} - a


if __name__ == '__main__':
    r = readers([int(x, 16) for x in sys.argv[1:]])
    for x in sys.argv[1:]:
        g = sorted(r.get(int(x, 16) & 0xFFFF, ())); print(x, ', '.join(f'0x{pc:06X}' + (f' in 0x{owner(pc):06X}' if owner(pc) else '') for pc, n in g) or 'not read in these runs')
